"""Process-wide reuse of the HTTP API clients (ERS, Open API, Monitoring).

Before v1.1.1 every tool call built a new ``httpx.AsyncClient`` and so paid a
full TCP + TLS handshake to ISE (about 20-150 ms). This module keeps one client
wrapper per ``(deployment slug, surface)`` and reuses it while nothing that
affects the connection has changed.

Security rules kept by the cache:

* **Fingerprint.** A cached client is reused only while its fingerprint still
  matches: host, port, username, the password, ``verify_ssl``, the CA path and
  the CA file's identity (mtime, inode, size), and the connection cap. A
  password rotation, a TLS setting change or a replaced CA file therefore
  builds a new client on the next call.
* **No secrets in keys.** The fingerprint is an HMAC keyed with a random
  per-process secret, so a fingerprint seen in a log or a debugger cannot be
  used to guess the password offline.
* **No mid-request close.** Callers take a *lease*. A client replaced while a
  request is still using it is retired and closed only when its last lease
  ends.
* **Event loop.** An ``httpx.AsyncClient`` belongs to the loop that opened its
  connections, so the cache key includes the running loop. A client from
  another (finished) loop is never reused.

The wrapper classes (``ISEErSClient`` and friends) are unchanged: each still
sets ``trust_env=False`` and takes its TLS context from ``admin_tls_verify``.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import os
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, Callable, Optional

logger = logging.getLogger(__name__)

# Random per-process key for fingerprints (never persisted, never logged).
_FP_KEY = os.urandom(32)


def fingerprint(*parts: Any) -> str:
    """Keyed, non-reversible digest of connection settings (may include secrets)."""
    mac = hmac.new(_FP_KEY, digestmod=hashlib.sha256)
    for part in parts:
        # repr() keeps types apart ('1' vs 1) and escapes NULs inside strings,
        # so the NUL separator cannot be forged by a value.
        mac.update(repr(part).encode("utf-8", "backslashreplace"))
        mac.update(b"\x00")
    return mac.hexdigest()[:32]


def file_identity(path: str) -> Optional[tuple]:
    """``(mtime_ns, inode, size)`` of a file, or None when unset or unreadable."""
    path = (path or "").strip()
    if not path:
        return None
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_mtime_ns, st.st_ino, st.st_size)


class _Entry:
    __slots__ = ("fp", "client", "loop", "leases", "retired")

    def __init__(self, fp: str, client: Any, loop: Any):
        self.fp = fp
        self.client = client
        self.loop = loop
        self.leases = 0
        self.retired = False


# (slug, surface) -> _Entry. One live client per pair; replaced ones are retired.
_CACHE: dict[tuple, _Entry] = {}
# Strong refs to close tasks scheduled from sync code, so they are not GC'd early.
_PENDING: set = set()


async def _close(entry: _Entry) -> None:
    try:
        await entry.client.close()
    except Exception as exc:  # noqa: BLE001 — closing must never fail a tool call
        logger.debug("closing cached API client failed: %s", exc)


def _retire(entry: _Entry) -> None:
    """Mark a client as replaced; close it now if idle (and on this loop)."""
    entry.retired = True
    if entry.leases > 0:
        return  # the last lease closes it
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None
    if loop is not None and entry.loop is loop:
        task = loop.create_task(_close(entry))
        _PENDING.add(task)
        task.add_done_callback(_PENDING.discard)
    # A client from another (finished) loop cannot be closed here; dropping the
    # reference lets its sockets be collected.


@asynccontextmanager
async def lease(slug: str, surface: str, fp: str,
                factory: Callable[[], Any],
                on_auth_failure: Optional[Callable[[], None]] = None) -> AsyncIterator[Any]:
    """Yield a cached API client for ``(slug, surface)``, building one if needed.

    ``fp`` is the connection fingerprint (see :func:`fingerprint`); a different
    value retires the old client. ``on_auth_failure`` runs when ISE answers
    HTTP 401 (for example to drop a cached keyring password after a rotation).
    """
    loop = asyncio.get_running_loop()
    key = (slug or "", surface)
    entry = _CACHE.get(key)
    if entry is None or entry.retired or entry.fp != fp or entry.loop is not loop:
        if entry is not None:
            # Remove BEFORE building the replacement: if factory() raises (for
            # example a broken CA file), no closed client may stay cached.
            _CACHE.pop(key, None)
            _retire(entry)
        entry = _Entry(fp, factory(), loop)
        _CACHE[key] = entry
    entry.leases += 1
    try:
        yield entry.client
    except Exception as exc:
        status = getattr(getattr(exc, "response", None), "status_code", None)
        if status == 401:
            # Rejected credentials: never keep this client, and let the caller
            # refresh any cached secret so the next call re-reads it.
            if _CACHE.get(key) is entry:
                _CACHE.pop(key, None)
            entry.retired = True
            if on_auth_failure is not None:
                on_auth_failure()
        raise
    finally:
        entry.leases -= 1
        if entry.retired and entry.leases == 0:
            await _close(entry)


def evict(slug: Optional[str] = None) -> int:
    """Retire cached clients for one deployment (or all). Returns how many."""
    keys = [k for k in _CACHE if slug is None or k[0] == slug]
    for k in keys:
        _retire(_CACHE.pop(k))
    return len(keys)


async def close_all_clients() -> None:
    """Close every cached client (server shutdown)."""
    entries = list(_CACHE.values())
    _CACHE.clear()
    for entry in entries:
        entry.retired = True
        if entry.leases == 0:
            await _close(entry)
    if _PENDING:
        await asyncio.gather(*list(_PENDING), return_exceptions=True)


def stats() -> list[dict]:
    """Cache contents without secrets (diagnostics and tests)."""
    return [{"deployment": s or None, "surface": surf, "leases": e.leases}
            for (s, surf), e in sorted(_CACHE.items())]


def reset_for_tests() -> None:
    """Forget all cached clients without closing them (test isolation only)."""
    _CACHE.clear()
    _PENDING.clear()


def admin_lease(cfg: dict, surface: str, cls: Callable[..., Any], port: int,
                max_connections: int):
    """Lease a cached ERS / Open API / Monitoring client for a resolved config.

    Everything that decides where admin credentials go, or what is trusted,
    is in the fingerprint, so any change builds a fresh client.
    """
    ca = cfg.get("ca_cert_path", "") or ""
    verify = cfg.get("verify_ssl", True)
    fp = fingerprint(cls.__name__, cfg["ise_host"], port, cfg["ise_username"],
                     cfg["ise_password"], verify, ca, file_identity(ca),
                     max_connections)

    def factory():
        return cls(host=cfg["ise_host"], port=port, username=cfg["ise_username"],
                   password=cfg["ise_password"], verify_ssl=verify, ca_cert_path=ca,
                   max_connections=max_connections)

    def on_auth_failure():
        from cisco_ise_mcp.config import clear_secret_cache  # lazy: avoid a cycle
        clear_secret_cache(cfg.get("_slug"))

    return lease(cfg.get("_slug", ""), surface, fp, factory, on_auth_failure)
