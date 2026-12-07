"""
Route resolution over the unified registry (``catalog/registry.json``).

``resolve(resource, operation, api=None)`` answers "which HTTP call does this
logical operation make?" as an immutable :class:`Route`. It is pure and
read-only: no network, no state. It is NOT wired into any tool handler yet
(Phase 1 keeps the tool surface unchanged).

Precedence (plan section 4.2), already baked into the registry by the generator:
the entry in ``routes[operation]`` is the winner (Open API if it declares the
operation, else ERS; sessions are MnT). ``api=`` overrides the choice: it
selects the winner when it matches, otherwise the ``alternates[api]`` route.
Nothing ever falls through silently: every miss raises a specific error.

PHASE 2 NOTES (read before wiring resolve() into any handler)
* Fail closed: a caller that classifies destructiveness MUST treat RegistryError
  (and TypeError) as destructive/deny, never as "non-destructive".
* Known open items:
  - The generator cannot detect a NEW destructive POST that is neither a DELETE
    nor matched by the destructive regexes/overrides; such a route would be
    classified non-destructive until added to registry_overrides.json.
  - server.py's runtime gate now consults is_destructive_call() below, so the
    registry classification (incl. the destructive_unsafe_writes
    overrides) IS the runtime classification for the raw
    passthroughs and the typed tools; there is no remaining "stricter" gap.
  - Path-parameter names follow the spec (see Route.placeholders) and differ from
    the legacy tool argument names on some routes; bind by position/name map.
"""

from __future__ import annotations

import functools
import posixpath
import re
from dataclasses import dataclass
from urllib.parse import unquote

from cisco_ise_mcp import catalog

_PLACEHOLDER = re.compile(r"\{([^}]+)\}")
KNOWN_APIS = catalog.REGISTRY_APIS


class RegistryError(ValueError):
    """Base class for every registry lookup failure."""


class UnknownResourceError(RegistryError):
    """The resource is neither a registry key nor a known alias."""


class UnknownOperationError(RegistryError):
    """The resource has no such operation on any API."""


class UnknownApiError(RegistryError):
    """``api`` is not one of KNOWN_APIS."""


class RouteUnavailableError(RegistryError):
    """The operation exists, but not on the requested API."""


@dataclass(frozen=True)
class Route:
    resource: str            # canonical registry resource key (aliases resolved)
    operation: str           # e.g. "list", "get", "delete", "action:register"
    api: str                 # "openapi" | "ers" | "mnt"
    method: str              # upper-case HTTP method
    path: str                # path template, e.g. /api/v1/endpoint/{value}
    query: tuple[str, ...]   # accepted query parameters
    destructive: bool        # registry destructive classification
    source: str              # "routes" (precedence winner) or "alternates.<api>"

    @property
    def placeholders(self) -> tuple[str, ...]:
        """Ordered path-parameter names, e.g. ('hostName', 'id')."""
        return tuple(_PLACEHOLDER.findall(self.path))


def canonical_resource(resource: str, registry: dict | None = None) -> str:
    """Resolve an alias to its registry key; raise UnknownResourceError."""
    reg = registry if registry is not None else catalog.get_registry()
    resources = reg["resources"]
    if isinstance(resource, str):
        if resource in resources:
            return resource
        target = reg["aliases"].get(resource)
        if target is not None:
            if target not in resources:  # corrupt registry: fail loudly
                raise UnknownResourceError(
                    f"Alias '{resource}' points at missing resource '{target}'.")
            return target
    raise UnknownResourceError(f"Unknown resource: {resource!r}.")


def resolve(resource: str, operation: str, api: str | None = None, *,
            registry: dict | None = None) -> Route:
    """Resolve (resource, operation[, api]) to a :class:`Route`.

    ``registry`` is for tests (inject a modified copy); callers normally omit it.
    """
    reg = registry if registry is not None else catalog.get_registry()
    if not isinstance(resource, str):
        raise UnknownResourceError(f"resource must be a string, got {type(resource).__name__}.")
    if not isinstance(operation, str):
        raise UnknownOperationError(f"operation must be a string, got {type(operation).__name__}.")
    if api is not None and (not isinstance(api, str) or api not in KNOWN_APIS):
        raise UnknownApiError(f"Unknown api {api!r}; expected one of {KNOWN_APIS}.")
    key = canonical_resource(resource, reg)
    entry = reg["resources"][key]
    routes = entry["routes"]
    alternates = entry.get("alternates") or {}

    if api is None:
        raw, source = routes.get(operation), "routes"
    elif operation in routes and routes[operation]["api"] == api:
        raw, source = routes[operation], "routes"
    else:
        raw, source = (alternates.get(api) or {}).get(operation), f"alternates.{api}"

    if raw is None:
        known = operation in routes or any(
            operation in alt for alt in alternates.values())
        if not known:
            raise UnknownOperationError(
                f"Resource '{key}' has no operation {operation!r}.")
        if api is None:  # operation only exists as an alternate on some API
            where = sorted(a for a, alt in alternates.items() if operation in alt)
            raise RouteUnavailableError(
                f"Operation {operation!r} of '{key}' has no default route; "
                f"pass api= one of {where}.")
        raise RouteUnavailableError(
            f"Operation {operation!r} of '{key}' is not available on api {api!r}.")

    return Route(
        resource=key,
        operation=operation,
        api=raw["api"],
        method=raw["method"].upper(),
        path=raw["path"],
        query=tuple(raw.get("query") or ()),
        destructive=operation in entry["destructive_ops"],
        source=source,
    )


def operations(resource: str, registry: dict | None = None) -> tuple[str, ...]:
    """Every operation name the resource offers (any API), sorted."""
    reg = registry if registry is not None else catalog.get_registry()
    entry = reg["resources"][canonical_resource(resource, reg)]
    names = set(entry["routes"])
    for alt in (entry.get("alternates") or {}).values():
        names |= set(alt)
    return tuple(sorted(names))


# ---------------------------------------------------------------------------
# Call-level destructive lookup (used by server._is_destructive)
# ---------------------------------------------------------------------------

def _template_regex(path: str) -> "re.Pattern[str]":
    """Compile a registry path template; ``{x}`` matches exactly one segment."""
    parts = re.split(r"\{[^}]+\}", path.strip().lstrip("/").rstrip("/").lower())
    return re.compile("[^/]+".join(re.escape(p) for p in parts))


MIN_DESTRUCTIVE_ROUTES = 100  # sanity floor; the real registry holds well over this


@functools.lru_cache(maxsize=1)
def _destructive_index() -> dict:
    """{(api, METHOD): [compiled template, ...]} for every destructive route.

    Built from the validated registry (``route.destructive`` semantics: the
    operation is in the resource's ``destructive_ops``), alternates included.
    Raises (never skips) on a template that does not compile or when fewer than
    MIN_DESTRUCTIVE_ROUTES destructive routes exist (a gutted registry would
    otherwise silently gate nothing); callers treat the exception as destructive.
    """
    reg = catalog.get_registry()
    index: dict = {}
    count = 0
    for entry in reg["resources"].values():
        ops = entry["destructive_ops"]
        routes = list(entry["routes"].items())
        for alt in (entry.get("alternates") or {}).values():
            routes.extend(alt.items())
        for op, raw in routes:
            if op in ops:
                key = (raw["api"], raw["method"].upper())
                try:
                    rx = _template_regex(raw["path"])
                except re.error as exc:
                    raise RegistryError(
                        f"destructive route template does not compile: {raw['path']!r}") from exc
                index.setdefault(key, []).append(rx)
                count += 1
    if count < MIN_DESTRUCTIVE_ROUTES:
        raise RegistryError(
            f"registry holds only {count} destructive routes (< {MIN_DESTRUCTIVE_ROUTES}); refusing to trust it")
    return index


def _has_control(text: str) -> bool:
    return any(ord(c) < 0x20 or ord(c) == 0x7F for c in text)


def normalize_call_path(path) -> str:
    """Lower-cased, percent-decoded, query-less path without surrounding slashes.

    Dot-segments and empty segments are collapsed and trailing dots/whitespace
    are stripped from every segment (``register.`` addresses ``register``).
    Callers must check ``_has_control`` first (see is_destructive_call).
    """
    p = unquote(str(path or "")).strip().lower()
    p = re.split(r"[?#]", p, maxsplit=1)[0]
    p = posixpath.normpath("/" + p.lstrip("/"))  # collapse '//', '.', '..'
    segs = [seg.rstrip(" \t.") for seg in p.split("/")]
    return "/".join(seg for seg in segs if seg)


def is_destructive_call(api: str, method: str, path) -> bool:
    """True if a concrete ``method path`` call on ``api`` hits a destructive route.

    RULE: an Open API or ERS GET is never destructive in the registry (the
    generator and validator enforce it); the MnT CoA gate is a documented legacy
    exception handled in server.py, not here.

    Any matching destructive template wins (an ambiguous literal such as
    ``/ers/config/endpoint/register`` also matches ``/endpoint/{id}``; fail
    closed). A NUL/control character in the (decoded) path is treated as
    destructive. Raises on registry problems: callers MUST treat an exception as
    destructive.
    """
    if not isinstance(method, str) or not isinstance(path, str):
        return True  # fail closed on anything that is not text
    method = method.strip().upper()
    cands = _destructive_index().get((api, method))
    raw = str(path or "")
    if _has_control(raw) or _has_control(unquote(raw)):
        return True
    if not cands:
        return False
    p = normalize_call_path(path)
    return any(rx.fullmatch(p) for rx in cands)
