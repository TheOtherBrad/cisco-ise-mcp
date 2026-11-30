"""P1/P11 client cache, P2 TLS cache, P3 keyring cache, P4 single registry read (v1.1.1)."""

import asyncio

import httpx
import pytest

from cisco_ise_mcp import clients


# ── P1: client reuse through the real handlers, with a mock ISE ──────────────

@pytest.fixture
def mock_ise(monkeypatch):
    """Route every httpx.AsyncClient to a MockTransport and count clients built."""
    state = {"built": 0, "closed": 0, "auth": [], "status": 200}

    def handler(request):
        state["auth"].append(request.headers.get("authorization"))
        if state["status"] != 200:
            return httpx.Response(state["status"], json={"error": "x"})
        if "/admin/API/mnt/" in request.url.path:
            return httpx.Response(200, text="<count>1</count>")
        return httpx.Response(200, json={"SearchResult": {"total": 0, "resources": []},
                                         "response": []})

    orig_init = httpx.AsyncClient.__init__
    orig_close = httpx.AsyncClient.aclose

    def init(self, *a, **kw):
        state["built"] += 1
        state["trust_env"] = kw.get("trust_env")
        kw["transport"] = httpx.MockTransport(handler)
        orig_init(self, *a, **kw)

    async def aclose(self):
        state["closed"] += 1
        await orig_close(self)

    monkeypatch.setattr(httpx.AsyncClient, "__init__", init)
    monkeypatch.setattr(httpx.AsyncClient, "aclose", aclose)
    return state


@pytest.fixture
def lab(cfg, monkeypatch):
    cfg.add_deployment(name="Lab", host="ise.lab", ers_username="admin",
                       verify_ssl=False, monitoring_enabled=True)
    store = {"pw": "pw1", "reads": 0}

    def kr(slug, key):
        store["reads"] += 1
        return store["pw"] if key == "ise_password" else None

    monkeypatch.setattr(cfg, "_keyring_get", kr)
    return store


def _run(*calls):
    from cisco_ise_mcp import server

    async def go():
        out = [await server.call_tool(n, a) for n, a in calls]
        return out
    return asyncio.run(go())


def test_client_reused_across_calls(mock_ise, lab):
    res = _run(("ise_ers_list_endpoint", {}), ("ise_ers_list_endpoint", {}),
               ("ise_ers_list_networkdevice", {}))
    assert not any(r.is_error for r in res), [r.data for r in res]
    assert mock_ise["built"] == 1
    assert mock_ise["trust_env"] is False      # security setting preserved


def test_each_surface_has_its_own_client(mock_ise, lab):
    _run(("ise_ers_list_endpoint", {}), ("ise_openapi_repo_list", {}),
         ("ise_mnt_active_session_count", {}), ("ise_ers_list_endpoint", {}))
    assert mock_ise["built"] == 3
    assert {s["surface"] for s in clients.stats()} == {"ers", "openapi", "monitoring"}


def test_password_rotation_builds_new_client(mock_ise, lab, cfg):
    _run(("ise_ers_list_endpoint", {}))
    lab["pw"] = "pw2"
    cfg.clear_secret_cache()            # what set_credential does
    _run(("ise_ers_list_endpoint", {}))
    assert mock_ise["built"] == 2
    assert mock_ise["auth"][0] != mock_ise["auth"][1]


def test_registry_change_evicts(mock_ise, lab, cfg):
    async def go():
        from cisco_ise_mcp import server
        await server.call_tool("ise_ers_list_endpoint", {})
        cfg.update_deployment("lab", ers_port=9443)
        await asyncio.sleep(0)            # let the scheduled close run
        assert clients.stats() == []
        await server.call_tool("ise_ers_list_endpoint", {})
    asyncio.run(go())
    assert mock_ise["built"] == 2 and mock_ise["closed"] >= 1


def test_401_drops_client_and_cached_secret(mock_ise, lab):
    from cisco_ise_mcp import server

    async def go():
        await server.call_tool("ise_ers_list_endpoint", {})
        reads = lab["reads"]
        mock_ise["status"] = 401
        r = await server.call_tool("ise_ers_list_endpoint", {})
        assert r.is_error
        assert clients.stats() == []          # rejected client not kept
        mock_ise["status"] = 200
        await server.call_tool("ise_ers_list_endpoint", {})
        assert lab["reads"] > reads           # keyring re-read after the 401
    asyncio.run(go())
    assert mock_ise["built"] == 2 and mock_ise["closed"] >= 1


def test_shutdown_closes_clients(mock_ise, lab):
    from cisco_ise_mcp import server

    async def go():
        await server.call_tool("ise_ers_list_endpoint", {})
        await server.call_tool("ise_openapi_repo_list", {})
        await server.shutdown()
    asyncio.run(go())
    assert clients.stats() == [] and mock_ise["closed"] == 2


def test_new_event_loop_gets_new_client(mock_ise, lab):
    _run(("ise_ers_list_endpoint", {}))
    _run(("ise_ers_list_endpoint", {}))   # second asyncio.run = new loop
    assert mock_ise["built"] == 2


# ── lease semantics (unit) ───────────────────────────────────────────────────

class _Fake:
    def __init__(self):
        self.closed = False

    async def close(self):
        self.closed = True


def test_replaced_client_closed_only_after_last_lease():
    async def go():
        made = []

        def factory():
            made.append(_Fake())
            return made[-1]
        async with clients.lease("d", "ers", "fp1", factory) as a:
            async with clients.lease("d", "ers", "fp2", factory) as b:
                assert a is not b
                assert not a.closed           # in use: not closed mid-request
            assert not b.closed
        assert a.closed and not b.closed
    asyncio.run(go())


def test_fingerprint_is_keyed_and_hides_secret():
    fp = clients.fingerprint("host", "secret-pw")
    assert "secret" not in fp
    assert fp == clients.fingerprint("host", "secret-pw")
    assert fp != clients.fingerprint("host", "secret-pX")
    assert clients.fingerprint("a\x00", "b") != clients.fingerprint("a", "\x00b")


def test_ca_file_replacement_changes_fingerprint(tmp_path):
    ca = tmp_path / "ca.pem"
    ca.write_text("x")
    one = clients.file_identity(str(ca))
    ca.write_text("xy")
    assert clients.file_identity(str(ca)) != one
    assert clients.file_identity("") is None
    assert clients.file_identity(str(tmp_path / "missing")) is None


# ── P2: TLS context cache ────────────────────────────────────────────────────

def test_tls_context_cached_and_rebuilt_on_change(tmp_path):
    import certifi
    from cisco_ise_mcp.config import ConfigError, admin_tls_verify
    data = open(certifi.where(), "rb").read()
    ca = tmp_path / "ca.pem"
    ca.write_bytes(data)
    a = admin_tls_verify(True, str(ca))
    assert admin_tls_verify(True, str(ca)) is a
    assert admin_tls_verify(True, "") is admin_tls_verify(True, "")
    ca.write_bytes(data + b"\n")
    assert admin_tls_verify(True, str(ca)) is not a
    ca.write_text("junk")                   # still validated after caching
    with pytest.raises(ConfigError):
        admin_tls_verify(True, str(ca))
    ca.unlink()
    with pytest.raises(ConfigError):
        admin_tls_verify(True, str(ca))


# ── P3: keyring cache ────────────────────────────────────────────────────────

def test_keyring_read_cached(cfg, monkeypatch):
    n = {"reads": 0}

    def kr(s, k):
        n["reads"] += 1
        return "pw"
    monkeypatch.setattr(cfg, "_keyring_get", kr)
    for _ in range(5):
        assert cfg._resolve_secret("d", "ise_password") == "pw"
    assert n["reads"] == 1


def test_keyring_miss_not_cached(cfg, monkeypatch):
    vals = [None, "later"]
    monkeypatch.setattr(cfg, "_keyring_get", lambda s, k: vals.pop(0))
    assert cfg._resolve_secret("d", "ise_password") is None
    assert cfg._resolve_secret("d", "ise_password") == "later"


def test_keyring_cache_ttl_zero_disables(cfg, monkeypatch):
    monkeypatch.setenv("CISCO_ISE_MCP_SECRET_CACHE_TTL", "0")
    n = {"reads": 0}

    def kr(s, k):
        n["reads"] += 1
        return "pw"
    monkeypatch.setattr(cfg, "_keyring_get", kr)
    cfg._resolve_secret("d", "ise_password")
    cfg._resolve_secret("d", "ise_password")
    assert n["reads"] == 2


def test_env_var_beats_cached_keyring(cfg, monkeypatch):
    monkeypatch.setattr(cfg, "_keyring_get", lambda s, k: "from-keyring")
    assert cfg._resolve_secret("d", "ise_password") == "from-keyring"
    monkeypatch.setenv("CISCO_ISE__D__ISE_PASSWORD", "from-env")
    assert cfg._resolve_secret("d", "ise_password") == "from-env"


def test_set_credential_clears_cache(cfg, monkeypatch):
    vals = {"v": "old"}
    monkeypatch.setattr(cfg, "_keyring_get", lambda s, k: vals["v"])
    monkeypatch.setattr(cfg, "_KEYRING_AVAILABLE", True)

    class _KR:
        @staticmethod
        def set_password(svc, user, value):
            vals["v"] = value
    monkeypatch.setattr(cfg, "_keyring", _KR, raising=False)
    assert cfg._resolve_secret("d", "ise_password") == "old"
    cfg.set_credential("d", "ise_password", "new")
    assert cfg._resolve_secret("d", "ise_password") == "new"


def test_cache_separate_per_config_home(cfg, monkeypatch, tmp_path):
    monkeypatch.setattr(cfg, "_keyring_get", lambda s, k: "home1")
    assert cfg._resolve_secret("d", "ise_password") == "home1"
    monkeypatch.setenv("CISCO_ISE_MCP_HOME", str(tmp_path / "other"))
    monkeypatch.setattr(cfg, "_keyring_get", lambda s, k: "home2")
    assert cfg._resolve_secret("d", "ise_password") == "home2"


# ── P4: one registry read per get_config ─────────────────────────────────────

def test_get_config_reads_registry_once(cfg, monkeypatch):
    cfg.add_deployment(name="Lab", host="ise.lab", ers_username="a")
    monkeypatch.setattr(cfg, "_keyring_get", lambda s, k: "pw")
    n = {"loads": 0}
    orig = cfg.load_registry

    def counting():
        n["loads"] += 1
        return orig()
    monkeypatch.setattr(cfg, "load_registry", counting)
    cfg.get_config("Lab", surface="ers")
    assert n["loads"] == 1


# ── security-review regressions (2026-11-30) ─────────────────────────────────

def test_failed_rebuild_does_not_leave_closed_client_cached():
    """Review #1: factory() raising must not leave the retired client in the cache."""
    async def go():
        made = []

        def good():
            made.append(_Fake())
            return made[-1]

        def bad():
            raise RuntimeError("broken CA")
        async with clients.lease("d", "ers", "fpA", good) as a:
            pass
        with pytest.raises(RuntimeError):
            async with clients.lease("d", "ers", "fpB", bad):
                pass
        await asyncio.sleep(0)
        assert a.closed and clients.stats() == []
        async with clients.lease("d", "ers", "fpA", good) as c:   # reverted setting
            assert c is not a and not c.closed
    asyncio.run(go())


def test_registry_rewrite_by_other_process_invalidates_secret_cache(cfg, monkeypatch):
    """Review #2: the CLI rewrites deployments.json in another process."""
    cfg.add_deployment(name="Lab", host="host-a", ers_username="a")
    pw = {"v": "pw-for-a"}
    monkeypatch.setattr(cfg, "_keyring_get", lambda s, k: pw["v"])
    assert cfg._resolve_secret("lab", "ise_password") == "pw-for-a"
    # Simulate another process: rewrite the registry WITHOUT this process's hooks.
    import json, os, time
    path = cfg.get_registry_path()
    reg = json.loads(path.read_text())
    reg["deployments"]["lab"]["host"] = "host-b"
    time.sleep(0.01)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(reg))
    os.replace(tmp, path)
    pw["v"] = "pw-for-b"
    assert cfg._resolve_secret("lab", "ise_password") == "pw-for-b"


def test_set_credential_clears_cache_after_write(cfg, monkeypatch):
    """Review #2: a read racing the keyring write must not re-cache the old value."""
    store = {"v": "old"}
    monkeypatch.setattr(cfg, "_keyring_get", lambda s, k: store["v"])
    monkeypatch.setattr(cfg, "_KEYRING_AVAILABLE", True)

    class _KR:
        @staticmethod
        def set_password(svc, user, value):
            cfg._resolve_secret("d", "ise_password")   # concurrent reader caches "old"
            store["v"] = value
    monkeypatch.setattr(cfg, "_keyring", _KR, raising=False)
    cfg.set_credential("d", "ise_password", "new")
    assert cfg._resolve_secret("d", "ise_password") == "new"


def test_admin_tls_context_shared_settings_unchanged():
    """Review #4: the cached context must keep its hardened settings."""
    import ssl
    from cisco_ise_mcp.config import admin_tls_verify
    ctx = admin_tls_verify(True, "")
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2
