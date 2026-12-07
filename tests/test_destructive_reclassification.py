"""Runtime gate for the routes reclassified as destructive (owner ruling).

Newly gated (derived from the registry): deployment
topology writes, certificate generate/CSR/replace, ERS system-certificate
import, and every ERS non-GET ``action:*`` route. Certificate EXPORT and plain
ERS create/update/get/list stay ordinary. A stub replaces every dispatch
handler so any call that passes the gates is detected (no HTTP is ever made).
"""

import asyncio
import re

import pytest

from cisco_ise_mcp import catalog, registry, server

# Owner ruling: GET is never destructive for Open API / ERS, even when the call
# changes state on ISE. These must pass the gate in read-only mode.
_GETS = [
    ("ise_openapi_request", {"method": "GET", "path": "/api/v1/exim/export/posture/cancel"}),
    ("ise_openapi_request", {"method": "GET", "path": "/api/v1/exim/export/posture/discard"}),
    ("ise_openapi_request", {"method": "GET", "path": "/api/v1/duo-identitysync/identitysync/sync/mysync"}),
    ("ise_openapi_request", {"method": "GET", "path": "/api/v1/duo-identitysync/identitysync/sync/cancel/mysync"}),
    ("ise_ers_request", {"method": "GET", "path": "ers/config/acibindings/getall"}),
    ("ise_ers_get", {"resource": "acibindings", "id": "getall"}),
]
_TOPOLOGY = [
    ("POST", "/api/v1/deployment/node"), ("PUT", "/api/v1/deployment/node/ise2"),
    ("POST", "/api/v1/deployment/primary"), ("POST", "/api/v1/deployment/standalone"),
    ("PUT", "/api/v1/deployment/pan-ha"), ("POST", "/api/v1/deployment/promote"),
    ("POST", "/api/v1/deployment/sync-node/ise2"), ("POST", "/api/v1/deployment/node-group"),
    ("PUT", "/api/v1/deployment/node-group/g1"),
    ("POST", "/api/v1/deployment/node-group/g1/add-node"),
    ("POST", "/api/v1/deployment/node-group/g1/remove-node"),
]
_CERTS = [
    ("POST", "/api/v1/certs/system-certificate/generate-selfsigned-certificate"),
    ("POST", "/api/v1/certs/certificate-signing-request"),
    ("POST", "/api/v1/certs/certificate-signing-request/intermediate-ca"),
    ("PUT", "/api/v1/certs/system-certificate/ise1/abc"),
    ("POST", "/api/v1/certs/signed-certificate/bind"),
]
_ERS_ACTIONS = [
    ("PUT", "ers/config/endpoint/register"), ("PUT", "ers/config/endpoint/abc/deregister"),
    ("PUT", "ers/config/ancendpoint/clear"),
    ("PUT", "ers/config/egressmatrixcell/clearallmatrixcells"),
    ("PUT", "ers/config/threat/clearThreatsAndVulneribilities"),
    ("PUT", "ers/config/activedirectory/abc/join"), ("PUT", "ers/config/activedirectory/abc/leave"),
    ("PUT", "ers/config/activedirectory/abc/joinAllNodes"),
    ("PUT", "ers/config/activedirectory/abc/leaveAllNodes"),
    ("PUT", "ers/config/adminuser/abc/remove"), ("PUT", "ers/config/adminuser/setownpassword"),
    ("PUT", "ers/config/guestuser/resetpassword/abc"),
    ("PUT", "ers/config/guestuser/changeSponsorPassword/p1"),
    ("PUT", "ers/config/sgmapping/deployall"), ("PUT", "ers/config/sgmappinggroup/deployall"),
    ("POST", "ers/config/systemcertificate"),
]


def _write_calls():
    out = [("ise_openapi_request", {"method": m, "path": p}) for m, p in _TOPOLOGY + _CERTS]
    out += [("ise_ers_request", {"method": m, "path": p}) for m, p in _ERS_ACTIONS]
    return out


ALL_NEWLY_GATED = _write_calls() + [
    ("ise_ers_update", {"resource": "endpoint", "id": "register", "data": {}}),
    ("ise_ers_create", {"resource": "systemcertificate", "data": {}}),
    ("ise_openapi_license_register", {"data": {}}),
]


@pytest.fixture
def stub(cfg, monkeypatch):
    """Replace every dispatch handler; ``calls`` records what got past the gates."""
    monkeypatch.delenv("CISCO_ISE_MCP_ALLOW_DESTRUCTIVE", raising=False)
    monkeypatch.delenv("CISCO_ISE_MCP_BLOCKED_TOOLS", raising=False)
    calls = []

    async def _h(name, arguments):
        calls.append(name)
        return server.compat.text_result({"stub": "dispatched"})

    for h in ("handle_ers_tool", "handle_openapi_tool", "handle_monitoring_tool"):
        monkeypatch.setattr(server, h, _h)
    return calls


def _call(name, args):
    return asyncio.run(server.call_tool(name, args))


@pytest.mark.parametrize("name,args", ALL_NEWLY_GATED)
def test_newly_gated_route_is_destructive(name, args):
    assert server._is_destructive(name, args), (name, args)


@pytest.mark.parametrize("name,args", ALL_NEWLY_GATED)
def test_read_only_mode_refuses_before_dispatch(stub, name, args):
    r = _call(name, args)
    assert r.is_error and r.data["error"] == "read_only_mode", r.data
    assert stub == []


@pytest.mark.parametrize("name,args", ALL_NEWLY_GATED)
def test_allow_destructive_still_requires_confirm(stub, monkeypatch, name, args):
    monkeypatch.setenv("CISCO_ISE_MCP_ALLOW_DESTRUCTIVE", "1")
    r = _call(name, args)
    assert r.data["error"] == "confirmation_required", r.data
    assert stub == []
    ok = _call(name, {**args, "confirm": True})
    assert not ok.is_error and stub == [name]


def test_destructive_disabled_without_allow_flag_even_with_confirm(stub):
    for name, args in ALL_NEWLY_GATED:
        r = _call(name, {**args, "confirm": True})
        assert r.data["error"] == "read_only_mode"
    assert stub == []


def test_typed_gets_hidden_variant_and_passthrough_get_only(stub):
    """Read-only listing: typed tool for a newly destructive route is not offered."""
    names = {t.name for t in server.visible_tools()}
    assert "ise_openapi_license_register" not in names
    assert "ise_ers_request" in names and "ise_openapi_request" in names  # GET-only variants
    assert "ise_ers_get" in names  # still offered; the id=getall call is refused at runtime


def test_typed_openapi_tools_follow_the_registry():
    checked = 0
    for key, e in catalog.get_openapi_index().items():
        if registry.is_destructive_call("openapi", e["method"], e["path"]):
            assert server._maybe_destructive("ise_openapi_" + key), key
            assert server._is_destructive("ise_openapi_" + key, {}), key
            checked += 1
    assert checked >= 8


def test_certificate_export_is_not_destructive(stub, monkeypatch):
    args = {"method": "POST", "path": "/api/v1/certs/system-certificate/export"}
    assert not server._is_destructive("ise_openapi_request", args)
    assert not server._is_destructive("ise_openapi_cert_system_export", {})
    assert not registry.resolve("system_certificate", "action:export").destructive
    monkeypatch.setenv("CISCO_ISE_MCP_ALLOW_DESTRUCTIVE", "1")
    r = _call("ise_openapi_request", args)   # no confirm needed
    assert not r.is_error and stub == ["ise_openapi_request"]
    # existing imports stay destructive
    assert server._is_destructive("ise_openapi_request", {
        "method": "POST", "path": "/api/v1/certs/system-certificate/import"})


@pytest.mark.parametrize("name,args", [
    ("ise_ers_request", {"method": "GET", "path": "ers/config/endpoint"}),
    ("ise_ers_request", {"method": "GET", "path": "ers/config/endpoint/abc"}),
    ("ise_ers_request", {"method": "GET", "path": "ers/config/acibindings"}),
    ("ise_ers_list", {"resource": "acibindings"}),
    ("ise_ers_get", {"resource": "endpoint", "id": "abc"}),
    ("ise_ers_get_endpoint", {"id": "abc"}),
    ("ise_ers_search", {"resource": "endpoint"}),
    ("ise_openapi_request", {"method": "GET", "path": "/api/v1/deployment/node"}),
    ("ise_openapi_request", {"method": "GET", "path": "/api/v1/certs/system-certificate/ise1"}),
])
def test_plain_reads_unaffected(stub, name, args):
    assert not server._is_destructive(name, args)
    r = _call(name, args)
    assert not r.is_error and stub == [name]


@pytest.mark.parametrize("name,args", [
    ("ise_ers_request", {"method": "POST", "path": "ers/config/endpoint"}),
    ("ise_ers_request", {"method": "PUT", "path": "ers/config/endpoint/abc"}),
    ("ise_ers_request", {"method": "PATCH", "path": "ers/config/networkdevice/name/sw1"}),
    ("ise_ers_request", {"method": "PUT", "path": "ers/config/networkdevice/name/sw1"}),
    ("ise_ers_create", {"resource": "endpoint", "data": {}}),
    ("ise_ers_update", {"resource": "endpoint", "id": "abc", "data": {}}),
    ("ise_ers_patch", {"resource": "networkdevice", "id": "abc", "data": {}}),
])
def test_plain_ers_writes_keep_write_tier_no_confirm(stub, monkeypatch, name, args):
    assert not server._is_destructive(name, args)
    assert server._is_write_call(name, args)
    r = _call(name, args)                       # read-only: refused as a write
    assert r.data["error"] == "read_only_mode"
    monkeypatch.setenv("CISCO_ISE_MCP_ALLOW_DESTRUCTIVE", "1")
    r = _call(name, args)                       # enabled: no confirm needed
    assert not r.is_error and stub == [name]


@pytest.mark.parametrize("path", [
    "/API/V1/Deployment/Promote/", "/api/v1/deployment/promote?x=1", "/api/v1/deployment//promote",
    "/api/v1/./deployment/promote", "/api/v1/deployment/%70romote",
])
def test_path_obfuscation_still_classified(path):
    assert registry.is_destructive_call("openapi", "POST", path)


def test_registry_failure_fails_closed(monkeypatch):
    def boom():
        raise RuntimeError("corrupt registry")
    monkeypatch.setattr(registry, "_destructive_index", boom)
    assert server._is_destructive("ise_openapi_request", {"method": "GET", "path": "/api/v1/repository"})
    assert server._is_destructive("ise_ers_request", {"method": "GET", "path": "ers/config/endpoint"})


def test_ers_action_class_is_complete():
    """Every ERS non-GET action:* route is destructive except action:name:<verb> CRUD-by-name."""
    reg = catalog.get_registry()
    seen = 0
    for key, res in reg["resources"].items():
        for op, r in res["routes"].items():
            if r["api"] == "ers" and op.startswith("action:") and r["method"] != "GET":
                path = r["path"].replace("{", "").replace("}", "")
                want = not op.startswith("action:name:") or r["method"] == "DELETE"
                got = server._is_destructive("ise_ers_request", {"method": r["method"], "path": path})
                assert got == want, (key, op, r["method"], r["path"])
                seen += 1
    assert seen >= 40


# ── negative over-blocking (kills a template matcher where {x} spans '/') ──

@pytest.mark.parametrize("api,method,path", [
    ("ers", "PUT", "ers/config/endpoint/a/b/register"),             # deeper than the template
    ("ers", "PUT", "ers/config/endpoint/a/b/deregister"),
    ("ers", "PUT", "ers/config/endpoint/register/extra"),           # destructive prefix + more
    ("ers", "PUT", "ers/config/endpointgroup/register"),            # shares a prefix only
    ("openapi", "POST", "/api/v1/deployment/promote/extra"),
    ("openapi", "POST", "/api/v1/deployment/sync-node"),            # missing the {hostname}
    ("openapi", "POST", "/api/v1/deployment/sync-node/a/b"),        # two segments for one {x}
    ("openapi", "PUT", "/api/v1/deployment/node/a/b"),              # multi-segment {hostname}
    ("openapi", "POST", "/api/v1/deployment/node-group/a/b/add-node"),
    ("openapi", "PUT", "/api/v1/certs/system-certificate/h/a/b"),
    ("openapi", "PUT", "/api/v1/certs/system-certificate/h"),       # {id} missing
    ("openapi", "POST", "/api/v1/deployment"),                      # bare parent
    ("openapi", "GET", "/api/v1/deployment/promote"),               # method differs
])
def test_not_overblocked(api, method, path):
    assert not registry.is_destructive_call(api, method, path), (method, path)


def test_empty_segment_where_value_expected_is_not_a_template_match():
    # '{hostname}' needs a value; the empty segment collapses away, leaving a
    # path that is shorter than the template (not destructive).
    assert not registry.is_destructive_call("openapi", "POST", "/api/v1/deployment/sync-node/")
    assert not registry.is_destructive_call("openapi", "POST", "/api/v1/deployment/sync-node//")


def test_template_placeholder_is_single_segment_only():
    rx = registry._template_regex("/api/v1/x/{id}/go")
    assert rx.fullmatch("api/v1/x/abc/go")
    assert not rx.fullmatch("api/v1/x/a/b/go")
    assert not rx.fullmatch("api/v1/x//go")
    assert not rx.fullmatch("api/v1/x/go")


# ── normalisation defence in depth ──

@pytest.mark.parametrize("path", [
    "ers/config/endpoint/register.", "ers/config/endpoint/register..", "ers/config/endpoint/register ",
    "ers/config/endpoint/register%20", "ers/config/endpoint/register%2e",
    "ers/config/endpoint/register%00", "ers/config/endpoint/register\x00",
    "ers/config/endpoint/register\n", "ers/config/endpoint/%0aregister",
    "ers/config/endpoint/regi\x7fster",
])
def test_trailing_dot_space_and_control_chars_fail_closed(path):
    assert registry.is_destructive_call("ers", "PUT", path), path


def test_normalize_call_path_strips_trailing_dots_and_whitespace():
    assert registry.normalize_call_path("/ERS/Config/Endpoint./Register. /") == "ers/config/endpoint/register"
    assert registry.normalize_call_path("/a//b/./c/../d?x=1") == "a/b/d"


def test_control_char_is_destructive_even_for_unknown_route():
    assert registry.is_destructive_call("openapi", "GET", "/api/v1/repository\x00")
    assert registry.is_destructive_call("openapi", "GET", "/api/v1/repository%00")


@pytest.mark.parametrize("method", ["put", " PUT", "Put ", "\tPUT\n"])
def test_method_is_stripped_and_upcased(method):
    assert registry.is_destructive_call("ers", method, "ers/config/endpoint/register")
    assert server._is_destructive("ise_ers_request", {"method": method, "path": "ers/config/endpoint/register"})
    assert server._is_destructive("ise_openapi_request", {"method": method.replace("PUT", "post").replace("put", "POST").replace("Put", "Post"),
                                                           "path": "/api/v1/deployment/promote"})


# ── sanity floor / fail-closed index ──

def test_registry_with_no_destructive_ops_is_rejected_by_validator():
    thawed = catalog.thaw(catalog.get_registry())
    for e in thawed["resources"].values():
        e["destructive_ops"] = []
    with pytest.raises(ValueError, match="destructive operations"):
        catalog._validate_registry(thawed)


def test_gutted_registry_makes_gate_fail_closed(monkeypatch):
    thawed = catalog.thaw(catalog.get_registry())
    for e in thawed["resources"].values():
        e["destructive_ops"] = []
    monkeypatch.setattr(catalog, "get_registry", lambda: thawed)
    registry._destructive_index.cache_clear()
    try:
        with pytest.raises(registry.RegistryError):
            registry.is_destructive_call("ers", "GET", "ers/config/endpoint")
        assert server._is_destructive("ise_ers_request", {"method": "GET", "path": "ers/config/endpoint"})
    finally:
        monkeypatch.undo()
        registry._destructive_index.cache_clear()


def test_uncompilable_template_raises_not_skipped(monkeypatch):
    def boom(path):
        raise re.error("bad template")
    monkeypatch.setattr(registry, "_template_regex", boom)
    registry._destructive_index.cache_clear()
    try:
        with pytest.raises(registry.RegistryError, match="does not compile"):
            registry._destructive_index()
        assert server._is_destructive("ise_openapi_request", {"method": "GET", "path": "/api/v1/repository"})
    finally:
        monkeypatch.undo()
        registry._destructive_index.cache_clear()


@pytest.mark.parametrize("tool,path", [("ise_ers_request", "ers/config/notinregistry/1"),
                                       ("ise_openapi_request", "/api/v1/notinregistry/1")])
def test_padded_lowercase_delete_is_destructive_even_off_registry(tool, path):
    assert server._is_destructive(tool, {"method": " delete\t", "path": path})


@pytest.mark.parametrize("name,args", _GETS)
def test_state_changing_gets_are_ordinary_reads(stub, monkeypatch, name, args):
    assert not server._is_destructive(name, args)
    assert not server._is_write_call(name, args)
    r = _call(name, args)                      # read-only mode: passes the gate
    assert not r.is_error and stub == [name]
    monkeypatch.setenv("CISCO_ISE_MCP_ALLOW_DESTRUCTIVE", "1")
    r = _call(name, args)                      # no confirm needed either
    assert not r.is_error and stub == [name, name]


def test_no_openapi_or_ers_get_is_destructive_in_registry():
    reg = catalog.get_registry()
    seen = 0
    for e in reg["resources"].values():
        routes = list(e["routes"].items())
        for alt in (e.get("alternates") or {}).values():
            routes.extend(alt.items())
        for op, r in routes:
            if r["api"] in ("ers", "openapi") and r["method"] == "GET":
                assert op not in e["destructive_ops"], (op, r["path"])
                assert not registry.is_destructive_call(r["api"], "GET", r["path"].replace("{", "x").replace("}", ""))
                seen += 1
    assert seen > 300


def test_validator_rejects_a_destructive_get_route():
    thawed = catalog.thaw(catalog.get_registry())
    res = thawed["resources"]["acibindings"]
    res["destructive_ops"] = sorted(set(res["destructive_ops"]) | {"action:getall"})
    with pytest.raises(ValueError, match="GET route"):
        catalog._validate_registry(thawed)


def test_mnt_coa_get_remains_a_documented_legacy_destructive_exception():
    for name in ("ise_mnt_coa_reauth", "ise_mnt_coa_disconnect"):
        assert server._is_destructive(name, {})
    assert server._is_destructive("ise_mnt_request", {"method": "GET", "path": "/admin/API/mnt/CoA/Reauth/n/aa/0"})


@pytest.mark.parametrize("tool", ["ise_ers_request", "ise_openapi_request", "ise_mnt_request"])
@pytest.mark.parametrize("args", [
    {"method": 1, "path": "x"}, {"method": "GET", "path": None}, {"method": None, "path": None},
    {"method": ["PUT"], "path": "x"}, {"method": "GET", "path": 5},
])
def test_non_string_method_or_path_fails_closed(tool, args):
    assert server._is_destructive(tool, args)


@pytest.mark.parametrize("m,p", [(None, "x"), (1, "x"), ("GET", None), ("GET", 5), (b"PUT", "x"), ("GET", ["a"])])
def test_registry_non_string_inputs_fail_closed(m, p):
    assert registry.is_destructive_call("ers", m, p)


def test_mnt_request_method_is_stripped_and_upcased():
    # padded lowercase DELETE on a path outside the CoA/session-delete regex
    assert server._is_destructive("ise_mnt_request", {"method": " delete\t", "path": "/admin/API/mnt/Session/ActiveCount"})
