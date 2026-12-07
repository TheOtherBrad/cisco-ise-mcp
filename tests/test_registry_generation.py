"""Phase 1 / Slice A: unified registry generation (scripts/refresh_catalog.py).

Offline only: builds from the local iseapi_yaml specs, the three legacy catalog
JSONs and catalog/registry_overrides.json. Nothing here touches the network.
"""

import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
CATALOG = ROOT / "src" / "cisco_ise_mcp" / "catalog"
SCRIPT = ROOT / "scripts" / "refresh_catalog.py"


def _load_script():
    spec = importlib.util.spec_from_file_location("refresh_catalog_under_test", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


rc = _load_script()


@pytest.fixture(scope="module")
def reg():
    return rc.build_registry()


def _all_routes(reg):
    for key, res in reg["resources"].items():
        for name, r in res["routes"].items():
            yield key, name, r
        for alts in (res.get("alternates") or {}).values():
            for name, r in alts.items():
                yield key, name, r


def _legacy(name):
    return json.loads((CATALOG / name).read_text(encoding="utf-8"))


# ---------------------------------------------------------------- determinism

def test_generation_is_deterministic(reg):
    a = rc.dump_registry(reg)
    b = rc.dump_registry(rc.build_registry())
    assert a == b
    assert json.dumps(json.loads(a), indent=2, ensure_ascii=False, sort_keys=True) + "\n" == a


def test_no_timestamps_or_volatile_fields(reg):
    text = rc.dump_registry(reg)
    assert "generated_utc" not in text
    assert not re.search(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}", text)


def test_committed_registry_matches_generator(reg):
    committed = (CATALOG / "registry.json").read_text(encoding="utf-8")
    assert committed == rc.dump_registry(reg), \
        "registry.json is stale: run scripts/refresh_catalog.py --registry-only"


# --------------------------------------------------------------------- shape

def test_top_level_schema(reg):
    for k in ("schema_version", "ise_version", "sources", "aliases", "resources",
              "operations", "legacy_tools", "reports", "report_redirects", "stats"):
        assert k in reg
    assert reg["schema_version"] == 1
    assert reg["reports"]["api"] == "dataconnect" and reg["reports"]["views"]


def test_every_route_has_api_method_path_query(reg):
    n = 0
    for key, name, r in _all_routes(reg):
        n += 1
        assert r["api"] in ("openapi", "ers", "mnt"), (key, name)
        assert r["method"] in ("GET", "POST", "PUT", "PATCH", "DELETE"), (key, name)
        assert r["path"].startswith("/"), (key, name)
        assert isinstance(r["query"], list), (key, name)
    assert n > 900
    rc.validate_registry(reg)


def test_resource_shape(reg):
    for key, res in reg["resources"].items():
        assert res["family"] in ("config", "policy", "system", "session"), key
        assert isinstance(res["label"], str) and res["label"], key
        assert res["routes"], key
        for n in res["destructive_ops"]:
            assert n in res["routes"], (key, n)


def test_precedence_and_fallback(reg):
    ep = reg["resources"]["endpoint"]
    assert ep["routes"]["list"]["api"] == "openapi"          # Open API > ERS
    assert ep["routes"]["get_by_name"]["api"] == "ers"        # only ERS has it
    assert ep["alternates"]["ers"]["list"]["path"] == "/ers/config/endpoint"
    assert ep["fallback"] == {"api": "ers", "path": "/ers/config/endpoint"}
    for n in ("register", "deregister", "getrejectedendpoints", "releaserejectedendpoint"):
        assert ep["routes"][f"action:{n}"]["api"] == "ers"    # ERS-only actions pinned
    assert reg["resources"]["networkdevice"]["routes"]["list"]["api"] == "ers"
    assert reg["resources"]["authorizationprofile"]["routes"]["list"]["api"] == "openapi"
    assert reg["resources"]["authorizationprofile"]["routes"]["create"]["api"] == "ers"


def test_sessions_are_mnt_and_reports_dataconnect(reg):
    sess = reg["resources"]["session"]
    assert sess["family"] == "session"
    assert all(r["api"] == "mnt" for r in sess["routes"].values())
    assert reg["reports"]["api"] == "dataconnect"
    assert "radius_authentications" in reg["reports"]["views"]


def test_query_params_recorded(reg):
    q = reg["resources"]["endpoint"]["routes"]["list"]["query"]
    assert {"page", "size", "sort", "sortBy", "filter", "filterType"} <= set(q)
    ers_q = reg["resources"]["endpoint"]["alternates"]["ers"]["list"]["query"]
    assert {"page", "size", "filter", "sortasc", "sortdsc"} <= set(ers_q)
    # policy.yaml declares no query parameters at all (plan 3.4)
    assert reg["resources"]["network_access_policy_set"]["routes"]["list"]["query"] == []


# ------------------------------------------------------- path normalization

def test_deployment_paths_get_api_v1_prefix(reg):
    node = reg["resources"]["node"]
    assert node["routes"]["list"]["path"] == "/api/v1/deployment/node"
    assert node["routes"]["get"]["path"] == "/api/v1/deployment/node/{hostname}"
    assert reg["resources"]["node_group"]["routes"]["list"]["path"] == \
        "/api/v1/deployment/node-group"
    for _, _, r in _all_routes(reg):
        if r["api"] == "openapi":
            assert r["path"].startswith("/api/v1/"), r["path"]
            assert not r["path"].endswith("/") and "//" not in r["path"], r["path"]


def test_norm_spec_path_helper():
    assert rc._norm_spec_path("/deployment/node/", "/api/v1") == "/api/v1/deployment/node"
    assert rc._norm_spec_path("/api/v1/endpoint", "/api/v1") == "/api/v1/endpoint"
    assert rc._norm_spec_path("/Session/ActiveCount") == "/Session/ActiveCount"


# ------------------------------------------------------------------ overrides

def test_aliases_applied(reg):
    assert reg["aliases"]["repo"] == "repository"
    assert reg["aliases"]["cert_system"] == "system_certificate"
    for alias, target in reg["aliases"].items():
        assert target in reg["resources"], alias
        assert alias not in reg["resources"], alias


def test_min_version_and_ers_only_actions_applied(reg):
    assert reg["resources"]["endpoint"]["min_version"] == {"openapi": "3.2"}
    assert reg["resources"]["profilerprofile"]["min_version"] == {"openapi": "3.4"}
    assert reg["resources"]["profilerprofile"]["fallback"]["api"] == "ers"


def test_sample_payloads_and_mnt_names_applied(reg):
    assert "mac" in reg["resources"]["endpoint"]["sample_payloads"]["create"]
    sess = reg["resources"]["session"]["routes"]
    for n in ("lookup:active_count", "lookup:by_mac", "lookup:by_session_id",
              "action:coa_reauth", "action:coa_disconnect",
              "action:delete_by_mac", "action:delete_by_session_id"):
        assert n in sess, n
    assert reg["report_redirects"]["mnt:lookup:auth_list"] == "radius_authentications"


def test_overrides_are_applied_after_generation_and_validated(tmp_path):
    ov = json.loads((CATALOG / "registry_overrides.json").read_text(encoding="utf-8"))
    ov["aliases"]["bogus"] = "no_such_resource"
    p = tmp_path / "ov.json"
    p.write_text(json.dumps(ov), encoding="utf-8")
    with pytest.raises(ValueError, match="unknown resource"):
        rc.build_registry(p)
    ov["aliases"].pop("bogus")
    ov["min_version"]["endpoint"] = {"openapi": "9.9"}
    p.write_text(json.dumps(ov), encoding="utf-8")
    assert rc.build_registry(p)["resources"]["endpoint"]["min_version"] == {"openapi": "9.9"}


# ------------------------------------------------- destructive classification

def _server_consts():
    """The runtime sets/regexes (imported, never exec'd)."""
    from cisco_ise_mcp import server
    return {n: getattr(server, n) for n in (
        "_DESTRUCTIVE_OPENAPI_POST", "_DESTRUCTIVE_OPENAPI_PATH",
        "_DESTRUCTIVE_MNT_TOOLS", "_DESTRUCTIVE_MNT_PATH")}


def test_destructive_regexes_match_server():
    ns = _server_consts()
    assert rc._DESTRUCTIVE_OPENAPI_PATH_RE.pattern == ns["_DESTRUCTIVE_OPENAPI_PATH"].pattern
    assert rc._DESTRUCTIVE_MNT_PATH_RE.pattern == ns["_DESTRUCTIVE_MNT_PATH"].pattern


def test_destructive_sets_reflected(reg):
    ns = _server_consts()
    ops = reg["operations"]
    for tool in ns["_DESTRUCTIVE_OPENAPI_POST"]:
        assert ops[tool]["destructive"] is True, tool
        assert reg["legacy_tools"][tool]["route"] in \
            reg["resources"][reg["legacy_tools"][tool]["resource"]]["routes"]
    for tool in ns["_DESTRUCTIVE_MNT_TOOLS"]:
        res, route = (reg["legacy_tools"][tool][k] for k in ("resource", "route"))
        assert route in reg["resources"][res]["destructive_ops"], tool


def test_every_destructive_legacy_tool_is_destructive_in_registry(reg):
    oa = {e["tool"]: e for e in _legacy("openapi_endpoints.json")}
    mnt = {e["tool"]: e for e in _legacy("monitoring_endpoints.json")}
    ns = _server_consts()
    for tool, e in oa.items():
        legacy = e["method"] == "DELETE" or tool in ns["_DESTRUCTIVE_OPENAPI_POST"]
        m = reg["legacy_tools"][tool]
        got = m["route"] in reg["resources"][m["resource"]]["destructive_ops"] \
            or reg["operations"].get(tool, {}).get("destructive", False)
        assert got or not legacy, tool
    for tool, e in mnt.items():
        legacy = "delete" in tool or tool in ns["_DESTRUCTIVE_MNT_TOOLS"]
        m = reg["legacy_tools"][tool]
        assert (m["route"] in reg["resources"][m["resource"]]["destructive_ops"]) == legacy, tool


# ---------------------------------------------- nothing dropped vs legacy JSONs

def _norm(path):
    return rc._seg_template(path)


def _route_index(reg):
    idx = {}
    for _, _, r in _all_routes(reg):
        idx.setdefault((r["api"], r["method"], _norm(r["path"])), r)
    return idx


def test_no_ers_route_dropped(reg):
    idx = _route_index(reg)
    miss = []
    for key, res in _legacy("ers_resources.json").items():
        base = f"/ers/config/{res['path']}"
        want = []
        o = res["ops"]
        if o["list"]: want.append(("GET", base))
        if o["create"]: want.append(("POST", base))
        if o["get"]: want.append(("GET", base + "/{id}"))
        if o["update"]: want.append(("PUT", base + "/{id}"))
        if o["delete"]: want.append(("DELETE", base + "/{id}"))
        if o["patch"]: want.append(("PATCH", base + "/{id}"))
        if o["get_by_name"]: want.append(("GET", base + "/name/{name}"))
        for a in res["actions"]:
            want.append(("*", f"{base}/{a}"))
        for method, path in want:
            if method == "*":
                if not any(k[0] == "ers" and k[2] == _norm(path) for k in idx):
                    miss.append((key, path))
            elif ("ers", method, _norm(path)) not in idx:
                miss.append((key, method, path))
    assert not miss, miss


def test_no_openapi_or_mnt_route_dropped(reg):
    idx = _route_index(reg)
    miss = []
    for e in _legacy("openapi_endpoints.json"):
        if ("openapi", e["method"], _norm(e["path"])) not in idx:
            miss.append(e["tool"])
    for e in _legacy("monitoring_endpoints.json"):
        if ("mnt", e["method"], _norm(e["path"])) not in idx:
            miss.append(e["tool"])
    assert not miss, miss


def test_legacy_tool_map_is_complete_and_resolves(reg):
    legacy = [e["tool"] for e in _legacy("openapi_endpoints.json")] + \
             [e["tool"] for e in _legacy("monitoring_endpoints.json")]
    assert len(legacy) == 81
    assert set(legacy) == set(reg["legacy_tools"])
    by_tool = {e["tool"]: e for e in
               _legacy("openapi_endpoints.json") + _legacy("monitoring_endpoints.json")}
    for tool, m in reg["legacy_tools"].items():
        r = reg["resources"][m["resource"]]["routes"][m["route"]]
        e = by_tool[tool]
        assert r["method"] == e["method"], tool
        assert _norm(r["path"]) == _norm(e["path"]), tool


def test_every_spec_operation_is_in_registry(reg):
    idx = _route_index(reg)
    n_spec = 0
    seen = set()
    for f in sorted(rc.OPENAPI_DIR.glob("*.yaml")):
        for o in rc._read_spec_ops(f, "/api/v1"):
            if (o["method"], o["path"]) in seen:
                continue
            seen.add((o["method"], o["path"]))
            n_spec += 1
            assert ("openapi", o["method"], _norm(o["path"])) in idx, o
    for o in rc._read_spec_ops(rc.ERS_SPEC, ""):
        n_spec += 1
        assert ("ers", o["method"], _norm("/ers/config" + o["path"])) in idx, o
    for o in rc._read_spec_ops(rc.MONITORING_SPEC, ""):
        n_spec += 1
        assert ("mnt", o["method"], _norm("/admin/API/mnt" + o["path"])) in idx, o
    assert n_spec <= sum(1 for _ in _all_routes(reg))


# ------------------------------------------------------ fix round 1 additions

def test_unknown_top_level_override_key_rejected(tmp_path):
    ov = json.loads((CATALOG / "registry_overrides.json").read_text(encoding="utf-8"))
    assert "REPLACE_ME" not in ov
    ov["REPLACE_ME"] = None
    p = tmp_path / "ov.json"
    p.write_text(json.dumps(ov), encoding="utf-8")
    with pytest.raises(ValueError, match="unknown top-level key"):
        rc._load_overrides(p)


def _two_sided():
    o = {"routes": {"list": {"api": "openapi", "method": "GET", "path": "/api/v1/x", "query": []},
                    "oa_only": {"api": "openapi", "method": "GET", "path": "/api/v1/x/a", "query": []}},
         "_specs": {"x.yaml"}}
    e = {"routes": {"list": {"api": "ers", "method": "GET", "path": "/ers/config/x", "query": []},
                    "ers_only": {"api": "ers", "method": "GET", "path": "/ers/config/x/b", "query": []}},
         "_ers_seg": "x", "_specs": {"ERS_APIs.yaml"}}
    return o, e


def test_merge_unpinned_prefers_openapi():
    o, e = _two_sided()
    m = rc._merge_resource("x", o, e, set())
    assert m["routes"]["list"]["api"] == "openapi"
    assert m["alternates"]["ers"]["list"]["api"] == "ers"
    assert m["routes"]["oa_only"]["api"] == "openapi" and m["routes"]["ers_only"]["api"] == "ers"


def test_merge_pinned_ers_only_wins():
    o, e = _two_sided()
    m = rc._merge_resource("x", o, e, {"list"})
    assert m["routes"]["list"]["api"] == "ers"
    assert m["alternates"]["openapi"]["list"]["api"] == "openapi"
    assert "ers" not in m["alternates"]


def test_ers_only_override_decides_winner_in_build(tmp_path):
    ov = json.loads((CATALOG / "registry_overrides.json").read_text(encoding="utf-8"))
    assert rc.build_registry()["resources"]["endpoint"]["routes"]["list"]["api"] == "openapi"
    ov["ers_only_actions"]["endpoint"].append("list")
    p = tmp_path / "ov.json"
    p.write_text(json.dumps(ov), encoding="utf-8")
    ep = rc.build_registry(p)["resources"]["endpoint"]
    assert ep["routes"]["list"]["api"] == "ers"
    assert ep["alternates"]["openapi"]["list"]["path"] == "/api/v1/endpoint"


_SPEC = """openapi: 3.0.3
info: {{title: t, version: '1'}}
paths:
  /api/v1/foo:
    get:
      parameters:
        - {{name: {q}, in: query, schema: {{type: string}}}}
      responses: {{'200': {{description: ok}}}}
"""


def test_duplicate_spec_operation_first_sorted_wins(tmp_path):
    (tmp_path / "a.yaml").write_text(_SPEC.format(q="fromA"), encoding="utf-8")
    (tmp_path / "b.yaml").write_text(_SPEC.format(q="fromB"), encoding="utf-8")
    res = rc._openapi_resources(tmp_path)
    assert list(res["foo"]["routes"]) == ["list"]          # no list@... clash copy
    assert res["foo"]["routes"]["list"]["query"] == ["fromA"]
    assert res["foo"]["_specs"] == {"a.yaml"}


def test_find_route_matches_method_and_path():
    g = {"method": "GET", "path": "/p/{id}", "api": "openapi", "query": []}
    d = {"method": "DELETE", "path": "/p/{id}", "api": "openapi", "query": []}
    resources = {"r": {"routes": {"a_get": g, "b_delete": d}}}
    assert rc._find_route(resources, "DELETE", "/p/{id}")[1] == "b_delete"
    assert rc._find_route(resources, "GET", "/p/{id}")[1] == "a_get"
    assert rc._find_route(resources, "PUT", "/p/{id}") is None
    assert rc._find_route(resources, "GET", "/p") is None


_RUNTIME_TOOL = {"ers": "ise_ers_request", "openapi": "ise_openapi_request",
                 "mnt": "ise_mnt_request"}


def _oracle_violations(reg):
    """Routes the RUNTIME gate calls destructive that the registry does not."""
    from cisco_ise_mcp import server
    bad = []
    for key, res in reg["resources"].items():
        for name, r in res["routes"].items():
            alts = [(name, r)] + [(name, a[name]) for a in (res.get("alternates") or {}).values()
                                  if name in a]
            for n, route in alts:
                args = {"method": route["method"], "path": route["path"]}
                if server._is_destructive(_RUNTIME_TOOL[route["api"]], args) \
                        and n not in res["destructive_ops"]:
                    bad.append((key, n, route["api"], route["method"], route["path"]))
    return bad


def test_registry_never_looser_than_runtime_gate(reg):
    assert _oracle_violations(reg) == []
    assert _oracle_violations(json.loads((CATALOG / "registry.json").read_text())) == []


def test_oracle_detects_downgraded_generator(monkeypatch):
    """Downgrading ERS DELETE in the generator must trip the independent oracle."""
    real = rc._is_destructive_route
    monkeypatch.setattr(rc, "_is_destructive_route",
                        lambda api, r, op="": False if api == "ers" else real(api, r, op))
    bad = _oracle_violations(rc.build_registry())
    assert any(b[2] == "ers" and b[3] == "DELETE" for b in bad)


def test_unsafe_writes_are_destructive_and_no_get_overrides(reg):
    ov = json.loads((CATALOG / "registry_overrides.json").read_text(encoding="utf-8"))
    assert ov["_known_runtime_gaps"]
    assert "read_only_unsafe_gets" not in ov          # owner ruling: GETs are never destructive
    assert len(ov["destructive_unsafe_writes"]) == 33
    for spec in ov["destructive_unsafe_writes"]:
        assert spec["method"] != "GET"
        hit = rc._find_route(reg["resources"], spec["method"], spec["path"])
        assert hit is not None, spec
        key, name, _ = hit
        assert name in reg["resources"][key]["destructive_ops"], spec


def test_generator_rejects_a_get_override(tmp_path):
    ov = json.loads((CATALOG / "registry_overrides.json").read_text(encoding="utf-8"))
    ov["destructive_unsafe_writes"].append({"method": "GET", "path": "/ers/config/acibindings/getall"})
    f = tmp_path / "ov.json"
    f.write_text(json.dumps(ov))
    with pytest.raises(ValueError, match="never destructive"):
        rc.build_registry(f)


def test_ers_non_get_actions_are_destructive_but_plain_crud_is_not(reg):
    """Owner ruling: ERS non-GET action:* routes are destructive; create/update/by-name CRUD are not."""
    ep = reg["resources"]["endpoint"]
    for op in ("action:register", "action:deregister", "action:releaserejectedendpoint"):
        assert op in ep["destructive_ops"], op
    for op in ("create", "update", "get", "list"):
        assert op not in ep["destructive_ops"], op
    n_actions = 0
    for key, res in reg["resources"].items():
        for op, r in res["routes"].items():
            if r["api"] == "ers" and op.startswith("action:") and r["method"] != "GET":
                n_actions += 1
                assert (op in res["destructive_ops"]) == (not op.startswith("action:name:")
                                                          or r["method"] == "DELETE"), (key, op)
    assert n_actions >= 40


def test_write_registry_is_atomic(tmp_path):
    out = tmp_path / "registry.json"
    assert rc.write_registry(out) == out
    assert out.read_text(encoding="utf-8") == (CATALOG / "registry.json").read_text(encoding="utf-8")
    assert list(tmp_path.iterdir()) == [out]
