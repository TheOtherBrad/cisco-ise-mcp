"""Route-parity test (plan Phase 1, step 1.4; legacy map of section 9.4).

For every one of the 203 v1.1.x tools the route the registry resolves must equal
the tool's CURRENT (method, path template). The "current" side is computed from
independent sources, never from the registry's own routes:

* Open API tools -> ``catalog.get_openapi_index()`` (openapi_endpoints.json), the
  data ``openapi/tools_openapi.py::_resolve`` dispatches on.
* MnT tools      -> ``catalog.get_monitoring_index()`` (monitoring_endpoints.json).
* ERS tools      -> derived from ``catalog.get_ers_resources()`` exactly as
  ``openapi/tools.py::_crud`` / ``client.ers_*`` build the URL:
      list, search   GET    /ers/config/<path>
      get            GET    /ers/config/<path>/{id}
      get_by_name    GET    /ers/config/<path>/name/{name}
      create         POST   /ers/config/<path>
      update         PUT    /ers/config/<path>/{id}
      patch          PATCH  /ers/config/<path>/{id}
      delete         DELETE /ers/config/<path>/{id}
  The 8 generic ERS tools (ise_ers_list/get/get_by_name/search/create/update/
  patch/delete) take ``resource`` as an argument, so they are checked for EVERY
  catalog resource that advertises the operation (``ops[...]`` true). The typed
  tools ``ise_ers_{list,get,search}_<resource>`` are checked for their one resource.
  ``search`` maps to the registry ``list`` route (filter/sort are query params).
  For ERS tools the registry is asked with ``api="ers"`` (the legacy route), and
  also with the default precedence wherever that picks ERS.

Placeholder SPELLING (``{policyId}`` vs ``{id}``) is normalised: the registry
uses the spec's parameter names, the legacy tools use shorter ones. Literal
segments and placeholder positions must still match exactly, and every spelling
difference must be in ``_PLACEHOLDER_RENAMES`` so it cannot grow silently.
"""

from __future__ import annotations

import re

import pytest

from cisco_ise_mcp import catalog, registry, server

REG = catalog.get_registry()
LEGACY = REG["legacy_tools"]
ERS = catalog.get_ers_resources()
OPENAPI = catalog.get_openapi_index()
MNT = catalog.get_monitoring_index()
TOOL_NAMES = [t.name for t in server.all_tools()]

# Tools that have no registry route, each with the reason.
_META = "meta/deployment-management tool: no ISE route"
_DC = "Data Connect (SQL/JDBC): reports are not REST routes; registry has none"
_EXEMPT: dict[str, str] = {
    "ise_ers_resources": "meta: lists the ERS catalog, no ISE call",
    "ise_ers_request": "raw ERS passthrough: caller supplies method+path",
    "ise_openapi_request": "raw Open API passthrough: caller supplies method+path",
    "ise_mnt_request": "raw MnT passthrough: caller supplies method+path",
    **{n: _META for n in (
        "ise_capabilities", "ise_route", "ise_catalog_info", "ise_catalog_diff",
        "ise_list_deployments", "ise_add_deployment", "ise_update_deployment",
        "ise_remove_deployment", "ise_set_default_deployment", "ise_limits_status",
        "ise_test_deployment")},
    **{n: _DC for n in TOOL_NAMES if n.startswith("ise_dc_")},
}

# Pinned placeholder-name differences, keyed by (tool label, registry name, legacy
# name). The tool label is the tool name; for the generic ERS tools it is
# "<tool>(<resource>)" because one tool serves every resource. A pair that is not
# pinned for that exact tool fails, so a spelling change cannot hide behind
# another tool's pin. Exactly 40 entries (asserted below).
_PLACEHOLDER_RENAMES = {
    ('ise_ers_delete(byodportal)', 'portal-id', 'id'),
    ('ise_ers_delete(hotspotportal)', 'portal-id', 'id'),
    ('ise_ers_delete(mydeviceportal)', 'portal-id', 'id'),
    ('ise_ers_delete(selfregportal)', 'portal-id', 'id'),
    ('ise_ers_delete(sponsoredguestportal)', 'portal-id', 'id'),
    ('ise_ers_delete(sponsorportal)', 'portal-id', 'id'),
    ('ise_ers_get(byodportal)', 'portal-id', 'id'),
    ('ise_ers_get(hotspotportal)', 'portal-id', 'id'),
    ('ise_ers_get(mydeviceportal)', 'portal-id', 'id'),
    ('ise_ers_get(selfregportal)', 'portal-id', 'id'),
    ('ise_ers_get(service)', 'name', 'id'),
    ('ise_ers_get(sponsoredguestportal)', 'portal-id', 'id'),
    ('ise_ers_get(sponsorportal)', 'portal-id', 'id'),
    ('ise_ers_patch(hotspotportal)', 'portal-id', 'id'),
    ('ise_ers_patch(selfregportal)', 'portal-id', 'id'),
    ('ise_ers_update(byodportal)', 'portal-id', 'id'),
    ('ise_ers_update(hotspotportal)', 'portal-id', 'id'),
    ('ise_ers_update(mydeviceportal)', 'portal-id', 'id'),
    ('ise_ers_update(selfregportal)', 'portal-id', 'id'),
    ('ise_ers_update(sponsoredguestportal)', 'portal-id', 'id'),
    ('ise_ers_update(sponsorportal)', 'portal-id', 'id'),
    ('ise_openapi_radius_authentication_create', 'policyId', 'id'),
    ('ise_openapi_radius_authentication_list', 'policyId', 'id'),
    ('ise_openapi_radius_authorization_create', 'policyId', 'id'),
    ('ise_openapi_radius_authorization_list', 'policyId', 'id'),
    ('ise_openapi_radius_exception_list', 'policyId', 'id'),
    ('ise_openapi_radius_policy_set_delete', 'policyId', 'id'),
    ('ise_openapi_radius_policy_set_get', 'policyId', 'id'),
    ('ise_openapi_radius_policy_set_update', 'policyId', 'id'),
    ('ise_openapi_tacacs_authentication_list', 'policyId', 'id'),
    ('ise_openapi_tacacs_authorization_list', 'policyId', 'id'),
    ('ise_openapi_tacacs_policy_set_delete', 'policyId', 'id'),
    ('ise_openapi_tacacs_policy_set_get', 'policyId', 'id'),
    ('ise_openapi_tacacs_policy_set_update', 'policyId', 'id'),
    ('ise_openapi_radius_condition_get', 'conditionId', 'id'),
    ('ise_openapi_repo_delete', 'repositoryName', 'name'),
    ('ise_openapi_repo_get', 'repositoryName', 'name'),
    ('ise_openapi_repo_list_files', 'repositoryName', 'name'),
    ('ise_openapi_repo_update', 'repositoryName', 'name'),
    ('ise_openapi_task_get', 'taskId', 'id'),
}


_ERS_OP_ROUTE = {  # generic/typed action -> (registry operation, method, suffix)
    "list": ("list", "GET", ""),
    "search": ("list", "GET", ""),
    "get": ("get", "GET", "/{id}"),
    "get_by_name": ("get_by_name", "GET", "/name/{name}"),
    "create": ("create", "POST", ""),
    "update": ("update", "PUT", "/{id}"),
    "patch": ("patch", "PATCH", "/{id}"),
    "delete": ("delete", "DELETE", "/{id}"),
}
_GENERIC_ERS = {f"ise_ers_{a}" for a in _ERS_OP_ROUTE}
_TYPED_ERS = re.compile(r"^ise_ers_(list|get|search)_(.+)$")


def _is_typed_ers(name: str) -> bool:
    """Typed ise_ers_<action>_<resource>; the generic tools (incl. get_by_name) are not."""
    return name not in _GENERIC_ERS and name not in _EXEMPT and bool(_TYPED_ERS.match(name))
_PINS_USED: set = set()
_PH = re.compile(r"\{([^}]+)\}")


def _norm(path: str) -> str:
    return _PH.sub("{}", path)


def _spellings(reg_path: str, legacy_path: str) -> set[tuple[str, str]]:
    return set(zip(_PH.findall(reg_path), _PH.findall(legacy_path)))


def _assert_same_route(route: registry.Route, method: str, path: str, what: str):
    assert route.method == method, f"{what}: method {route.method} != {method}"
    assert _norm(route.path) == _norm(path), f"{what}: {route.path} != {path}"
    tool = what.split(" [")[0]
    diff = {(tool,) + p for p in _spellings(route.path, path) if p[0] != p[1]}
    assert diff <= _PLACEHOLDER_RENAMES, f"{what}: unpinned placeholder rename {diff}"
    _PINS_USED.update(diff)


def _ers_expected(res_key: str, action: str) -> tuple[str, str]:
    op, method, suffix = _ERS_OP_ROUTE[action]
    return method, f"/ers/config/{ERS[res_key]['path']}{suffix}"


def _check_ers(res_key: str, action: str, what: str):
    op = _ERS_OP_ROUTE[action][0]
    method, path = _ers_expected(res_key, action)
    r = registry.resolve(res_key, op, api="ers")
    assert r.api == "ers"
    _assert_same_route(r, method, path, what + " [api=ers]")
    default = registry.resolve(res_key, op)
    if default.api == "ers":  # precedence picked ERS: must equal legacy too
        _assert_same_route(default, method, path, what + " [default]")
    else:                      # Open API chosen: the ERS override must stay reachable
        assert default.api == "openapi"


# ---------------------------------------------------------------------------
# Classification: every tool is mapped or exempt, exactly once
# ---------------------------------------------------------------------------
def _classify(name: str) -> str:
    if name in _EXEMPT:
        return "exempt"
    if name in _GENERIC_ERS or _is_typed_ers(name):
        return "ers"
    if name.startswith("ise_openapi_") and name[len("ise_openapi_"):] in OPENAPI:
        return "openapi"
    if name.startswith("ise_mnt_") and name[len("ise_mnt_"):] in MNT:
        return "mnt"
    return "unclassified"


def test_tool_count_is_203_and_unique():
    assert len(TOOL_NAMES) == 203
    assert len(set(TOOL_NAMES)) == 203


def test_every_tool_is_mapped_or_exempt():
    kinds = {n: _classify(n) for n in TOOL_NAMES}
    assert [n for n, k in kinds.items() if k == "unclassified"] == []
    counts = {k: sum(1 for v in kinds.values() if v == k)
              for k in ("ers", "openapi", "mnt", "exempt")}
    assert counts == {"ers": 80, "openapi": 65, "mnt": 16, "exempt": 42}
    assert sum(counts.values()) == 203
    assert set(_EXEMPT) <= set(TOOL_NAMES), "stale exemption entry"
    assert len(_EXEMPT) == 42


def test_legacy_map_covers_exactly_the_openapi_and_mnt_tools():
    assert set(LEGACY) == set(OPENAPI) | set(MNT)
    assert len(LEGACY) == 81
    for entry in LEGACY.values():
        assert set(entry) == {"resource", "route"}


# ---------------------------------------------------------------------------
# Parity
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("key", sorted(OPENAPI))
def test_openapi_tool_parity(key):
    legacy = LEGACY[key]
    cur = OPENAPI[key]
    r = registry.resolve(legacy["resource"], legacy["route"])
    assert r.api == "openapi"
    _assert_same_route(r, cur["method"].upper(), cur["path"], f"ise_openapi_{key}")


@pytest.mark.parametrize("key", sorted(MNT))
def test_mnt_tool_parity(key):
    legacy = LEGACY[key]
    cur = MNT[key]
    r = registry.resolve(legacy["resource"], legacy["route"])
    assert r.api == "mnt"
    _assert_same_route(r, cur["method"].upper(), cur["path"], f"ise_mnt_{key}")


@pytest.mark.parametrize("name", sorted(_GENERIC_ERS))
def test_generic_ers_tool_parity_over_every_resource(name):
    action = name[len("ise_ers_"):]
    checked = 0
    for res_key, meta in sorted(ERS.items()):
        if not meta["ops"].get(_ERS_OP_ROUTE[action][0]):
            continue
        _check_ers(res_key, action, f"{name}({res_key})")
        checked += 1
    assert checked > 0


@pytest.mark.parametrize("name", sorted(n for n in TOOL_NAMES if _is_typed_ers(n)))
def test_typed_ers_tool_parity(name):
    action, res_key = _TYPED_ERS.match(name).groups()
    assert res_key in ERS, f"{name}: resource not in ERS catalog"
    _check_ers(res_key, action, name)


def test_openapi_default_resources_keep_ers_route():
    """Where precedence picks Open API (endpoint, adminuser, node, systemcertificate),
    api='ers' must still resolve to the current ERS route for every advertised ERS op."""
    for key in ("endpoint", "adminuser", "node", "systemcertificate"):
        advertised = [a for a in _ERS_OP_ROUTE if ERS[key]["ops"].get(_ERS_OP_ROUTE[a][0])]
        assert advertised, key
        for action in advertised:
            _check_ers(key, action, f"{key}.{action}")
    for key in ("endpoint", "adminuser", "node"):
        assert registry.resolve(key, "list").api == "openapi"   # default is Open API
        assert registry.resolve(key, "list", api="ers").api == "ers"
    # systemcertificate: ERS only advertises create; its list is Open API only
    assert ERS["systemcertificate"]["ops"] == {
        **{k: False for k in ERS["systemcertificate"]["ops"]}, "create": True}
    assert registry.resolve("systemcertificate", "list").api == "openapi"


def test_placeholder_pins_are_exact():
    """Run every parity check, then require that every pin was actually used (no stale pins)."""
    for k in sorted(OPENAPI):
        test_openapi_tool_parity(k)
    for k in sorted(MNT):
        test_mnt_tool_parity(k)
    for n in sorted(_GENERIC_ERS):
        test_generic_ers_tool_parity_over_every_resource(n)
    for n in TOOL_NAMES:
        if _is_typed_ers(n):
            test_typed_ers_tool_parity(n)
    assert len(_PLACEHOLDER_RENAMES) == 40
    assert _PINS_USED == _PLACEHOLDER_RENAMES


def test_placeholder_rename_is_pinned_per_tool_not_globally():
    """Regression for QC mutation M9: a rename pinned for one tool must not excuse another."""
    r = registry.resolve("trusted_certificate", "delete")
    legacy = OPENAPI["cert_trusted_delete"]
    _assert_same_route(r, "DELETE", legacy["path"], "ise_openapi_cert_trusted_delete")
    mutated = catalog.thaw(REG)
    mutated["resources"]["trusted_certificate"]["routes"]["delete"]["path"] = \
        r.path.replace(r.placeholders[-1], "name")
    bad = registry.resolve("trusted_certificate", "delete", registry=mutated)
    assert bad.placeholders[-1] == "name"
    with pytest.raises(AssertionError, match="unpinned placeholder rename"):
        _assert_same_route(bad, "DELETE", legacy["path"], "ise_openapi_cert_trusted_delete")
    # ('name','id') is pinned for ise_ers_get(service) only
    assert ("ise_ers_get(service)", "name", "id") in _PLACEHOLDER_RENAMES
    assert ("ise_openapi_cert_trusted_delete", "name", "id") not in _PLACEHOLDER_RENAMES
