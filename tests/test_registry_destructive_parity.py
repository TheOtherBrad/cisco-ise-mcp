"""Destructive-parity test (plan Phase 1 step 1.5, tightened by the follow-up ruling).

The runtime gate in server.py (``_is_destructive``) and the registry must agree
on EVERY route: server.py derives its Open API / ERS classification from the
registry (``registry.is_destructive_call``) on top of the legacy path regexes, so
there are no longer any "registry stricter than runtime" exemptions. The routes
that only the registry classifies (overrides ``destructive_unsafe_writes``
(Open API / ERS GETs are never destructive) are pinned EXACTLY so the list cannot silently
grow or shrink.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cisco_ise_mcp import catalog, registry, server

REG = catalog.get_registry()
OVERRIDES = json.loads(
    (Path(catalog.__file__).parent / "registry_overrides.json").read_text(encoding="utf-8"))

OVERRIDE_ROUTES = {(r["method"], r["path"])
            for sec in ("destructive_unsafe_writes",)
            for r in OVERRIDES[sec]}

# Routes that ONLY the registry (not the legacy path regexes) classifies as destructive; the
# runtime gate consults the registry for them. Pinned: 33 POST/PUT routes (no GETs).
REGISTRY_ONLY_ROUTES = {  # (resource, operation, method, path)
    ('certs_ise_root_ca_regenerate', 'create', 'POST', '/api/v1/certs/ise-root-ca/regenerate'),
    ('certs_renew_certificate', 'create', 'POST', '/api/v1/certs/renew-certificate'),
    ('certs_signed_certificate_bind', 'create', 'POST', '/api/v1/certs/signed-certificate/bind'),
    ('csr', 'action:intermediate_ca', 'POST', '/api/v1/certs/certificate-signing-request/intermediate-ca'),
    ('csr', 'create', 'POST', '/api/v1/certs/certificate-signing-request'),
    ('deployment_pan_ha', 'update', 'PUT', '/api/v1/deployment/pan-ha'),
    ('deployment_primary', 'create', 'POST', '/api/v1/deployment/primary'),
    ('deployment_promote', 'create', 'POST', '/api/v1/deployment/promote'),
    ('deployment_standalone', 'create', 'POST', '/api/v1/deployment/standalone'),
    ('deployment_sync_node', 'action:post', 'POST', '/api/v1/deployment/sync-node/{hostname}'),
    ('exim_import_posture', 'action:complete_import', 'POST', '/api/v1/exim/import/posture/complete-import'),
    ('exim_import_posture', 'create', 'POST', '/api/v1/exim/import/posture'),
    ('exim_import_posture_rollback', 'create', 'POST', '/api/v1/exim/import/posture/rollback'),
    ('license_system_register', 'create', 'POST', '/api/v1/license/system/register'),
    ('node', 'create', 'POST', '/api/v1/deployment/node'),
    ('node', 'update', 'PUT', '/api/v1/deployment/node/{hostname}'),
    ('node_group', 'action:add_node', 'POST', '/api/v1/deployment/node-group/{nodeGroupName}/add-node'),
    ('node_group', 'action:remove_node', 'POST', '/api/v1/deployment/node-group/{nodeGroupName}/remove-node'),
    ('node_group', 'create', 'POST', '/api/v1/deployment/node-group'),
    ('node_group', 'update', 'PUT', '/api/v1/deployment/node-group/{nodeGroupName}'),
    ('rollback_patch_rollback', 'action:pre_checks', 'POST', '/api/v1/rollback/patch-rollback/pre-checks'),
    ('rollback_patch_rollback', 'create', 'POST', '/api/v1/rollback/patch-rollback'),
    ('stop_replication', 'update', 'PUT', '/api/v1/stop-replication'),
    ('system_certificate', 'action:generate_selfsigned_certificate', 'POST', '/api/v1/certs/system-certificate/generate-selfsigned-certificate'),
    ('system_certificate', 'create', 'POST', '/ers/config/systemcertificate'),
    ('system_certificate', 'update', 'PUT', '/api/v1/certs/system-certificate/{hostName}/{id}'),
    ('trustsec_coa_push', 'update', 'PUT', '/api/v1/trustsec/coa/push'),
    ('trustsec_virtualnetwork_bulk_delete', 'create', 'POST', '/api/v1/trustsec/virtualnetwork/bulk/delete'),
    ('upgrade_patch_patch_install', 'action:pre_checks', 'POST', '/api/v1/upgrade-patch/patch-install/pre-checks'),
    ('upgrade_patch_patch_install', 'create', 'POST', '/api/v1/upgrade-patch/patch-install'),
    ('upgrade_proceed_initiate_upgrade', 'create', 'POST', '/api/v1/upgrade/proceed/initiate-upgrade'),
    ('upgrade_stage_cancel_stage', 'create', 'POST', '/api/v1/upgrade/stage/cancel-stage'),
    ('upgrade_stage_start_stage', 'create', 'POST', '/api/v1/upgrade/stage/start-stage'),
}

# Pinned: 33 unsafe writes (state-changing GETs are NOT destructive by owner ruling). Adding to either list in the
# overrides file requires a conscious edit here.
EXPECTED_OVERRIDES = 33
UNSAFE_WRITE_PATHS = {
    "/api/v1/upgrade-patch/patch-install", "/api/v1/upgrade-patch/patch-install/pre-checks",
    "/api/v1/rollback/patch-rollback", "/api/v1/rollback/patch-rollback/pre-checks",
    "/api/v1/upgrade/proceed/initiate-upgrade", "/api/v1/upgrade/stage/start-stage",
    "/api/v1/upgrade/stage/cancel-stage", "/api/v1/exim/import/posture",
    "/api/v1/exim/import/posture/complete-import", "/api/v1/exim/import/posture/rollback",
    "/api/v1/trustsec/virtualnetwork/bulk/delete", "/api/v1/certs/ise-root-ca/regenerate",
    "/api/v1/certs/renew-certificate", "/api/v1/certs/signed-certificate/bind",
    "/api/v1/deployment/promote", "/api/v1/deployment/sync-node/{hostname}",
    "/api/v1/license/system/register", "/api/v1/trustsec/coa/push", "/api/v1/stop-replication",
    # deployment topology
    "/api/v1/deployment/node", "/api/v1/deployment/node/{hostname}",
    "/api/v1/deployment/primary", "/api/v1/deployment/standalone", "/api/v1/deployment/pan-ha",
    "/api/v1/deployment/node-group", "/api/v1/deployment/node-group/{nodeGroupName}",
    "/api/v1/deployment/node-group/{nodeGroupName}/add-node",
    "/api/v1/deployment/node-group/{nodeGroupName}/remove-node",
    # certificate generate / CSR / replace / ERS import (NOT export)
    "/api/v1/certs/system-certificate/generate-selfsigned-certificate",
    "/api/v1/certs/certificate-signing-request",
    "/api/v1/certs/certificate-signing-request/intermediate-ca",
    "/api/v1/certs/system-certificate/{hostName}/{id}", "/ers/config/systemcertificate",
}


def _all_routes():
    """Yield (resource, op, Route) for every route incl. alternates (de-duplicated)."""
    for key, entry in sorted(REG["resources"].items()):
        ops = set(entry["routes"])
        for alt in (entry.get("alternates") or {}).values():
            ops |= set(alt)
        for op in sorted(ops):
            seen = set()
            for api in (None, "openapi", "ers", "mnt"):
                try:
                    r = registry.resolve(key, op, api)
                except registry.RegistryError:
                    continue
                if (r.api, r.method, r.path) not in seen:
                    seen.add((r.api, r.method, r.path))
                    yield key, op, r


ROUTES = list(_all_routes())
DESTRUCTIVE = [(k, o, r) for k, o, r in ROUTES if r.destructive]


def _runtime_path_gate(r: registry.Route) -> bool:
    """True if server.py's passthrough regexes/methods treat this route as destructive."""
    if r.method == "DELETE":
        return True
    if r.api == "openapi":
        return r.method != "GET" and bool(
            server._DESTRUCTIVE_OPENAPI_PATH.search(server._norm_path(r.path)))
    if r.api == "mnt":
        return bool(server._DESTRUCTIVE_MNT_PATH.search(server._norm_path(r.path)))
    return False


def test_override_set_is_exactly_the_pinned_list():
    assert len(OVERRIDE_ROUTES) == EXPECTED_OVERRIDES
    assert len(REGISTRY_ONLY_ROUTES) == EXPECTED_OVERRIDES
    # the per-route pin and the overrides file describe the same (method, path) set
    assert {(m, p) for _, _, m, p in REGISTRY_ONLY_ROUTES} == OVERRIDE_ROUTES
    assert {p for m, p in OVERRIDE_ROUTES if m != "GET"} == UNSAFE_WRITE_PATHS
    assert all(m != "GET" for m, _ in OVERRIDE_ROUTES)
    assert "read_only_unsafe_gets" not in OVERRIDES
    assert isinstance(OVERRIDES.get("_known_runtime_gaps"), str)  # resolution note


def _passthrough_call(r: registry.Route) -> tuple[str, dict]:
    tool = {"ers": "ise_ers_request", "openapi": "ise_openapi_request",
            "mnt": "ise_mnt_request"}[r.api]
    return tool, {"method": r.method, "path": r.path}


def test_runtime_gate_equals_registry_for_every_route():
    """No exemptions: the runtime gate and the registry agree on every route, both ways."""
    assert len(DESTRUCTIVE) > 150  # non-vacuous
    wrong = []
    for key, op, r in ROUTES:
        tool, args = _passthrough_call(r)
        if server._is_destructive(tool, args) != r.destructive:
            wrong.append((key, op, r.api, r.method, r.path, r.destructive))
    assert wrong == []


def test_registry_only_routes_are_gated_at_runtime_and_destructive_in_registry():
    found = {(k, o, r.method, r.path) for k, o, r in DESTRUCTIVE}
    assert REGISTRY_ONLY_ROUTES <= found
    for key, op, r in ROUTES:
        if (key, op, r.method, r.path) in REGISTRY_ONLY_ROUTES:
            assert server._is_destructive(*_passthrough_call(r)), (key, op, r.path)


def test_registry_lookup_is_what_gates_the_override_routes():
    """Non-vacuous: the legacy regexes alone do NOT cover the override-only routes."""
    legacy_only = [(k, o, r.path) for k, o, r in ROUTES
                   if (k, o, r.method, r.path) in REGISTRY_ONLY_ROUTES and _runtime_path_gate(r)]
    # a handful (e.g. DELETE or /reset) may be covered anyway; the bulk must not be
    assert len(legacy_only) < len(REGISTRY_ONLY_ROUTES) // 2


def test_every_destructive_registry_route_is_gated_at_runtime():
    ungated = [(k, o, r.method, r.path) for k, o, r in DESTRUCTIVE
               if not server._is_destructive(*_passthrough_call(r))
               and not any(n in server._DESTRUCTIVE_OPENAPI_POST or n in server._DESTRUCTIVE_MNT_TOOLS
                           for n, l in REG["legacy_tools"].items()
                           if (l["resource"], l["route"]) == (k, o))]
    assert ungated == []


@pytest.mark.parametrize("name", sorted(
    set(server._DESTRUCTIVE_OPENAPI_POST) | set(server._DESTRUCTIVE_MNT_TOOLS)))
def test_runtime_destructive_tool_sets_are_destructive_in_registry(name):
    legacy = REG["legacy_tools"][name]
    assert registry.resolve(legacy["resource"], legacy["route"]).destructive


def test_reverse_every_runtime_destructive_legacy_tool_is_destructive_in_registry():
    """Nothing the runtime gate treats as destructive may be non-destructive in the registry."""
    checked = 0
    for name, legacy in REG["legacy_tools"].items():
        prefix = "ise_openapi_" if name in catalog.get_openapi_index() else "ise_mnt_"
        if server._is_destructive(prefix + name, {}):
            assert registry.resolve(legacy["resource"], legacy["route"]).destructive, name
            checked += 1
    assert checked >= 15


def test_reverse_ers_delete_tools_are_destructive_in_registry():
    checked = 0
    for key, meta in catalog.get_ers_resources().items():
        if not meta["ops"].get("delete"):
            continue
        r = registry.resolve(key, "delete", api="ers")
        assert server._is_destructive("ise_ers_delete", {}) and r.destructive, key
        checked += 1
    assert checked == sum(
        1 for m in catalog.get_ers_resources().values() if m['ops'].get('delete')) >= 40


def test_reverse_passthrough_paths_agree_with_registry():
    """For every registry route, a passthrough call the runtime would gate is destructive here."""
    mismatches = []
    for key, op, r in ROUTES:
        if r.api == "ers":
            name, args = "ise_ers_request", {"method": r.method, "path": r.path}
        elif r.api == "openapi":
            name, args = "ise_openapi_request", {"method": r.method, "path": r.path}
        else:
            name, args = "ise_mnt_request", {"method": r.method, "path": r.path}
        if server._is_destructive(name, args) and not r.destructive:
            mismatches.append((key, op, r.method, r.path))
    assert mismatches == []
