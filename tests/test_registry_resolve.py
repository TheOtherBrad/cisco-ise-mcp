"""Unit tests for catalog.get_registry() and registry.resolve() (plan Phase 1, step 1.3)."""

from __future__ import annotations

import dataclasses
import json

import pytest

from cisco_ise_mcp import catalog, registry
from cisco_ise_mcp.registry import (
    Route, RouteUnavailableError, UnknownApiError, UnknownOperationError,
    UnknownResourceError, resolve,
)

REG = catalog.get_registry()


def _cases():
    """(resource, operation, api_arg, expected_raw_route, expected_source)."""
    out = []
    for key, entry in sorted(REG["resources"].items()):
        for op, raw in sorted(entry["routes"].items()):
            out.append((key, op, None, raw, "routes"))
            out.append((key, op, raw["api"], raw, "routes"))
        for api, alt in sorted((entry.get("alternates") or {}).items()):
            for op, raw in sorted(alt.items()):
                out.append((key, op, api, raw, f"alternates.{api}"))
    return out


CASES = _cases()


def test_get_registry_is_cached_and_well_formed():
    assert catalog.get_registry() is catalog.get_registry()
    assert len(REG["resources"]) >= 300
    assert "get_registry" in catalog.__all__


@pytest.mark.parametrize("key,op,api,raw,source", CASES,
                         ids=[f"{c[0]}:{c[1]}:{c[2]}" for c in CASES])
def test_every_route_resolves(key, op, api, raw, source):
    r = resolve(key, op, api)
    assert isinstance(r, Route)
    assert (r.resource, r.operation) == (key, op)
    assert (r.api, r.method, r.path) == (raw["api"], raw["method"].upper(), raw["path"])
    assert r.query == tuple(raw.get("query") or ())
    assert r.source == source
    assert r.destructive == (op in REG["resources"][key]["destructive_ops"])
    assert r.method == r.method.upper() and r.path.startswith("/")


def test_alternates_are_keyed_by_their_own_api():
    for key, entry in REG["resources"].items():
        for api, alt in (entry.get("alternates") or {}).items():
            assert api in registry.KNOWN_APIS
            for op, raw in alt.items():
                assert raw["api"] == api, (key, op)


def test_every_destructive_op_exists():
    for key, entry in REG["resources"].items():
        known = set(entry["routes"])
        for alt in (entry.get("alternates") or {}).values():
            known |= set(alt)
        assert set(entry["destructive_ops"]) <= known, key


@pytest.mark.parametrize("alias,target", sorted(REG["aliases"].items()))
def test_aliases_resolve_to_target(alias, target):
    assert registry.canonical_resource(alias) == target
    op = sorted(REG["resources"][target]["routes"])[0]
    assert resolve(alias, op) == resolve(target, op)
    assert resolve(alias, op).resource == target


def test_precedence_openapi_wins_and_ers_override():
    r = resolve("endpoint", "list")
    assert (r.api, r.path) == ("openapi", "/api/v1/endpoint")
    e = resolve("endpoint", "list", api="ers")
    assert (e.api, e.method, e.path, e.source) == (
        "ers", "GET", "/ers/config/endpoint", "alternates.ers")
    # ERS-only operation on a resource whose precedence winner is Open API
    assert resolve("endpoint", "get_by_name").api == "ers"
    assert resolve("session", "lookup:active_count").api == "mnt"
    assert resolve("endpoint", "delete").destructive is True
    assert resolve("endpoint", "get").destructive is False


def test_route_is_immutable():
    r = resolve("endpoint", "list")
    with pytest.raises(dataclasses.FrozenInstanceError):
        r.path = "/x"  # type: ignore[misc]
    assert isinstance(r.query, tuple)


def test_errors_are_specific_never_silent():
    with pytest.raises(UnknownResourceError):
        resolve("no_such_resource", "list")
    with pytest.raises(UnknownResourceError):
        resolve(None, "list")  # type: ignore[arg-type]
    with pytest.raises(UnknownOperationError):
        resolve("endpoint", "frobnicate")
    with pytest.raises(RouteUnavailableError) as ei:
        resolve("endpoint", "get_by_name", api="openapi")
    assert "None" not in str(ei.value)
    with pytest.raises(UnknownApiError):
        resolve("endpoint", "list", api="soap")
    with pytest.raises(RouteUnavailableError):
        resolve("session", "lookup:active_count", api="ers")
    with pytest.raises(RouteUnavailableError):
        resolve("endpoint", "action:register", api="openapi")
    assert issubclass(UnknownOperationError, registry.RegistryError)
    assert issubclass(registry.RegistryError, ValueError)


def test_resolve_uses_injected_registry_and_detects_dangling_alias():
    bad = catalog.thaw(REG)
    bad["aliases"]["ghost"] = "does_not_exist"
    with pytest.raises(UnknownResourceError):
        resolve("ghost", "list", registry=bad)
    bad["resources"]["endpoint"]["routes"]["list"]["path"] = "/api/v1/changed"
    assert resolve("endpoint", "list", registry=bad).path == "/api/v1/changed"
    assert resolve("endpoint", "list").path == "/api/v1/endpoint"  # real one untouched


def test_operations_helper():
    ops = registry.operations("endpoint")
    assert {"list", "get", "create", "update", "delete", "get_by_name"} <= set(ops)
    assert ops == tuple(sorted(ops))


def test_aliases_match_curated_overrides_and_pinned_examples():
    """Independent pin: registry aliases == overrides file, plus fixed examples
    (so re-pointing an alias in registry.json is caught)."""
    import json
    from pathlib import Path
    ov = json.loads((Path(catalog.__file__).parent / "registry_overrides.json")
                    .read_text(encoding="utf-8"))
    assert REG["aliases"] == ov["aliases"]
    assert REG["aliases"]["repo"] == "repository"
    assert REG["aliases"]["security_group"] == "sgt"
    assert REG["aliases"]["admin_user"] == "adminuser"
    assert resolve("repo", "list").path == "/api/v1/repository"


def test_registry_is_deep_frozen():
    from types import MappingProxyType
    assert isinstance(REG, MappingProxyType)
    ep = REG["resources"]["endpoint"]
    assert isinstance(ep["destructive_ops"], tuple)
    assert isinstance(ep["routes"]["list"]["query"], tuple)
    before = resolve("endpoint", "get")
    with pytest.raises(TypeError):
        REG["resources"]["x"] = 1  # type: ignore[index]
    with pytest.raises(TypeError):
        ep["routes"]["get"]["method"] = "DELETE"  # type: ignore[index]
    with pytest.raises(AttributeError):
        ep["destructive_ops"].append("get")  # type: ignore[attr-defined]
    with pytest.raises(TypeError):
        REG["aliases"]["repo"] = "endpoint"  # type: ignore[index]
    assert resolve("endpoint", "get") == before
    assert resolve("endpoint", "get").destructive is False


def test_thaw_gives_independent_mutable_copy():
    t = catalog.thaw(REG)
    t["resources"]["endpoint"]["routes"]["get"]["method"] = "DELETE"
    assert resolve("endpoint", "get", registry=t).method == "DELETE"
    assert resolve("endpoint", "get").method == "GET"


@pytest.mark.parametrize("res,op,api,exc", [
    (1, "list", None, UnknownResourceError),
    (["endpoint"], "list", None, UnknownResourceError),
    ("endpoint", 1, None, UnknownOperationError),
    ("endpoint", None, None, UnknownOperationError),
    ("endpoint", "list", 1, UnknownApiError),
    ("endpoint", "list", ["ers"], UnknownApiError),
    ("endpoint", "list", "", UnknownApiError),
])
def test_non_string_arguments_raise_registry_errors(res, op, api, exc):
    with pytest.raises(exc):
        resolve(res, op, api)  # type: ignore[arg-type]


def test_placeholders_ordered_on_route():
    assert resolve("system_certificate", "get").placeholders == ("hostName", "id")
    assert resolve("endpoint", "list").placeholders == ()


def _mutated(fn):
    t = catalog.thaw(REG)
    fn(t)
    return t


@pytest.mark.parametrize("label,fn", [
    ("bad method", lambda t: t["resources"]["endpoint"]["routes"]["get"].update(method="FETCH")),
    ("bad api", lambda t: t["resources"]["endpoint"]["routes"]["get"].update(api="soap")),
    ("missing path", lambda t: t["resources"]["endpoint"]["routes"]["get"].pop("path")),
    ("relative path", lambda t: t["resources"]["endpoint"]["routes"]["get"].update(path="x")),
    ("missing destructive_ops", lambda t: t["resources"]["endpoint"].pop("destructive_ops")),
    ("destructive not subset", lambda t: t["resources"]["endpoint"]["destructive_ops"].append("nope")),
    ("missing routes", lambda t: t["resources"]["endpoint"].pop("routes")),
    ("missing label", lambda t: t["resources"]["endpoint"].pop("label")),
    ("alt api mismatch", lambda t: t["resources"]["endpoint"]["alternates"]["ers"]["get"].update(api="openapi")),
    ("dangling alias", lambda t: t["aliases"].update(ghost="nope")),
    ("dangling legacy", lambda t: t["legacy_tools"]["repo_list"].update(route="nope")),
    ("empty resources", lambda t: t.update(resources={})),
])
def test_malformed_registry_fails_closed(label, fn):
    with pytest.raises(ValueError, match="malformed"):
        catalog._load_registry_validated(_mutated(fn))


def test_valid_registry_passes_validation_and_freezes():
    frozen = catalog._load_registry_validated(json.loads(json.dumps(catalog.thaw(REG))))
    assert frozen == REG
