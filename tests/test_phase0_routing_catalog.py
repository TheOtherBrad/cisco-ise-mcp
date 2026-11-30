"""D2 + D3 (v1.1.1): routing suggests only real tools; catalog descriptions match behaviour."""

import re

import pytest

from cisco_ise_mcp import catalog, routing, server

_ALL = {t.name for t in server.all_tools()}

# Queries that hit every routing branch, plus every DC view label/key word.
_QUERIES = [
    "", "create a network device", "update the system certificate", "delete endpoint",
    "list policy sets", "show nodes", "endpoint group", "failed radius auth last week",
    "tacacs command accounting", "admin logins", "how many sessions per day", "coa events",
    "failure code cause", "node list report", "security group acls report", "admin users",
    "posture assessment trend", "profiled endpoints summary", "threat events last month",
    "something unrelated",
]


def _queries():
    views = catalog.get_dc_views()
    words = {w for k in views for w in k.split("_") if len(w) > 3}
    return _QUERIES + [k.replace("_", " ") for k in views] + [f"{w} report" for w in sorted(words)]


def test_every_suggested_tool_exists():
    missing = set()
    for q in _queries():
        r = routing.recommend(q)
        missing |= set(r["suggested_tools"]) - _ALL
        for c in r.get("suggested_calls", []):
            missing |= {c["tool"]} - _ALL
    assert not missing, sorted(missing)


def test_untyped_views_routed_through_ise_dc_view():
    r = routing.recommend("failure code cause report")
    if "failure_code_cause" in r.get("matched_views", []):
        assert {"tool": "ise_dc_view", "arguments": {"view": "failure_code_cause"}} in r["suggested_calls"]
        assert "ise_dc_view" in r["suggested_tools"]


def test_capabilities_names_exist():
    caps = routing.capabilities()
    names = set()
    for s in caps.get("surfaces", {}).values() if isinstance(caps.get("surfaces"), dict) else caps.get("surfaces", []):
        names |= set(s.get("start_with", []))
    assert names and names <= _ALL, names - _ALL


# ── D3 ───────────────────────────────────────────────────────────────────────

def _desc(name):
    return next(t.description for t in server.all_tools() if t.name == name)


@pytest.mark.parametrize("name", sorted(_ALL))
def test_destructive_or_write_tools_do_not_claim_to_get(name):
    """A tool that changes state must not describe itself as 'Get … status'."""
    tool = next(t for t in server.all_tools() if t.name == name)
    ann = server._annotations_for(name)
    writes = ann.get("destructiveHint") or ann.get("readOnlyHint") is False
    desc = re.sub(r"^(\s*\[[^\]]*\])+\s*", "", tool.description or "").lower()
    if writes and server._maybe_destructive(name) and name not in (
            "ise_ers_request", "ise_openapi_request", "ise_mnt_request"):
        assert not (desc.startswith("get ") and "status" in desc), (name, tool.description)


def test_d3_descriptions_fixed():
    assert "execption" not in "".join(t.description for t in server.all_tools())
    assert _desc("ise_mnt_posture_session_count") != _desc("ise_mnt_active_session_count")
    assert "posture" in _desc("ise_mnt_posture_session_count").lower()
    assert "eval" in _desc("ise_openapi_license_eval_get").lower()
    for n in ("ise_mnt_coa_reauth", "ise_mnt_coa_disconnect"):
        d = _desc(n).lower()
        assert "status" not in d and ("issue" in d or "send" in d), d


def test_no_two_catalog_tools_share_a_description():
    """Copy-pasted spec summaries (the D3 pattern) are caught generically."""
    for idx in (catalog.get_monitoring_index(), catalog.get_openapi_index()):
        seen = {}
        for key, e in idx.items():
            seen.setdefault(e["desc"].strip().lower(), []).append(key)
        dups = {d: k for d, k in seen.items() if len(k) > 1}
        assert not dups, dups
