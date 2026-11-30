"""P5 eager validators, P6 dc-views cache, P9 parallel probe, P10 limiter key (v1.1.1)."""

import asyncio
import time

from cisco_ise_mcp import catalog, limits, server


def test_warm_up_builds_validators(monkeypatch):
    monkeypatch.setattr(server, "_VALIDATORS", None)
    server.warm_up()
    assert server._VALIDATORS is not None
    assert set(server._VALIDATORS) == {t.name for t in server.all_tools()}


def test_warm_up_never_raises(monkeypatch):
    monkeypatch.setattr(server, "_VALIDATORS", None)
    monkeypatch.setattr(server, "all_tools", lambda: 1 / 0)
    server.warm_up()                        # logged, not raised
    assert server._VALIDATORS is None


def test_dc_views_both_variants_stay_cached():
    catalog.get_dc_views.cache_clear()
    for _ in range(3):
        catalog.get_dc_views(include_internal=True)
        catalog.get_dc_views(include_internal=False)
    info = catalog.get_dc_views.cache_info()
    assert info.misses == 2 and info.hits == 4


def test_limiter_rebuilt_when_registry_limits_change():
    limits.reset_for_tests()

    async def go():
        a = limits.get_limiter("d", "ers", {"max_concurrent": 2})
        assert limits.get_limiter("d", "ers", {"max_concurrent": 2}) is a
        b = limits.get_limiter("d", "ers", {"max_concurrent": 1})
        assert b is not a and b.policy.max_concurrent == 1
    asyncio.run(go())
    limits.reset_for_tests()


def test_probe_runs_ers_and_dc_in_parallel(cfg, monkeypatch):
    cfg.add_deployment(name="Lab", host="ise.lab", ers_username="a", dataconnect_enabled=True,
                       dataconnect_verify_ssl=False)
    monkeypatch.setattr(cfg, "_keyring_get", lambda s, k: "pw")
    from cisco_ise_mcp.openapi import client as oc
    from cisco_ise_mcp.dataconnect import client as dcc

    async def slow_ers(self, *a, **k):
        await asyncio.sleep(0.3)
        return {}

    def slow_dc(self, sql, *a, **k):
        time.sleep(0.3)
        return [{"OK": 1}]
    monkeypatch.setattr(oc.ISEErSClient, "ers_get", slow_ers)
    monkeypatch.setattr(dcc.ISEDataConnectClient, "execute_query", slow_dc)
    t = time.perf_counter()
    out = asyncio.run(server._probe_deployment("Lab"))
    took = time.perf_counter() - t
    assert out["ers"]["ok"] and out["dataconnect"]["ok"], out
    assert took < 0.55, took                # sequential would be >= 0.6


def test_probe_missing_password_reports_hint(cfg, monkeypatch):
    cfg.add_deployment(name="Lab", host="ise.lab", ers_username="a")
    monkeypatch.setattr(cfg, "_keyring_get", lambda s, k: None)
    out = asyncio.run(server._probe_deployment("Lab"))
    assert out["ers"]["ok"] is False and "set-credential" in out["ers"]["detail"]
    assert out["dataconnect"]["ok"] is False                     # DC on by default
    assert "set-credential" in out["dataconnect"]["detail"]


def test_mdns_hosts_probed_sequentially():
    assert server._is_mdns_host("ise.secdemo.local")
    assert server._is_mdns_host("ISE.LAB.LOCAL.")
    assert not server._is_mdns_host("ise.lab")
    assert not server._is_mdns_host("localhost")
    assert not server._is_mdns_host("")
