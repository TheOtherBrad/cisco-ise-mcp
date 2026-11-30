"""D1 (v1.1.1): the Data Connect pool key covers password, TLS and pool settings.

A fake ``oracledb`` records every pool it builds and the ssl_context it got, so
the tests can prove a settings change yields a NEW pool with the NEW context.
"""

import ssl
import sys
import types

import pytest

from cisco_ise_mcp.dataconnect import client as dcc


class _Conn:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


class _Pool:
    def __init__(self, kw):
        self.kw = kw
        self.busy = 0
        self.closed = None

    def acquire(self):
        self.busy += 1
        return _Conn()

    def release(self, conn):
        self.busy -= 1

    def close(self, force=False):
        self.closed = "force" if force else "graceful"


@pytest.fixture
def fake_oracledb(monkeypatch):
    mod = types.SimpleNamespace(POOL_GETMODE_WAIT=1, pools=[])

    def create_pool(**kw):
        p = _Pool(kw)
        mod.pools.append(p)
        return p

    mod.create_pool = create_pool
    monkeypatch.setitem(sys.modules, "oracledb", mod)
    dcc.close_all_pools()
    yield mod
    dcc.close_all_pools()


def _client(**over):
    kw = dict(host="mnt.lab", password="pw1", verify_ssl=False, max_sessions=2,
              acquire_wait_s=1.0)
    kw.update(over)
    return dcc.ISEDataConnectClient(**kw)


def _use(c):
    c._get_connection()
    c.close()


def test_same_settings_reuse_pool(fake_oracledb):
    _use(_client())
    _use(_client())
    assert len(fake_oracledb.pools) == 1


def test_password_rotation_builds_new_pool(fake_oracledb):
    _use(_client(password="pw1"))
    _use(_client(password="pw2"))
    assert len(fake_oracledb.pools) == 2
    old, new = fake_oracledb.pools
    assert old.closed == "graceful" and new.closed is None
    assert new.kw["password"] == "pw2"


def test_verify_ssl_flip_replaces_cert_none_context(fake_oracledb, tmp_path):
    ca = tmp_path / "ca.pem"
    import certifi
    ca.write_bytes(open(certifi.where(), "rb").read())
    _use(_client(verify_ssl=False))
    _use(_client(verify_ssl=True, cert_path=str(ca)))
    assert len(fake_oracledb.pools) == 2
    assert fake_oracledb.pools[0].kw["ssl_context"].verify_mode == ssl.CERT_NONE
    assert fake_oracledb.pools[1].kw["ssl_context"].verify_mode == ssl.CERT_REQUIRED
    assert fake_oracledb.pools[0].closed == "graceful"


def test_replaced_cert_file_builds_new_pool(fake_oracledb, tmp_path):
    import certifi, os
    ca = tmp_path / "ca.pem"
    data = open(certifi.where(), "rb").read()
    ca.write_bytes(data)
    _use(_client(verify_ssl=True, cert_path=str(ca)))
    ca.write_bytes(data + b"\n")  # new size => new file identity
    _use(_client(verify_ssl=True, cert_path=str(ca)))
    assert len(fake_oracledb.pools) == 2


def test_busy_pool_closed_only_after_release(fake_oracledb):
    old_client = _client(password="pw1")
    old_client._get_connection()           # session checked out
    _use(_client(password="pw2"))          # settings change mid-query
    old = fake_oracledb.pools[0]
    assert old.closed is None              # in-flight query not killed
    old_client.close()                     # returns to the OLD pool
    assert old.busy == 0 and old.closed == "graceful"


def test_pool_key_has_no_secret(fake_oracledb):
    c = _client(password="s3cret-value")
    assert "s3cret" not in c._pool_key()
    assert "s3cret" not in c._pool_fingerprint()


def test_unsupported_pool_retried_after_config_change(fake_oracledb):
    calls = {"n": 0}

    def refuse(**kw):
        calls["n"] += 1
        raise TypeError("ssl_context not accepted")

    fake_oracledb.create_pool = refuse
    assert _client(password="a")._get_pool() is None
    assert _client(password="a")._get_pool() is None
    assert calls["n"] == 1                 # remembered for the same settings
    assert _client(password="b")._get_pool() is None
    assert calls["n"] == 2                 # new settings => tried again


def test_close_all_pools_closes_retired(fake_oracledb):
    c = _client(password="pw1")
    c._get_connection()
    _use(_client(password="pw2"))
    dcc.close_all_pools()
    assert all(p.closed == "force" for p in fake_oracledb.pools)


def test_pool_busy_at_close_is_kept_and_closed_later(fake_oracledb):
    """Review #3: a session taken between the busy check and close() must not leak the pool."""
    _use(_client(password="pw1"))
    old = fake_oracledb.pools[0]
    calls = {"n": 0}

    def racing_close(force=False):
        calls["n"] += 1
        if calls["n"] == 1 and not force:
            raise RuntimeError("DPY-1005: busy")
        old.closed = "force" if force else "graceful"
    old.close = racing_close
    _use(_client(password="pw2"))
    assert old in dcc._RETIRED and old.closed is None
    dcc.close_all_pools()
    assert old.closed == "force"
