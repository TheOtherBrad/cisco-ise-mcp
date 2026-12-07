"""Offline tests for scripts/measure_context.py (no lab, no network, no API key)."""

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load():
    spec = importlib.util.spec_from_file_location("measure_context", ROOT / "scripts" / "measure_context.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["measure_context"] = mod
    spec.loader.exec_module(mod)
    return mod


mc = _load()


def _raw(tools=3, instr="hello", extra=None):
    raw = {"tools": [{"name": f"t{i}"} for i in range(tools)], "instructions": instr,
           "resources": [], "prompts": [], "skills": [], "server": {"name": "x"}}
    raw.update(extra or {})
    return raw


def _result(ref, readonly_total, full_total, method="estimated"):
    def mode(total):
        item = {"count": 1, "bytes": total, "tokens": mc.estimate_tokens(total, 4.1)}
        items = {k: {"count": 0, "bytes": 0, "tokens": 0} for k in mc.ITEMS}
        items["tools"] = item
        items["total"] = item
        return {"items": items, "token_method": method, "bytes_per_token": 4.1}
    return {"ref": ref, "token_method": method,
            "modes": {"readonly": mode(readonly_total), "full": mode(full_total)}}


# ── size and token math ──────────────────────────────────────────────────────

def test_summarize_counts_bytes_and_total():
    s = mc.summarize(_raw())
    tools_text = json.dumps([{"name": f"t{i}"} for i in range(3)], separators=(",", ":"))
    assert s["items"]["tools"]["bytes"] == len(tools_text)
    assert s["items"]["instructions"]["bytes"] == 5
    assert s["items"]["total"]["bytes"] == len(tools_text) + 5
    assert s["items"]["total"]["count"] == 3
    assert s["items"]["skills"] == {"count": 0, "bytes": 0}


def test_bytes_are_utf8_not_characters():
    assert mc.nbytes("é") == 2


def test_estimate_tokens_and_pct():
    assert mc.estimate_tokens(4100, 4.1) == 1000
    assert mc.estimate_tokens(0, 4.1) == 0
    assert mc.pct_change(100, 110) == pytest.approx(10.0)
    assert mc.pct_change(0, 0) == 0.0
    assert mc.pct_change(0, 5) is None


def test_add_tokens_without_key_is_estimated():
    s = mc.summarize(_raw())
    meta = mc.add_tokens(s, None)
    assert meta == {"token_method": "estimated", "bytes_per_token": 4.1}
    assert s["items"]["total"]["tokens"] == mc.estimate_tokens(s["items"]["total"]["bytes"], 4.1)


def test_add_tokens_api_failure_falls_back_and_never_leaks_key(monkeypatch, capsys):
    def boom(text, key, model=mc.TOKEN_MODEL):
        raise RuntimeError("secret-key-value")
    monkeypatch.setattr(mc, "count_tokens_api", boom)
    meta = mc.add_tokens(mc.summarize(_raw()), "secret-key-value")
    assert meta["token_method"] == "estimated"
    captured = capsys.readouterr()
    assert "secret-key-value" not in captured.out + captured.err


def test_add_tokens_api_ratio_measured_from_tools(monkeypatch):
    monkeypatch.setattr(mc, "count_tokens_api", lambda t, k, model=mc.TOKEN_MODEL: len(t) // 2)
    s = mc.summarize(_raw())
    meta = mc.add_tokens(s, "k")
    assert meta["token_method"].startswith("count_tokens:")
    assert meta["bytes_per_token"] == pytest.approx(2.0, abs=0.2)


# ── report formatting ────────────────────────────────────────────────────────

def test_table_and_summary():
    base, head = _result("v1", 100_000, 140_000), _result("v2", 20_000, 30_000)
    table = mc.render_table(base, head)
    assert "| TOTAL session start | 100,000 | 20,000 | -80,000 | -80.0% | ~24,390 | ~4,878 |" in table
    assert "Read-only" in table and "Full" in table
    line = mc.one_line_summary(base, head)
    assert line.startswith("Session start:") and "-80.0%" in line and "writes enabled" in line


# ── regression budget ────────────────────────────────────────────────────────

def test_budget_passes_within_ten_percent_and_fails_beyond():
    last = _result("v1", 100_000, 200_000)
    assert mc.check_budget(last, _result("h", 109_000, 219_000)) == []
    fails = mc.check_budget(last, _result("h", 111_000, 200_000))
    assert len(fails) == 1 and "readonly" in fails[0]
    assert mc.check_budget(last, _result("h", 50_000, 50_000)) == []


def test_latest_metrics_picks_highest_version(tmp_path):
    for v, n in (("v1.2.0", 1), ("v1.10.0", 3), ("v1.9.0", 2)):
        (tmp_path / f"{v}.json").write_text(json.dumps({"n": n}))
    assert mc.latest_metrics(tmp_path) == {"n": 3}
    assert mc.latest_metrics(tmp_path / "missing") is None


# ── fixture checker ──────────────────────────────────────────────────────────

def _check(tmp_path, doc):
    (tmp_path / "f.json").write_text(json.dumps(doc))
    return mc.check_fixtures(tmp_path)


def test_clean_fixture_passes(tmp_path):
    doc = {"ip": "192.0.2.5", "u": "198.51.100.9", "m": "00:00:5e:00:53:01", "ip0": "0.0.0.0",
           "lo": "127.0.0.1", "h": "host001.example.com", "radiusSharedSecret": "REDACTED",
           "password": "", "serialNumber": "FAKE00000001", "v": "1.0.0"}
    assert _check(tmp_path, doc) == []


@pytest.mark.parametrize("doc, needle", [
    ({"a": ["x 10.1.2.3 y"]}, "real-looking IP"),
    ({"a": {"b": "172.16.0.1"}}, "real-looking IP"),
    ({"a": [{"b": {"radiusSharedSecret": "hunter2"}}]}, "deny-listed"),
    ({"Password": "x"}, "deny-listed"),
    ({"a": "00:0C:29:AA:BB:CC"}, "real-looking MAC"),
    ({"a": "sw1.corp.local"}, "real-looking hostname"),
    ({"serialNumber": "JAE123456"}, "serial"),
    ({"a": "-----BEGIN PRIVATE KEY-----"}, "PEM"),
])
def test_checker_catches_leaks(tmp_path, doc, needle):
    problems = _check(tmp_path, doc)
    assert problems and any(needle in p for p in problems)


def test_committed_fixtures_are_clean():
    assert mc.check_fixtures() == []


# ── refs: tiny temp git repo ─────────────────────────────────────────────────

def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def test_checkout_creates_and_cleans_worktree(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "a.txt").write_text("one")
    _git(repo, "add", ".")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "c1")
    _git(repo, "tag", "v0")
    monkeypatch.setattr(mc, "ROOT", repo)
    with mc.checkout("v0") as tree:
        assert (tree / "a.txt").read_text() == "one"
        path = tree
    assert not path.exists()
    with mc.checkout(mc.WORKTREE) as tree:
        assert tree == repo
    with pytest.raises(subprocess.CalledProcessError):
        with mc.checkout("no-such-ref"):
            pass


def test_measure_ref_uses_probe_for_both_modes(monkeypatch):
    seen = []

    def fake_probe(tree, python, destructive):
        seen.append(destructive)
        return _raw(tools=203 if destructive else 163)

    out = mc.measure_ref(mc.WORKTREE, python="py", api_key=None, probe=fake_probe)
    assert seen == [False, True]
    assert out["modes"]["readonly"]["items"]["tools"]["count"] == 163
    assert out["modes"]["full"]["items"]["tools"]["count"] == 203
    assert out["token_method"] == "estimated"
