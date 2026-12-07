#!/usr/bin/env python3
"""Measure the session-start context a client loads from the MCP server.

For each git ref (or the current working tree) the server is started as a
stdio child process using that tree's own source, in a throwaway
CISCO_ISE_MCP_HOME (no ISE connection or credentials), once with
CISCO_ISE_MCP_ALLOW_DESTRUCTIVE unset ("read-only") and once with =1 ("full").
A minimal JSON-RPC client captures initialize.instructions, tools/list,
resources/list, prompts/list and skills/list (the last only exists on SDK 2.x).

Bytes are the primary number. Tokens come from Anthropic's count_tokens
endpoint only when ANTHROPIC_API_KEY is set; otherwise they are estimated as
bytes / bytes-per-token and marked with "~".

Usage:
  scripts/measure_context.py --base v1.1.1 --head WORKTREE [--write docs/metrics/v1.1.1.json]
  scripts/measure_context.py --check-fixtures
  scripts/measure_context.py --check-budget docs/metrics --head WORKTREE
"""
from __future__ import annotations

import argparse
import contextlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
METRICS_DIR = ROOT / "docs" / "metrics"
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "responses"
WORKTREE = "WORKTREE"
DEFAULT_BYTES_PER_TOKEN = 4.1
TOKEN_MODEL = "claude-sonnet-4-5"  # fixed so every comparison uses one tokenizer
BUDGET_GROWTH = 0.10
MODES = ("readonly", "full")
# (metric key, label); "total" is the sum of the others' bytes.
ITEMS = ("tools", "instructions", "resources", "prompts", "skills")


# ── arithmetic helpers ───────────────────────────────────────────────────────

def compact(obj) -> str:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


def nbytes(text: str) -> int:
    return len(text.encode("utf-8"))


def estimate_tokens(byte_count: int, bytes_per_token: float) -> int:
    return round(byte_count / bytes_per_token) if byte_count else 0


def pct_change(base: float, head: float) -> float | None:
    if not base:
        return None if head else 0.0
    return (head - base) / base * 100.0


# ── JSON-RPC probe of one server process ─────────────────────────────────────

def _rpc(proc, msg_id: int, method: str, params: dict | None = None) -> dict:
    req = {"jsonrpc": "2.0", "id": msg_id, "method": method}
    if params is not None:
        req["params"] = params
    proc.stdin.write(json.dumps(req) + "\n")
    proc.stdin.flush()
    while True:
        line = proc.stdout.readline()
        if not line:
            raise RuntimeError(f"server closed stdout during {method}")
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if msg.get("id") == msg_id:
            return msg


def probe_server(tree: Path, python: str, destructive: bool) -> dict:
    """Start the server from ``tree`` and return raw session-start payloads."""
    with tempfile.TemporaryDirectory(prefix="measure-ctx-home-") as home:
        env = {k: v for k, v in os.environ.items()
               if not k.startswith(("CISCO_ISE__", "CISCO_ISE_MCP_"))}
        env["CISCO_ISE_MCP_HOME"] = home
        env["PYTHONPATH"] = str(tree / "src")
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        if destructive:
            env["CISCO_ISE_MCP_ALLOW_DESTRUCTIVE"] = "1"
        proc = subprocess.Popen(
            [python, "-m", "cisco_ise_mcp"], cwd=home, env=env, text=True,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            init = _rpc(proc, 1, "initialize", {
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "measure_context", "version": "1"}})
            proc.stdin.write(json.dumps(
                {"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
            proc.stdin.flush()
            result = init.get("result", {})
            out = {"instructions": result.get("instructions") or "",
                   "server": result.get("serverInfo", {})}
            for i, (key, method, field) in enumerate((
                    ("tools", "tools/list", "tools"),
                    ("resources", "resources/list", "resources"),
                    ("prompts", "prompts/list", "prompts"),
                    ("skills", "skills/list", "skills")), start=2):
                resp = _rpc(proc, i, method, {})
                out[key] = resp.get("result", {}).get(field, []) if "result" in resp else []
            return out
        finally:
            with contextlib.suppress(Exception):
                proc.stdin.close()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()


def summarize(raw: dict) -> dict:
    """Raw payloads -> {item: {count, bytes}} plus the total."""
    texts = {
        "tools": compact(raw["tools"]) if raw["tools"] else "",
        "instructions": raw["instructions"],
        "resources": compact(raw["resources"]) if raw["resources"] else "",
        "prompts": compact(raw["prompts"]) if raw["prompts"] else "",
        "skills": compact(raw["skills"]) if raw["skills"] else "",
    }
    items = {k: {"count": len(raw[k]) if isinstance(raw.get(k), list) else 0,
                 "bytes": nbytes(t)} for k, t in texts.items()}
    items["instructions"]["count"] = 1 if texts["instructions"] else 0
    items["total"] = {"count": items["tools"]["count"],
                      "bytes": sum(items[k]["bytes"] for k in ITEMS)}
    return {"items": items, "_texts": texts}


# ── token counting ───────────────────────────────────────────────────────────

def count_tokens_api(text: str, api_key: str, model: str = TOKEN_MODEL) -> int:
    """Anthropic /v1/messages/count_tokens. The key is only sent as a header."""
    import urllib.request
    body = json.dumps({"model": model,
                       "messages": [{"role": "user", "content": text}]}).encode()
    req = urllib.request.Request(
        "https://api.anthropic.com/v1/messages/count_tokens", data=body, method="POST",
        headers={"x-api-key": api_key, "anthropic-version": "2023-06-01",
                 "content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 - fixed https URL
        return int(json.load(resp)["input_tokens"])


def add_tokens(summary: dict, api_key: str | None) -> dict:
    """Fill items[*].tokens and token metadata. Estimated values carry ~."""
    items, texts = summary["items"], summary["_texts"]
    bpt = DEFAULT_BYTES_PER_TOKEN
    method = "estimated"
    if api_key:
        try:
            for k in ITEMS:
                items[k]["tokens"] = count_tokens_api(texts[k], api_key) if texts[k] else 0
            items["total"]["tokens"] = sum(items[k]["tokens"] for k in ITEMS)
            tb = items["tools"]["bytes"]
            if tb and items["tools"]["tokens"]:
                bpt = tb / items["tools"]["tokens"]
            return {"token_method": f"count_tokens:{TOKEN_MODEL}", "bytes_per_token": round(bpt, 3)}
        except Exception as exc:  # noqa: BLE001 - never print the key; fall back
            print(f"count_tokens failed ({type(exc).__name__}); using estimates", file=sys.stderr)
    for k in (*ITEMS, "total"):
        items[k]["tokens"] = estimate_tokens(items[k]["bytes"], bpt)
    return {"token_method": method, "bytes_per_token": bpt}


# ── git refs ─────────────────────────────────────────────────────────────────

@contextlib.contextmanager
def checkout(ref: str):
    """Yield a source tree for ``ref``; WORKTREE is the repo as it stands."""
    if ref == WORKTREE:
        yield ROOT
        return
    tmp = tempfile.mkdtemp(prefix="measure-ctx-wt-")
    path = Path(tmp) / "tree"
    try:
        subprocess.run(["git", "-C", str(ROOT), "worktree", "add", "--detach", str(path), ref],
                       check=True, capture_output=True, text=True)
        yield path
    finally:
        subprocess.run(["git", "-C", str(ROOT), "worktree", "remove", "--force", str(path)],
                       capture_output=True, text=True)
        subprocess.run(["git", "-C", str(ROOT), "worktree", "prune"],
                       capture_output=True, text=True)
        with contextlib.suppress(OSError):
            os.rmdir(tmp)


def venv_python() -> str:
    cand = ROOT / ".venv" / "bin" / "python"
    return str(cand) if cand.exists() else sys.executable


def measure_ref(ref: str, python: str | None = None, api_key: str | None = None,
                probe=probe_server) -> dict:
    python = python or venv_python()
    result: dict = {"ref": ref, "modes": {}}
    with checkout(ref) as tree:
        result["server"] = {}
        for mode in MODES:
            raw = probe(tree, python, destructive=(mode == "full"))
            result["server"] = raw.get("server", {})
            summary = summarize(raw)
            meta = add_tokens(summary, api_key)
            result["modes"][mode] = {"items": summary["items"], **meta}
    result["token_method"] = result["modes"]["readonly"]["token_method"]
    return result


# ── report ───────────────────────────────────────────────────────────────────

LABELS = {"tools": "tools/list", "instructions": "instructions", "resources": "resources/list",
          "prompts": "prompts/list", "skills": "skills/list", "total": "TOTAL session start"}


def _tok(n: int, estimated: bool) -> str:
    return f"{'~' if estimated else ''}{n:,}"


def _pct(p: float | None) -> str:
    return "n/a" if p is None else f"{p:+.1f}%"


def render_table(base: dict, head: dict) -> str:
    """Markdown table: base, head, change and % for bytes and tokens, both modes."""
    est = head["token_method"] == "estimated" or base["token_method"] == "estimated"
    lines = [f"Base `{base['ref']}` vs head `{head['ref']}` "
             f"(tokens: {head['token_method']}"
             f"{f', ~ = bytes / {head['modes']['readonly']['bytes_per_token']}' if est else ''})", ""]
    for mode in MODES:
        b, h = base["modes"][mode]["items"], head["modes"][mode]["items"]
        lines += [f"**{'Read-only' if mode == 'readonly' else 'Full (ALLOW_DESTRUCTIVE=1)'}**", "",
                  "| Item | Base bytes | Head bytes | Change | % | Base tokens | Head tokens |",
                  "|---|---:|---:|---:|---:|---:|---:|"]
        for k in (*ITEMS, "total"):
            bb, hb = b[k]["bytes"], h[k]["bytes"]
            lines.append(f"| {LABELS[k]} | {bb:,} | {hb:,} | {hb - bb:+,} | "
                         f"{_pct(pct_change(bb, hb))} | {_tok(b[k]['tokens'], est)} | "
                         f"{_tok(h[k]['tokens'], est)} |")
        lines.append("")
    return "\n".join(lines)


def one_line_summary(base: dict, head: dict) -> str:
    parts = []
    for mode, name in (("readonly", "read-only"), ("full", "writes enabled")):
        b, h = base["modes"][mode]["items"], head["modes"][mode]["items"]
        bt, ht = b["total"], h["total"]
        p = pct_change(bt["bytes"], ht["bytes"])
        parts.append(f"{b['tools']['count']} -> {h['tools']['count']} tools, "
                     f"{bt['bytes'] / 1024:.0f} -> {ht['bytes'] / 1024:.0f} KB "
                     f"(~{bt['tokens']:,} -> ~{ht['tokens']:,} tokens, {_pct(p)}) {name}")
    return "Session start: " + "; ".join(parts) + "."


# ── regression budget ────────────────────────────────────────────────────────

def _version_key(p: Path):
    return tuple(int(x) for x in re.findall(r"\d+", p.stem)) or (0,)


def latest_metrics(metrics_dir: Path = METRICS_DIR) -> dict | None:
    files = sorted(metrics_dir.glob("v*.json"), key=_version_key)
    return json.loads(files[-1].read_text()) if files else None


def check_budget(last: dict, current: dict, limit: float = BUDGET_GROWTH) -> list[str]:
    """Return failure messages for modes whose total grew more than ``limit``."""
    fails = []
    for mode in MODES:
        old = last["modes"][mode]["items"]["total"]["bytes"]
        new = current["modes"][mode]["items"]["total"]["bytes"]
        if old and (new - old) / old > limit:
            fails.append(f"{mode}: session-start payload {old:,} -> {new:,} bytes "
                         f"({pct_change(old, new):+.1f}%) exceeds the {limit:.0%} budget")
    return fails


# ── fixture checker ──────────────────────────────────────────────────────────

DENY_KEYS = {"radiussharedsecret", "password", "sharedsecret", "privatekey", "secret",
             "token", "accesstoken", "refreshtoken", "apikey", "passphrase", "enablepassword",
             "pem", "certificate", "authorization", "communitystring", "cookie",
             "snmpcommunity", "encryptedkey"}
DENY_SUBSTR = ("password", "secret", "privatekey", "passphrase", "apikey", "token")
# Documentation ranges only (+ unspecified and loopback). RFC1918 is NOT allowed.
ALLOWED_NETS = [ipaddress.ip_network(n) for n in
                ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "127.0.0.0/8", "0.0.0.0/32")]
IP_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
IPV6_RE = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4}(?![0-9A-Fa-f:])")
MAC_RE = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f])")
FAKE_MAC_PREFIX = "00:00:5e:00:53:"            # RFC 7042 documentation block
HOST_RE = re.compile(r"\b[A-Za-z0-9][A-Za-z0-9-]*(?:\.[A-Za-z0-9-]+)*\.(?:com|net|org|edu|gov|io|"
                     r"local|lan|corp|internal|cisco|home)\b", re.I)
FAKE_DOMAINS = ("example.com", "example.net", "example.org", "example.test")
SERIAL_PAT = re.compile(r"serial", re.I)
FAKE_SERIAL_PREFIX = "FAKE"
REDACTED = {"", "REDACTED", None}


def _ip_ok(text: str) -> bool:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return True  # not an IP (e.g. version string 1.2.3.400)
    return any(ip in net for net in ALLOWED_NETS if net.version == ip.version)


def scan_value(obj, path: str = "$") -> list[str]:
    """Problems found in a parsed JSON value (any depth)."""
    out: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = re.sub(r"[^a-z0-9]", "", str(k).lower())
            p = f"{path}.{k}"
            if (kl in DENY_KEYS or any(s in kl for s in DENY_SUBSTR)) and v not in REDACTED:
                out.append(f"{p}: deny-listed field holds a value")
                continue
            if SERIAL_PAT.search(str(k)) and isinstance(v, str) and v \
                    and not v.startswith(FAKE_SERIAL_PREFIX):
                out.append(f"{p}: serial number is not a FAKE value")
            out += scan_value(v, p)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out += scan_value(v, f"{path}[{i}]")
    elif isinstance(obj, str):
        for m in IP_RE.findall(obj):
            if not _ip_ok(m):
                out.append(f"{path}: real-looking IP {m}")
        for m in IPV6_RE.findall(obj):
            if not _ip_ok(m) and not m.lower().startswith("2001:db8"):
                out.append(f"{path}: real-looking IPv6 {m}")
        for m in MAC_RE.findall(obj):
            if not m.lower().replace("-", ":").startswith(FAKE_MAC_PREFIX):
                out.append(f"{path}: real-looking MAC {m}")
        for m in HOST_RE.findall(obj):
            if not m.lower().endswith(FAKE_DOMAINS):
                out.append(f"{path}: real-looking hostname {m}")
        if "-----BEGIN" in obj:
            out.append(f"{path}: PEM block")
    return out


def check_fixtures(fixture_dir: Path = FIXTURE_DIR) -> list[str]:
    """Scan every fixture (keys AND values, any depth) for leaked data."""
    problems: list[str] = []
    for f in sorted(fixture_dir.glob("*.json")):
        try:
            data = json.loads(f.read_text())
        except ValueError as exc:
            problems.append(f"{f.name}: invalid JSON ({exc})")
            continue
        problems += [f"{f.name} {p}" for p in scan_value(data)]
    return problems


# ── CLI ──────────────────────────────────────────────────────────────────────

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", help="git ref to compare against")
    ap.add_argument("--head", default=WORKTREE, help="git ref or WORKTREE (default)")
    ap.add_argument("--write", metavar="PATH", help="write the head's raw numbers as JSON")
    ap.add_argument("--check-fixtures", action="store_true")
    ap.add_argument("--check-budget", nargs="?", const=str(METRICS_DIR), metavar="DIR",
                    help="fail if head grew >10%% over the last vX.Y.Z.json in DIR")
    args = ap.parse_args(argv)

    if args.check_fixtures:
        problems = check_fixtures()
        for p in problems:
            print("FIXTURE:", p)
        print(f"fixtures: {'FAIL' if problems else 'ok'}")
        if problems:
            return 1
        if not (args.base or args.write or args.check_budget):
            return 0

    key = os.environ.get("ANTHROPIC_API_KEY") or None
    head = measure_ref(args.head, api_key=key)
    rc = 0
    if args.check_budget:
        last = latest_metrics(Path(args.check_budget))
        fails = check_budget(last, head) if last else []
        for f in fails:
            print("BUDGET:", f)
        rc = 1 if fails else 0
    if args.base:
        base = measure_ref(args.base, api_key=key)
        print(render_table(base, head))
        print(one_line_summary(base, head))
    else:
        print(json.dumps(head, indent=2))
    if args.write:
        Path(args.write).parent.mkdir(parents=True, exist_ok=True)
        Path(args.write).write_text(json.dumps(head, indent=2, sort_keys=True) + "\n")
    return rc


if __name__ == "__main__":
    sys.exit(main())
