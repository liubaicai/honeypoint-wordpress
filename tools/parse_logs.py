#!/usr/bin/env python3
"""
Parse the honeypoint logs and show what a SIEM would see.

Every event — local file or remote syslog — is ONE JSON object with the same envelope:

    {"ts": "...Z", "type": "access|fingerprint|waf_alert|error|unknown",
     "hostname": "...", "src_ip": "...", "tag": "...", "data": {...}}

Local files (inside the container, /data/logs/) hold one line per event:
    <ts> <sender> <type>: <data-json>
Remote syslog receives the same envelope after a unified RFC3164 header:
    <PRI>Mmm dd hh:mm:ss <hostname> honeypot: {"ts":...,"type":...,...}

Source of the files (first that works):
  --dir DIR              local directory with access.log / error.log / fingerprint.log
  default                docker compose exec honeypoint cat /data/logs/<file>

Usage:
  python3 tools/parse_logs.py            # summary + last N rows of each type
  python3 tools/parse_logs.py --all      # every parsed row
  python3 tools/parse_logs.py --json     # re-emit envelopes as JSON lines (pipe into jq)
  python3 tools/parse_logs.py --dir ./dump
"""
import argparse
import json
import os
import re
import subprocess
import sys
from collections import Counter

CONTAINER_FILES_DIR = "/data/logs"
# local line: <ts> <sender> <type>: <data-json>
LINE_RE = re.compile(r"^(?P<ts>\S+) (?P<sender>\S+) (?P<type>[a-z_]+): (?P<data>.*)$")
# remote frame: <PRI>Mmm dd hh:mm:ss host honeypot: <envelope-json>
FRAME_RE = re.compile(r"^<\d{1,3}>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}\s+\S+\s+honeypot:\s?(?P<env>.*)$", re.S)


def read_lines(name, local_dir):
    if local_dir:
        path = os.path.join(local_dir, name)
        if not os.path.exists(path):
            return []
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.readlines()
    try:
        out = subprocess.run(
            ["docker", "compose", "exec", "-T", "honeypoint", "cat", f"{CONTAINER_FILES_DIR}/{name}"],
            capture_output=True, text=True, timeout=20, check=False,
        )
        return out.stdout.splitlines(keepends=True) if out.returncode == 0 else []
    except (OSError, subprocess.TimeoutExpired):
        return []


def parse(lines, expect_type=None):
    """Return list of envelope dicts. Accepts local lines and remote frames."""
    rows, bad = [], 0
    for line in lines:
        line = line.rstrip("\n")
        m = FRAME_RE.match(line)
        if m:
            try:
                env = json.loads(m.group("env"))
                rows.append(env); continue
            except json.JSONDecodeError:
                pass
        m = LINE_RE.match(line)
        if not m or not m.group("data").startswith("{"):
            bad += 1; continue
        try:
            d = json.loads(m.group("data"))
        except json.JSONDecodeError:
            bad += 1; continue
        if expect_type and m.group("type") != expect_type:
            bad += 1; continue
        rows.append({"ts": m.group("ts"), "type": m.group("type"), "hostname": None, "src_ip": d.get("remote_addr") or d.get("client"), "data": d})
    return rows, bad


def show_access(rows, limit, dump_all):
    if not rows:
        print("  (empty)"); return
    ips = Counter(r.get("src_ip") for r in rows)
    blocked = [r for r in rows if str(r.get("data", {}).get("status", "")).startswith(("403", "406"))]
    print(f"  events: {len(rows)}   distinct src_ip: {len(ips)} ({', '.join(f'{ip}×{n}' for ip, n in ips.most_common(4))})")
    print(f"  WAF-blocked (403/406): {len(blocked)}")
    for r in (rows if dump_all else rows[-limit:]):
        d = r["data"]
        print(f"    {r['ts']}  {str(r.get('src_ip','?')):14s} {str(d.get('request_method','?')):4s} "
              f"{str(d.get('request_uri','?')):36s} -> {str(d.get('status','?')):3s}  ua={str(d.get('http_user_agent',''))[:28]!r}")


def show_fp(rows, limit, dump_all):
    if not rows:
        print("  (empty)"); return
    print(f"  events: {len(rows)}")
    for r in (rows if dump_all else rows[-limit:]):
        fp = r.get("data", {}).get("fp", {}) or {}
        nav = fp.get("navigator", {}) if isinstance(fp, dict) else {}
        print(f"    {r['ts']}  src_ip={r.get('src_ip')}  visitor_id={str(fp.get('visitor_id'))[:16]}…  "
              f"platform={nav.get('platform')} webdriver={nav.get('webdriver')} langs={nav.get('languages')}")


def show_alerts(rows, limit, dump_all):
    if not rows:
        print("  (none)"); return
    blocked = [r for r in rows if r.get("data", {}).get("blocked")]
    rules = Counter(r["data"].get("id") for r in rows if r.get("data", {}).get("id"))
    print(f"  events: {len(rows)}   blocked requests: {len(blocked)}   rules hit: {dict(rules)}")
    for r in (rows if dump_all else rows[-limit:]):
        d = r["data"]
        flag = "BLOCKED" if d.get("blocked") else "warn   "
        print(f"    {r['ts']}  {flag} src_ip={str(d.get('client') or r.get('src_ip')):14s} rule={d.get('id')}  "
              f"{str(d.get('msg') or '(blocking evaluation)')[:48]}")


def show_errors(rows, limit, dump_all):
    if not rows:
        print("  (none)"); return
    lv = Counter(r.get("data", {}).get("level") for r in rows)
    print(f"  events: {len(rows)}   levels: {dict(lv)}")
    for r in (rows if dump_all else rows[-limit:]):
        d = r["data"]
        print(f"    {r['ts']}  [{d.get('level')}] {str(d.get('raw',''))[:100]}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--all", action="store_true", help="dump every row, not just the tail")
    ap.add_argument("--json", action="store_true", help="re-emit envelopes as JSON lines")
    ap.add_argument("--dir", help="read files from this local directory instead of the container")
    ap.add_argument("-n", type=int, default=5, help="tail rows to show (default 5)")
    a = ap.parse_args()

    access, b1 = parse(read_lines("access.log", a.dir), "access")
    fp, b2 = parse(read_lines("fingerprint.log", a.dir), "fingerprint")
    err, b3 = parse(read_lines("error.log", a.dir))
    alerts = [r for r in err if r["type"] == "waf_alert"]
    errors = [r for r in err if r["type"] != "waf_alert"]
    bad = b1 + b2 + b3

    if a.json:
        for r in access + fp + alerts + errors:
            print(json.dumps(r, ensure_ascii=False))
        return

    for title, rows, fn in (("access", access, show_access), ("fingerprint", fp, show_fp),
                            ("waf_alert (ModSecurity)", alerts, show_alerts), ("error (nginx, non-WAF)", errors, show_errors)):
        print(f"== {title}")
        fn(rows, a.n, a.all)
        print()
    if bad:
        print(f"(unparseable lines: {bad})")


if __name__ == "__main__":
    sys.exit(main())
