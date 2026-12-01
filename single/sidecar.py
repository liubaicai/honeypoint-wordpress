#!/usr/bin/env python3
"""
honeypoint sidecar — runs INSIDE the single BunkerWeb container and does three jobs:

  1. HTTP  : serve /__fp/fp.js  and accept POST /__fp/report  (browser fingerprint)
  2. syslog: listen on 127.0.0.1:514/udp (what nginx logs to), write each tag to its
             own file under LOG_DIR, and optionally forward every packet untouched to a
             remote syslog collector (SYSLOG_FORWARD=host:port[:tcp|udp]).
  3. syslog out: fingerprint reports are emitted to that same listener so they land in
             the same pipeline as nginx access/error logs.

Everything is stdlib-only so the image stays = official bunkerweb + this file.

Why forward at the UDP level instead of configuring nginx with two access_log lines:
nginx syslog targets must be literal hostnames (no variables), and we want the local
copy to survive even when the remote SIEM is unreachable. One local listener, one
optional forwarder, no nginx duplication.

Threading model: one listener thread for syslog, ThreadingHTTPServer for HTTP.
"""
import json
import os
import re
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ---- config ---------------------------------------------------------------
SYSLOG_LISTEN_PORT = int(os.environ.get("SYSLOG_LISTEN_PORT", "514"))   # nginx logs here
LOG_DIR = os.environ.get("LOG_DIR", "/data/logs")
FP_PATH = os.environ.get("FP_PATH", "/__fp").rstrip("/")
HTTP_PORT = int(os.environ.get("SIDECAR_HTTP_PORT", "8000"))
MAX_BODY = int(os.environ.get("MAX_BODY", str(256 * 1024)))

# Remote forwarding: "host:port" (udp) or "host:port:tcp"
_fwd = os.environ.get("SYSLOG_FORWARD", "").strip()
FORWARD = None
if _fwd:
    parts = _fwd.split(":")
    if len(parts) < 2:
        raise SystemExit(f"SYSLOG_FORWARD must be host:port[:tcp|udp], got {_fwd!r}")
    FORWARD = (parts[0], int(parts[1]), parts[2].lower() if len(parts) > 2 else "udp")

HERE = os.path.dirname(os.path.abspath(__file__))
FP_JS_PATH = os.path.join(HERE, "static", "fp.js")

_catch_all = "other.log"

# Lines we write:  <rfc3339 time> <sender ip> <tag>: <msg>
# (same shape the previous rsyslog receiver produced, so tools/parse_logs.py keeps working)
#
# ---------------------------------------------------------------------------
# Incoming packets (before normalisation)
#   nginx access_log : <190>Dec  1 06:25:33 <host> bw_access: {json}
#   nginx error_log  : <188>Dec  1 06:25:33 <host> bw_error: 2026/12/01 06:25:33 [warn] 81#81: *106 ModSecurity: ...
#   sidecar emit     : <134>Dec 01 06:25:33 <host> fp_report[37]: {json}
# nginx's timestamp is hardcoded ("%s %2d" -> day is space-padded), so the three
# sources differ in header shape AND payload type. We normalise ALL of them here,
# at the only choke point every packet passes through, into one frame:
#
#   <PRI><RFC3164 time, zero-padded> <hostname> honeypot: <single-line JSON>
#
# so the receiver needs exactly one rule: json.loads(msg), then switch on "type".
# ---------------------------------------------------------------------------
PRI_RX = re.compile(r"^<(\d{1,3})>")
RFC3164_RX = re.compile(
    r"^(?:<\d{1,3}>)?[A-Z][a-z]{2}\s+(\d{1,2})\s(\d{2}):(\d{2}):(\d{2})\s+(\S+)\s+([A-Za-z0-9_\-]+)(?:\[\d+\])?:\s?(.*)$",
    re.S,
)
NGINX_ERR_RX = re.compile(
    r"^(?P<ts>\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[(?P<lvl>\w+)\] (?P<proc>\d+#\d+): (?:\*(?P<conn>\d+) )?(?P<msg>.*)$"
)
# ModSecurity key/value pairs inside the message
_MS_FIELDS = {
    "id": r"\[id \"([^\"]*)\"\]",
    "msg": r"\[msg \"([^\"]*)\"\]",
    "severity": r"\[severity \"([^\"]*)\"\]",
    "uri": r"\[uri \"([^\"]*)\"\]",
    "unique_id": r"\[unique_id \"([^\"]*)\"\]",
    "file": r"\[file \"([^\"]*)\"\]",
    "data": r"\[data \"([^\"]*)\"\]",
    "ver": r"\[ver \"([^\"]*)\"\]",
}
# nginx's own trailing context on error lines:  , client: .., server: .., request: "..", host: "..", referrer: ".."
_NGX_TAIL = {
    "client": r", client: ([^,]+)",
    "server": r", server: ([^,]+)",
    "request": r", request: \"(.*)\", host:",
    "host": r", host: \"([^\"]*)\"",
    "referrer": r", referrer: \"([^\"]*)\"",
}
UNIFIED_TAG = "honeypot"
# severity per event type (syslog severity 0=emerg..7=debug); mirrors what nginx/sidecar used
_SEV = {"access": 6, "fingerprint": 6, "waf_alert": 4, "error": 5}
_FACILITY = 23  # local7, same as nginx
# SYSLOG_RAW=1 forwards the original packets untouched (pre-normalisation behaviour)
RAW_FORWARD = os.environ.get("SYSLOG_RAW", "").strip().lower() in ("1", "yes", "true")
# nginx emits ~110 [INIT]/"start worker" lines at boot; they carry no security signal.
# SYSLOG_BOOT_NOISE=1 keeps forwarding them (default: dropped from the remote feed, still written locally).
FORWARD_BOOT_NOISE = os.environ.get("SYSLOG_BOOT_NOISE", "").strip().lower() in ("1", "yes", "true")
_BOOT_RX = re.compile(r"^\[INIT|^\[INIT-WORKER\]|^start worker|^using the |^nginx/|^built by|^OS: |^getrlimit|^ModSecurity-nginx|^libmodsecurity|^ModSecurity audit")


def log(*a):
    print(time.strftime("[%Y-%m-%d %H:%M:%S]"), *a, file=sys.stderr, flush=True)


def _rx_get(patterns: dict, text: str):
    out = {}
    for k, rx in patterns.items():
        m = re.search(rx, text)
        out[k] = m.group(1) if m else None
    return out


def normalise(data: bytes, addr_ip: str):
    """Turn any incoming syslog packet into (type, envelope_dict). Never raises."""
    text = data.decode("utf-8", "replace").rstrip("\n")
    pri_m = PRI_RX.match(text)
    pri = int(pri_m.group(1)) if pri_m else None
    m = RFC3164_RX.match(text)
    tag, msg = (m.group(6), m.group(7)) if m else ("-", PRI_RX.sub("", text))
    hostname = m.group(5) if m else None
    tag_l = tag.lower()
    now_ms = int(time.time() * 1000)
    now = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now_ms / 1000)) + "Z"

    # ts_ms = same instant as ts, as an integer: downstream SIEMs/DSLs that cannot parse
    # ISO strings can take it directly (suricata/IDS feeds carry log.timestamp the same way).
    env = {"ts": now, "ts_ms": now_ms, "type": None, "hostname": hostname,
           "src_ip": None, "tag": tag_l, "data": {}}

    if tag_l.startswith("bw_access"):
        env["type"] = "access"
        try:
            d = json.loads(msg)
        except json.JSONDecodeError:
            try:  # nginx escape=json writes " as \x22 and \ as \x5C. We are INSIDE a JSON string, so
                  # the decoded char must itself be JSON-escaped: " -> \" , \x5C -> \\ , else it would
                  # join the next byte into a bogus escape (e.g. \x5C + "b" -> backspace).
                def _unesc(mm):
                    c = chr(int(mm.group(1), 16))
                    return chr(92) + c if c in (chr(34), chr(92)) else c
                d = json.loads(re.sub(r"\\x([0-9a-fA-F]{2})", _unesc, msg))
            except json.JSONDecodeError:
                d = {"raw": msg}
        env["data"] = d
        env["src_ip"] = d.get("remote_addr")
        return env

    if tag_l.startswith("fp_report"):
        env["type"] = "fingerprint"
        try:
            env["data"] = json.loads(msg)
        except json.JSONDecodeError:
            env["data"] = {"raw": msg}
        env["src_ip"] = env["data"].get("remote_addr")
        return env

    if tag_l.startswith("bw_error"):
        n = NGINX_ERR_RX.match(msg)
        if n and "ModSecurity:" in n.group("msg"):
            env["type"] = "waf_alert"
            d = {"level": n.group("lvl"), "conn": n.group("conn"), "nginx_ts": n.group("ts"),
                 "blocked": "Access denied" in n.group("msg")}
            d.update(_rx_get(_MS_FIELDS, n.group("msg")))
            # CRS anomaly score: blocking evaluation line carries TX:BLOCKING_INBOUND_ANOMALY_SCORE (Value: `10')
            sc = re.search(r"BLOCKING_INBOUND_ANOMALY_SCORE' \(Value: `(\d+)'", n.group("msg"))
            d["score"] = int(sc.group(1)) if sc else 0
            d.update(_rx_get(_NGX_TAIL, n.group("msg")))
            d["raw"] = n.group("msg")
            env["data"] = d
            env["src_ip"] = d.get("client")
        elif n:
            env["type"] = "error"
            env["data"] = {"level": n.group("lvl"), "conn": n.group("conn"), "nginx_ts": n.group("ts"), "raw": n.group("msg")}
            env["src_ip"] = (_rx_get(_NGX_TAIL, n.group("msg"))).get("client")
        else:
            env["type"] = "error"
            env["data"] = {"raw": msg}
        return env

    env["type"] = "unknown"
    env["data"] = {"raw": msg}
    env["src_ip"] = addr_ip if addr_ip != "127.0.0.1" else None
    return env


def frame(env: dict) -> bytes:
    """Serialise an envelope into the unified syslog frame."""
    sev = _SEV.get(env["type"], 6)
    # a WAF block is an error (3), a WAF warning stays warning (4) — mirrors nginx's own levels
    if env["type"] == "waf_alert" and env.get("data", {}).get("blocked"):
        sev = 3
    packet = "<%d>%s %s %s: %s" % (
        _FACILITY * 8 + sev,
        time.strftime("%b %d %H:%M:%S", time.gmtime()),
        env.get("hostname") or socket.gethostname(),
        UNIFIED_TAG,
        json.dumps(env, ensure_ascii=False, separators=(",", ":")),
    )
    return packet.encode("utf-8", "replace")


# ---------------------------------------------------------------------------
# syslog listener + forwarder
# ---------------------------------------------------------------------------
def _open_forward_socket():
    if not FORWARD:
        return None
    host, port, proto = FORWARD
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if proto == "udp" else socket.SOCK_STREAM)
    if proto == "tcp":
        s.settimeout(2)
    s.connect((host, port))
    return s


def _writer_for(name):
    path = os.path.join(LOG_DIR, name)
    return open(path, "a", encoding="utf-8", errors="replace", buffering=1)


# local files are keyed by event type, so the four files keep their meaning
_TYPE_FILES = {"access": "access.log", "fingerprint": "fingerprint.log", "waf_alert": "error.log", "error": "error.log"}


def syslog_worker():
    os.makedirs(LOG_DIR, exist_ok=True)
    writers = {n: _writer_for(n) for n in set(_TYPE_FILES.values()) | {_catch_all}}
    fwd_sock = None
    if FORWARD:
        try:
            fwd_sock = _open_forward_socket()
            log(f"syslog forward -> {FORWARD[0]}:{FORWARD[1]}/{FORWARD[2]} ({'raw' if RAW_FORWARD else 'normalised'})")
        except OSError as e:
            log(f"syslog forward unavailable ({e}); will retry per packet")

    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", SYSLOG_LISTEN_PORT))
    srv.settimeout(1.0)
    log(f"syslog listener on 127.0.0.1:{SYSLOG_LISTEN_PORT}/udp -> {LOG_DIR}")

    while True:
        try:
            data, addr = srv.recvfrom(65535)
        except socket.timeout:
            continue
        except OSError:
            continue

        env = normalise(data, addr[0])
        out = data if RAW_FORWARD else frame(env)

        # Remote SIEM: one packet per event, already in the unified format
        if FORWARD and not (env["type"] == "error" and not FORWARD_BOOT_NOISE
                            and _BOOT_RX.match(str(env.get("data", {}).get("raw", "")))):
            try:
                if fwd_sock is None:
                    fwd_sock = _open_forward_socket()
                fwd_sock.send(out)
            except OSError as e:
                log(f"forward failed: {e}")
                try:
                    fwd_sock.close()
                except Exception:
                    pass
                fwd_sock = None

        # Local copy: <receive time> <sender> <type>: <envelope json>
        fname = _TYPE_FILES.get(env["type"], _catch_all)
        try:
            writers[fname].write("%s %s %s: %s\n" % (
                env["ts"], addr[0], env["type"], json.dumps(env["data"], ensure_ascii=False)))
        except OSError as e:
            log(f"write {fname} failed: {e}")


def emit(tag: str, msg: str, facility: int = 16, severity: int = 6):
    """Send a message to our own syslog listener so it follows the same path as nginx logs."""
    pri = facility * 8 + severity
    packet = f"<{pri}>{time.strftime('%b %d %H:%M:%S')} {socket.gethostname()} {tag}[{os.getpid()}]: {msg}"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.sendto(packet.encode("utf-8", "replace"), ("127.0.0.1", SYSLOG_LISTEN_PORT))
    finally:
        s.close()


# ---------------------------------------------------------------------------
# HTTP: fp.js + report endpoint
# ---------------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    server_version = "honeypoint-sidecar/0.2"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass  # nginx already access-logs this; avoid duplicate noise

    def _client_ip(self):
        return (self.headers.get("X-Real-IP")
                or self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
                or self.client_address[0])

    def _send(self, code, body: bytes, ctype: str):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?", 1)[0] == FP_PATH + "/fp.js":
            try:
                with open(FP_JS_PATH, "rb") as f:
                    body = f.read()
            except OSError as e:
                log("fp.js missing:", e)
                return self._send(500, b"fp.js unavailable", "text/plain")
            return self._send(200, body, "application/javascript; charset=utf-8")
        self._send(404, b"not found", "text/plain")

    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):
        if self.path.split("?", 1)[0] != FP_PATH + "/report":
            return self._send(404, b"not found", "text/plain")
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            n = 0
        if n <= 0 or n > MAX_BODY:
            return self._send(413 if n else 400, b"bad length", "text/plain")
        raw = self.rfile.read(n)
        try:
            payload = json.loads(raw)
        except Exception:
            return self._send(400, b"invalid json", "text/plain")

        envelope = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "remote_addr": self._client_ip(),
            "peer_addr": self.client_address[0],
            "user_agent": self.headers.get("User-Agent", ""),
            "origin": self.headers.get("Origin", ""),
            "referer": self.headers.get("Referer", ""),
            "fp": payload,
        }
        emit("fp_report", json.dumps(envelope, ensure_ascii=False, separators=(",", ":")))
        self._send(204, b"", "text/plain")


def main():
    log(f"sidecar: http on 127.0.0.1:{HTTP_PORT}{FP_PATH}, syslog in 127.0.0.1:{SYSLOG_LISTEN_PORT}/udp, "
        f"logs -> {LOG_DIR}, forward -> {FORWARD or 'disabled'}")
    threading.Thread(target=syslog_worker, daemon=True).start()
    srv = ThreadingHTTPServer(("127.0.0.1", HTTP_PORT), Handler)
    srv.daemon_threads = True
    srv.serve_forever()


if __name__ == "__main__":
    main()
