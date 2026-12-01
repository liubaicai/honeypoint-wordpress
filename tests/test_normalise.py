import sys, json, importlib.util, os
os.environ["SYSLOG_FORWARD"]=""
spec=importlib.util.spec_from_file_location("sc", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "single", "sidecar.py")); sc=importlib.util.module_from_spec(spec); spec.loader.exec_module(sc)

access = b'<190>Dec  1 06:25:33 7fb2e72c03a6 bw_access: {"ts":"2026-12-01T06:25:33+00:00","remote_addr":"203.0.113.7","http_x_forwarded_for":"-","x_real_ip":"-","realip_remote_addr":"203.0.113.7","host":"honeypot.local","request_method":"POST","request_uri":"/__fp/report","status":204,"body_bytes_sent":0,"http_user_agent":"curl/8.21.0","request_body":"{\\x22v\\x22:1,\\x22k\\x22:\\x22a\\\\b\\x22}","http_cookie":"-"}'
fp     = b'<134>Dec 01 06:25:33 7fb2e72c03a6 fp_report[37]: {"ts":"2026-12-01T06:25:33+0000","remote_addr":"203.0.113.7","peer_addr":"127.0.0.1","fp":{"v":1,"visitor_id":"7c1e"}}'
warn   = b'<188>Dec  1 06:25:33 7fb2e72c03a6 bw_error: 2026/12/01 06:25:33 [warn] 81#81: *106 ModSecurity: Warning. detected SQLi using libinjection. [file "/x/REQUEST-942.conf"] [line "46"] [id "942100"] [msg "SQL Injection Attack Detected via libinjection"] [data "Matched Data: s&1c found within ARGS:pwd: \xe2\x80\x99 OR 1=1-- -"] [severity "2"] [uri "/wp-login/"] [unique_id "179610633376.181858"], client: 203.0.113.7, server: honeypot.local, request: "GET /wp-login/?pwd=%27%20OR%201%3D1 HTTP/1.1", host: "honeypot.local", referrer: "http://honeypot.local:8088/wp-login/"'
denied = b'<187>Dec  1 06:25:33 7fb2e72c03a6 bw_error: 2026/12/01 06:25:33 [error] 81#81: *106 [client 203.0.113.7] ModSecurity: Access denied with code 403 (phase 2). Matched "Operator `Ge\' with parameter `5\' against variable `TX:BLOCKING_INBOUND_ANOMALY_SCORE\' (Value: `10\' ) [file "/x/REQUEST-949.conf"] [id "949110"] [msg ""] [severity "0"] [uri "/wp-login/"] [unique_id "179610633376.181858"], client: 203.0.113.7, server: honeypot.local, request: "GET /wp-login/ HTTP/1.1", host: "honeypot.local"'
ngxerr = b'<189>Dec  1 06:25:33 7fb2e72c03a6 bw_error: 2026/12/01 06:25:33 [notice] 1#1: start worker process 90'
garbage= b'this is not syslog at all'
badjson=b'<190>Dec  1 06:25:33 7fb2e72c03a6 bw_access: {not json'

fails=0
def check(name, cond, detail=""):
    global fails
    print(("  ok   " if cond else "  FAIL ")+name+("" if cond else "  -> "+str(detail))); fails += (not cond)

for name,pkt,exp in [("access",access,"access"),("fp",fp,"fingerprint"),("warn",warn,"waf_alert"),("denied",denied,"waf_alert"),("ngxerr",ngxerr,"error"),("garbage",garbage,"unknown"),("badjson",badjson,"access")]:
    env=sc.normalise(pkt,"127.0.0.1"); f=sc.frame(env); line=f.decode()
    m=sc.RFC3164_RX.match(line)
    print(f"[{name}]")
    check("type=="+exp, env["type"]==exp, env["type"])
    check("frame parses as our own RFC3164", bool(m), line[:80])
    check("frame tag is honeypot", m and m.group(6)=="honeypot", m and m.group(6))
    check("frame has [pid]-free header", "[37]" not in line.split(":")[0]+line.split(":")[1], line[:60])
    body=json.loads(m.group(7))
    check("body is JSON with ts/type/hostname/src_ip/data", all(k in body for k in ("ts","type","hostname","src_ip","data")), str(body)[:80])
    check("body.type matches", body["type"]==exp)
    if exp in ("access","fingerprint","waf_alert") and name!="badjson": check("src_ip extracted", body["src_ip"]=="203.0.113.7", str(body["src_ip"]))
    if name=="badjson": check("bad json -> src_ip None", body["src_ip"] is None, str(body["src_ip"]))
    print()
    # print key fields for eyeballing
    d=body["data"]
    if exp=="waf_alert": print("   ->", {k:d[k] for k in ("id","msg","client","blocked","conn","unique_id","level")})
    if exp=="access": print("   ->", {k:d.get(k) for k in ("remote_addr","request_uri","status","request_body")})
    if exp=="fingerprint": print("   ->", d["fp"])
    if exp=="error": print("   ->", d)
    if exp=="unknown": print("   ->", d)

# access body escape decoding: request_body must be a valid string with " and \
e=sc.normalise(access,"127.0.0.1"); rb=e["data"]["request_body"]
check("request_body unescaped to valid JSON text", rb=='{"v":1,"k":"a\\b"}', repr(rb))
check("request_body == original body bytes", rb=='{"v":1,"k":"a'+chr(92)+'b"}', repr(rb))
# bad json kept raw, not dropped
e=sc.normalise(badjson,"127.0.0.1"); check("bad json preserved as raw", "raw" in e["data"], str(e["data"]))
# PRI semantics
for pkt,exp in ((access,190),(warn,188),(denied,187),(fp,190)):
    env=sc.normalise(pkt,"127.0.0.1"); pri=int(sc.PRI_RX.match(sc.frame(env).decode()).group(1))
    check(f"PRI for {env['type']} == {exp}", pri==exp, pri)
print("\nFAILS:", fails)
sys.exit(1 if fails else 0)
