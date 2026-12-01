# honeypoint-wordpress

蜜罐 WordPress，**单容器**：WAF 反向代理 + 全量请求日志（syslog 外发）+ 浏览器指纹注入采集。

```
                 ┌──────────────────── honeypoint 容器 ────────────────────┐
Internet ──8080──►  nginx (BunkerWeb 1.6 + ModSecurity + OWASP CRS 4)       │
                 │   ● access_log  → 127.0.0.1:514 (JSON：remote_addr/XFF/body/cookie…) │
                 │   ● error_log   → 127.0.0.1:514 (ModSecurity 拦截告警 + client IP)   │
                 │   ● sub_filter  → 每个 HTML 的 </body> 前注入 /__fp/fp.js            │
                 │   ● /__fp/*     → 反代到 sidecar                               │
                 │   ● 静态站点   → /var/www/html/<SERVER_NAME>/ (wordpress-static)     │
                 │                                                              │
                 │   sidecar.py (python, 127.0.0.1:8000 + 127.0.0.1:514/udp)          │
                 │     ● GET  /__fp/fp.js      指纹脚本（自包含，无 CDN）              │
                 │     ● POST /__fp/report     指纹 → tag=fp_report 发到本地 syslog   │
                 │     ● syslog 监听 127.0.0.1:514  按 tag 落盘 /data/logs/*.log      │
                 │     ● SYSLOG_FORWARD 非空时 → 原样转发到远端 SIEM（UDP/TCP）        │
                 └──────────────────────────────────────────────────────────────────────┘
```

## 用法

### 1. 启动

```bash
cp .env.example .env            # 按需修改：端口、站点名、SYSLOG_FORWARD、真实 IP 三项
docker compose up -d --build
docker compose ps                      # 只有 honeypoint 一个服务，约 10 秒后 healthy
docker logs honeypoint                 # 看到 "Starting nginx ..." 且无 Exception 即正常
```

要求：Docker + Compose v2。镜像基于 `bunkerity/bunkerweb:1.6`，容器以非 root（uid 101）运行，不挂 docker.sock。

### 2. 访问

站点 Host 必须是 `honeypot.local`（`.env` 的 `SITE_HOST`，可改）：

```bash
# 浏览器：先在 hosts 里加一行
127.0.0.1  honeypot.local
# 然后打开 http://honeypot.local:8088/  —— 页面会自动加载 fp.js 并回传指纹

# 命令行
curl -s -H 'Host: honeypot.local' http://127.0.0.1:8088/ | grep -c __fp      # 1 → 已注入指纹脚本
curl -s -H 'Host: honeypot.local' 'http://127.0.0.1:8088/?id=1%20UNION%20SELECT%20x' \
     -o /dev/null -w '%{http_code}\n'                                          # 403 → WAF 生效
```

端口 8088 来自 `.env` 的 `BW_HTTP_PORT`（80 被宿主机其它服务占用）。

### 3. 看日志

```bash
python3 tools/parse_logs.py                 # 按 type 汇总：来源 IP、WAF 命中规则、阻断数、指纹
python3 tools/parse_logs.py --json | jq .   # 纯 JSON 输出，便于二次处理
docker compose exec honeypoint tail -f /data/logs/access.log
```

日志在容器内命名卷 `hp-logs`，每行 `<ts> <sender> <type>: <data-json>`，与外发 syslog 的 JSON 内容一致：

| 文件 | `type` | 内容 |
|---|---|---|
| `access.log` | `access` | 每个请求一行 |
| `error.log` | `waf_alert` / `error` | **ModSecurity 告警**（攻击命中规则）+ 其它 nginx 错误 |
| `fingerprint.log` | `fingerprint` | 浏览器回传的指纹 |
| `other.log` | `unknown` | 未识别报文的兜底，正常应为空 |

### 4. 改配置

| 要改什么 | 改哪里 | 生效 |
|---|---|---|
| 端口 / 站点名 / syslog 目标 | `.env` | `docker compose up -d` |
| 任意 BunkerWeb 设置 | `compose.yaml` 的 `environment:`（见 [BunkerWeb 文档](https://docs.bunkerweb.io/)） | `docker compose up -d` |
| `single/` 下的代码或 Dockerfile | — | `docker compose up -d --build` |

常用开关（在 `compose.yaml` 里取消注释）：

```yaml
environment:
  # 前面有 CDN / LB 时，拿真实来源 IP（REMOTE_ADDR 否则是 CDN 地址）
  USE_REAL_IP: "yes"
  REAL_IP_FROM: "203.0.113.0/24"      # 换成你的 CDN 网段
  REAL_IP_HEADER: "X-Forwarded-For"   # Cloudflare 用 CF-Connecting-IP

  # 只告警不拦截（纯观察模式）
  MODSECURITY_SEC_RULE_ENGINE: "DetectionOnly"
```

## syslog

### 统一格式

honeypot 发出的**每一条** syslog 报文都是同一个样子：

```
<PRI>Mmm dd hh:mm:ss <hostname> honeypot: <一行 JSON>
```

- 头部：RFC 3164，日期两位零填充，tag 固定为 `honeypot`，不带 pid
- 内容：**一个 JSON 对象**，四种事件共用同一个外层

```json
{
  "ts":       "2026-12-01T06:37:38Z",     // sidecar 收到的时间（UTC）
  "type":     "waf_alert",               // access | fingerprint | waf_alert | error | unknown
  "hostname": "7f02ccbe3a30",            // honeypot 容器 hostname
  "src_ip":   "203.0.113.7",             // 来源 IP（取不到为 null）
  "tag":      "bw_error",                // 原始来源：bw_access | bw_error | fp_report
  "data":     { ... }                    // 按 type 不同，见下表
}
```

接收方只需要**一条解析规则**：剥掉 RFC 3164 头 → `json.loads(body)` → 按 `type` 分流。

| `type` | 来源 | `data` 内容 | PRI |
|---|---|---|---|
| `access` | nginx access_log | 原始访问日志 JSON（`remote_addr` / `request_uri` / `status` / `request_body` …） | `<190>` |
| `fingerprint` | 浏览器指纹回传 | `remote_addr` + `fp`（canvas/WebGL/字体/时区/UA-CH …） | `<190>` |
| `waf_alert` | ModSecurity 命中规则 | 已结构化：`id` / `msg` / `client` / `request` / `blocked` / `unique_id` / `conn` + `raw` 原文 | 警告 `<188>`，**阻断 `<187>`** |
| `error` | 其它 nginx 错误 | `level` + `raw` | 跟随 nginx 级别 |

> nginx 自己发出的三种报文格式并不一致（时间 `Dec  1` vs `Dec 01`、tag 有无 `[pid]`、payload 有 JSON 有自由文本），
> 且 nginx 的 syslog 格式硬编码无法修改。统一在 sidecar 里完成：所有报文都经过 `127.0.0.1:514` → sidecar → 归一化 → 转发，
> 远端只会看到上面的统一格式。原始报文仍然一字不差地保留在 `data.raw` / `data` 里。

### 外发目标

`.env`：

```ini
SYSLOG_FORWARD=10.0.0.5:514          # UDP（默认）
SYSLOG_FORWARD=10.0.0.5:514:tcp      # TCP
SYSLOG_FORWARD=                      # 留空 = 只落本地，不外发
```

改完 `docker compose up -d`。容器启动时 nginx 的 ~110 条 `[INIT]` 初始化日志**不会转发**（本地照常记录）；
需要的话 `compose.yaml` 加 `SYSLOG_BOOT_NOISE: "1"`。UDP 无重传：远端不可达期间只在 sidecar 日志里记 `forward failed`，
本地落盘不受影响，但那几条不会补发——需要可靠投递就用 `:tcp`。`SYSLOG_RAW: "1"` 可切回转发原始报文（不归一化）。

### 完整示例：一次 SQL 注入被拦截

场景：同一来源 `203.0.113.7` 先访问登录页（页面注入的 fp.js 回传了一份设备指纹），随后用 sqlmap 向同一个登录页提交
`pwd=' OR 1=1-- -`，被 CRS 拦截。下面是远端 syslog **实际收到的 7 帧**，按到达顺序，一字未改
（只把本机测试的网关地址替换成了公网示例地址）。前 3 帧用 curl 模拟浏览器行为，所以 UA 显示 `curl/8.21.0`。

**① 访问登录页 —— `access`**

```
<190>Dec 01 06:37:38 7f02ccbe3a30 honeypot: {"ts":"2026-12-01T06:37:38Z","type":"access","hostname":"7f02ccbe3a30","src_ip":"203.0.113.7","tag":"bw_access","data":{"ts":"2026-12-01T06:37:38+00:00","remote_addr":"203.0.113.7","http_x_forwarded_for":"-","x_real_ip":"-","realip_remote_addr":"203.0.113.7","host":"honeypot.local","request_method":"GET","request_uri":"/wp-login/","status":200,"body_bytes_sent":5103,"http_referer":"-","http_user_agent":"curl/8.21.0","request_time":0.004,"request_id":"2726bad7180e5fd28c253a46b927ec69","server_port":"8080","scheme":"http","content_type":"text/html","args":"-","request_body":"-","http_cookie":"-","http_authorization":"-","http_accept_language":"-"}}
```

**② 页面脚本回传指纹 —— `fingerprint`**

```
<190>Dec 01 06:37:38 7f02ccbe3a30 honeypot: {"ts":"2026-12-01T06:37:38Z","type":"fingerprint","hostname":"7f02ccbe3a30","src_ip":"203.0.113.7","tag":"fp_report","data":{"ts":"2026-12-01T06:37:38+0000","remote_addr":"203.0.113.7","peer_addr":"127.0.0.1","user_agent":"curl/8.21.0","origin":"","referer":"","fp":{"v":1,"visitor_id":"7c1e9b04a3f5","page":{"url":"http://honeypot.local:8088/wp-login/"},"navigator":{"userAgent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0","platform":"Win32","webdriver":true},"webgl":{"unmaskedRenderer":"ANGLE (NVIDIA GeForce RTX 3060)"}}}}
```

`src_ip` 与 ① 完全一致——这就是"指纹 ↔ 请求"的关联键。`webdriver: true` 说明这个"浏览器"是 Selenium/Puppeteer 一类工具在驱动。

**③ 指纹回传这个 POST 本身也被记了一条 —— `access`**

```
<190>Dec 01 06:37:38 7f02ccbe3a30 honeypot: {"ts":"2026-12-01T06:37:38Z","type":"access","hostname":"7f02ccbe3a30","src_ip":"203.0.113.7","tag":"bw_access","data":{"ts":"2026-12-01T06:37:38+00:00","remote_addr":"203.0.113.7","http_x_forwarded_for":"-","x_real_ip":"-","realip_remote_addr":"203.0.113.7","host":"honeypot.local","request_method":"POST","request_uri":"/__fp/report","status":204,"body_bytes_sent":0,"http_referer":"-","http_user_agent":"curl/8.21.0","request_time":0.004,"request_id":"2ec2e3cb66e1ebabb9359ef9635e867f","server_port":"8080","scheme":"http","content_type":"text/plain","args":"-","request_body":"{\"v\":1,\"visitor_id\":\"7c1e9b04a3f5\",\"page\":{\"url\":\"http://honeypot.local:8088/wp-login/\"},\"navigator\":{\"userAgent\":\"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0\",\"platform\":\"Win32\",\"webdriver\":true},\"webgl\":{\"unmaskedRenderer\":\"ANGLE (NVIDIA GeForce RTX 3060)\"}}","http_cookie":"-","http_authorization":"-","http_accept_language":"-"}}
```

`data.request_body` 是原始请求体字节（nginx 的 `\x22` / `\x5C` 转义已还原为 `"` / `\`）。

**④ CRS 命中第一条规则 —— `waf_alert`（警告）**

```
<188>Dec 01 06:37:38 7f02ccbe3a30 honeypot: {"ts":"2026-12-01T06:37:38Z","type":"waf_alert","hostname":"7f02ccbe3a30","src_ip":"203.0.113.7","tag":"bw_error","data":{"level":"warn","conn":"69","nginx_ts":"2026/12/01 06:37:38","blocked":false,"id":"913100","msg":"Found User-Agent associated with security scanner","severity":"2","uri":"/wp-login/","unique_id":"179610705861.460735","file":"/usr/share/bunkerweb/core/modsecurity/files/coreruleset-v4/rules/REQUEST-913-SCANNER-DETECTION.conf","data":"Matched Data: sqlmap found within REQUEST_HEADERS:User-Agent: sqlmap/1.7.12#stable (https://sqlmap.org)","ver":"OWASP_CRS/4.30.0","client":"203.0.113.7","server":"honeypot.local","request":"GET /wp-login/?log=admin&pwd=%27%20OR%201%3D1--%20-&wp-submit=Log+In HTTP/1.1","host":"honeypot.local","referrer":null,"raw":"ModSecurity: Warning. Matched \"Operator `PmFromFile' with parameter `scanners-user-agents.data' against variable `REQUEST_HEADERS:User-Agent' (Value: `sqlmap/1.7.12#stable (https://sqlmap.org)' ) [file \"/usr/share/bunkerweb/core/modsecurity/files/coreruleset-v4/rules/REQUEST-913-SCANNER-DETECTION.conf\"] [line \"38\"] [id \"913100\"] [rev \"\"] [msg \"Found User-Agent associated with security scanner\"] [data \"Matched Data: sqlmap found within REQUEST_HEADERS:User-Agent: sqlmap/1.7.12#stable (https://sqlmap.org)\"] [severity \"2\"] [ver \"OWASP_CRS/4.30.0\"] [maturity \"0\"] [accuracy \"0\"] [tag \"application-multi\"] [tag \"language-multi\"] [tag \"platform-multi\"] [tag \"attack-reputation-scanner\"] [tag \"paranoia-level/1\"] [tag \"OWASP_CRS\"] [tag \"OWASP_CRS/SCANNER-DETECTION\"] [tag \"capec/1000/118/224/541/310\"] [hostname \"honeypot.local\"] [uri \"/wp-login/\"] [unique_id \"179610705861.460735\"] [ref \"o0,6v111,41\"], client: 203.0.113.7, server: honeypot.local, request: \"GET /wp-login/?log=admin&pwd=%27%20OR%201%3D1--%20-&wp-submit=Log+In HTTP/1.1\", host: \"honeypot.local\""}}
```

`data.id` = **913100**（扫描器 UA 识别）。`[severity "2"]` 是 ModSecurity 级别（2 = critical），CRS v4 按 `critical_anomaly_score=5` 记 5 分。

**⑤ CRS 命中第二条规则 —— `waf_alert`（警告）**

```
<188>Dec 01 06:37:38 7f02ccbe3a30 honeypot: {"ts":"2026-12-01T06:37:38Z","type":"waf_alert","hostname":"7f02ccbe3a30","src_ip":"203.0.113.7","tag":"bw_error","data":{"level":"warn","conn":"69","nginx_ts":"2026/12/01 06:37:38","blocked":false,"id":"942100","msg":"SQL Injection Attack Detected via libinjection","severity":"2","uri":"/wp-login/","unique_id":"179610705861.460735","file":"/usr/share/bunkerweb/core/modsecurity/files/coreruleset-v4/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf","data":"Matched Data: s&1c found within ARGS:pwd: ' OR 1=1-- -","ver":"OWASP_CRS/4.30.0","client":"203.0.113.7","server":"honeypot.local","request":"GET /wp-login/?log=admin&pwd=%27%20OR%201%3D1--%20-&wp-submit=Log+In HTTP/1.1","host":"honeypot.local","referrer":null,"raw":"ModSecurity: Warning. detected SQLi using libinjection. [file \"/usr/share/bunkerweb/core/modsecurity/files/coreruleset-v4/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf\"] [line \"46\"] [id \"942100\"] [rev \"\"] [msg \"SQL Injection Attack Detected via libinjection\"] [data \"Matched Data: s&1c found within ARGS:pwd: ' OR 1=1-- -\"] [severity \"2\"] [ver \"OWASP_CRS/4.30.0\"] [maturity \"0\"] [accuracy \"0\"] [tag \"application-multi\"] [tag \"language-multi\"] [tag \"platform-multi\"] [tag \"attack-sqli\"] [tag \"paranoia-level/1\"] [tag \"OWASP_CRS\"] [tag \"OWASP_CRS/ATTACK-SQLI\"] [tag \"capec/1000/152/248/66\"] [hostname \"honeypot.local\"] [uri \"/wp-login/\"] [unique_id \"179610705861.460735\"] [ref \"v29,12\"], client: 203.0.113.7, server: honeypot.local, request: \"GET /wp-login/?log=admin&pwd=%27%20OR%201%3D1--%20-&wp-submit=Log+In HTTP/1.1\", host: \"honeypot.local\""}}
```

`data.id` = **942100**（libinjection SQL 注入），`ARGS:pwd` 里的 `' OR 1=1-- -` 被识别，再记 5 分，累计 10。

**⑥ 异常分 10 ≥ 阈值 5，阻断 —— `waf_alert`（`blocked: true`，PRI `<187>`）**

```
<187>Dec 01 06:37:38 7f02ccbe3a30 honeypot: {"ts":"2026-12-01T06:37:38Z","type":"waf_alert","hostname":"7f02ccbe3a30","src_ip":"203.0.113.7","tag":"bw_error","data":{"level":"error","conn":"69","nginx_ts":"2026/12/01 06:37:38","blocked":true,"id":"949110","msg":"","severity":"0","uri":"/wp-login/","unique_id":"179610705861.460735","file":"/usr/share/bunkerweb/core/modsecurity/files/coreruleset-v4/rules/REQUEST-949-BLOCKING-EVALUATION.conf","data":"","ver":"OWASP_CRS/4.30.0","client":"203.0.113.7","server":"honeypot.local","request":"GET /wp-login/?log=admin&pwd=%27%20OR%201%3D1--%20-&wp-submit=Log+In HTTP/1.1","host":"honeypot.local","referrer":null,"raw":"[client 203.0.113.7] ModSecurity: Access denied with code 403 (phase 2). Matched \"Operator `Ge' with parameter `5' against variable `TX:BLOCKING_INBOUND_ANOMALY_SCORE' (Value: `10' ) [file \"/usr/share/bunkerweb/core/modsecurity/files/coreruleset-v4/rules/REQUEST-949-BLOCKING-EVALUATION.conf\"] [line \"222\"] [id \"949110\"] [rev \"\"] [msg \"\"] [data \"\"] [severity \"0\"] [ver \"OWASP_CRS/4.30.0\"] [maturity \"0\"] [accuracy \"0\"] [tag \"anomaly-evaluation\"] [tag \"OWASP_CRS\"] [hostname \"honeypot.local\"] [uri \"/wp-login/\"] [unique_id \"179610705861.460735\"] [ref \"\"], client: 203.0.113.7, server: honeypot.local, request: \"GET /wp-login/?log=admin&pwd=%27%20OR%201%3D1--%20-&wp-submit=Log+In HTTP/1.1\", host: \"honeypot.local\""}}
```

`data.id` = **949110**（CRS 阻断评估），`blocked: true`，PRI 从 `<188>` 降到 `<187>`。这一帧就是 SIEM 的告警触发条件：
`type == "waf_alert" and data.blocked == true`。

**⑦ 这次请求的访问日志 —— `access`**

```
<190>Dec 01 06:37:38 7f02ccbe3a30 honeypot: {"ts":"2026-12-01T06:37:38Z","type":"access","hostname":"7f02ccbe3a30","src_ip":"203.0.113.7","tag":"bw_access","data":{"ts":"2026-12-01T06:37:38+00:00","remote_addr":"203.0.113.7","http_x_forwarded_for":"-","x_real_ip":"-","realip_remote_addr":"203.0.113.7","host":"honeypot.local","request_method":"GET","request_uri":"/wp-login/?log=admin&pwd=%27%20OR%201%3D1--%20-&wp-submit=Log+In","status":403,"body_bytes_sent":39142,"http_referer":"-","http_user_agent":"sqlmap/1.7.12#stable (https://sqlmap.org)","request_time":0.004,"request_id":"ec470e1de913014ed26df661808a25a7","server_port":"8080","scheme":"http","content_type":"text/html; charset=utf-8","args":"log=admin&pwd=%27%20OR%201%3D1--%20-&wp-submit=Log+In","request_body":"-","http_cookie":"-","http_authorization":"-","http_accept_language":"-"}}
```

`status` 403，`body_bytes_sent` 39142（BunkerWeb 的拦截页面）。

#### 怎么把这 7 帧串起来

| 关联方式 | 用到的字段 |
|---|---|
| 请求 ↔ 告警 | ④⑤⑥ 的 `data.conn`（nginx 连接序号）一致；`data.unique_id` 一致；⑥ 的 `data.client` 与 ⑦ 的 `data.remote_addr` 一致 |
| 一次攻击的全部规则 | 按 `conn` 或 `unique_id` 聚合 ④⑤，`data.id` 得到 913100、942100，`data.msg` 是人话描述 |
| 攻击者 ↔ 设备 | ⑦ 的 `src_ip` ↔ ② 的 `src_ip`（同一 IP）。UA **不同**：⑦ 是 `sqlmap/…`，② 里是 Chrome——真实浏览器先踩点、自动化工具再打，本身就是情报 |
| 多级代理核对 | `data.http_x_forwarded_for` / `x_real_ip` / `realip_remote_addr` 同时记录；前面有 CDN 时务必开 `USE_REAL_IP` |

每条 `waf_alert` 的 `data` 里已经有 `client` / `request` / `host` / `referrer`（nginx 追加的请求上下文），
**不需要再去关联访问日志**就能从告警帧直接拿到来源 IP 和完整请求行。

### 接收端解析规则

一条规则通吃，以 rsyslog + 一行 Python 为例；任何能对 message 做 JSON 解析的 SIEM（Splunk、ELK、Wazuh …）同理：

```
# /etc/rsyslog.conf  —— 在 SIEM / 日志服务器上。所有帧 tag 相同，直接落一个文件即可
module(load="imudp")
input(type="imudp" address="0.0.0.0" port="514")
template(name="raw" type="string" string="%timegenerated% %fromhost-ip% %msg%\n")
*.* action(type="omfile" file="/var/log/honeypot/all.log" template="raw")
```

落盘后每行 = `<接收时间> <发送方> <JSON>`，之后统一处理：

```python
import json, re
FRAME = re.compile(r"^\S+ \S+ (\{.*\})$")          # <recv-ts> <sender> <json>
for line in open("/var/log/honeypot/all.log"):
    env = json.loads(FRAME.match(line.rstrip("\n")).group(1))
    if env["type"] == "waf_alert" and env["data"]["blocked"]:
        print("BLOCKED", env["src_ip"], env["data"]["id"], env["data"]["request"])
    elif env["type"] == "access":
        print("ACCESS ", env["src_ip"], env["data"]["status"], env["data"]["request_uri"])
```

快速验证能不能收到（任意机器，UDP 5514）：

```bash
python3 -c 'import socket,json;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(("0.0.0.0",5514))
while True:
    d,a=s.recvfrom(65535);e=json.loads(d.decode().split("honeypot: ",1)[1]);print(e["type"],e["src_ip"],e["data"].get("status") or e["data"].get("id"))'
```

然后 honeypot 的 `.env` 设 `SYSLOG_FORWARD=<该机器IP>:5514`，`docker compose up -d`，访问一次页面并提交一次攻击请求，
应依次看到 `access`、`fingerprint`、`access`、`waf_alert`、`waf_alert`、`waf_alert`、`access`。


### 示例：接入 caribbean（SOC 平台）的解析规则

下面是 [caribbean](https://git.bigtong.cn/mintsec/caribbean) 消费 honeypot 数据的真实接入方式，规则文件已随 caribbean 仓库提交：
`deploy/conf/worker_honeypot_web.dsl.json`。其它 SIEM 的解析思路完全一样——**一条规则：剥 RFC 3164 头 → `json.loads` → 按 `type` 分流**。

#### 数据流

```
honeypot ──SYSLOG_FORWARD──► syslog-forwarder (:5514/udp|tcp)
                               │  封装为 syslog-forwarder/v1 信封；JSON 消息体放进 message_json，并把顶层 key 平铺
                               ▼
                            Kafka topic "honeypot-web-logs"
                               │
                               ▼
                            Worker 任务「蜜罐Web日志」 ── DSL worker_honeypot_web.dsl.json ──► ClickHouse normalized_events
```

forwarder 封装后，一条 Kafka 消息长这样（下面是**合法 JSON**，可以直接贴进 caribbean 的规则测试框；信封字段在顶层，honeypot 的 JSON 同时出现在 `message_json` 和顶层平铺）：

```json
{
  "schema_version": "syslog-forwarder/v1",
  "forwarder_id": "syslog-forwarder-default",
  "source": "syslog",
  "log_type": "syslog",
  "ingest_time": "2026-12-01T06:47:29.900Z",
  "event_time": "2026-12-01T06:47:29Z",
  "transport": "udp",
  "listener": "udp-default",
  "remote_addr": "203.0.113.7:40000",
  "source_ip": "203.0.113.7",
  "raw": "<187>Dec  1 06:47:29 59a3c2a24993 honeypot: {\"ts\":\"2026-12-01T06:47:29Z\",\"ts_ms\":1796107649892,\"type\":\"waf_alert\",\"hostname\":\"59a3c2a24993\",\"src_ip\":\"203.0.113.7\",\"tag\":\"bw_error\",\"data\":{\"level\":\"error\",\"conn\":\"69\",\"blocked\":true,\"id\":\"949110\",\"msg\":\"\",\"uri\":\"/wp-login/\",\"unique_id\":\"179610764944.076775\",\"score\":10,\"client\":\"203.0.113.7\",\"request\":\"GET /wp-login/?log=admin&pwd=%27%20OR%201%3D1-- HTTP/1.1\",\"raw\":\"...\"}}",
  "message": "{\"ts\":\"2026-12-01T06:47:29Z\",\"ts_ms\":1796107649892,\"type\":\"waf_alert\",\"hostname\":\"59a3c2a24993\",\"src_ip\":\"203.0.113.7\",\"tag\":\"bw_error\",\"data\":{\"level\":\"error\",\"conn\":\"69\",\"blocked\":true,\"id\":\"949110\",\"msg\":\"\",\"uri\":\"/wp-login/\",\"unique_id\":\"179610764944.076775\",\"score\":10,\"client\":\"203.0.113.7\",\"request\":\"GET /wp-login/?log=admin&pwd=%27%20OR%201%3D1-- HTTP/1.1\",\"raw\":\"...\"}}",
  "syslog_format": "rfc3164",
  "priority": 187,
  "facility": 23,
  "facility_label": "local7",
  "severity": 3,
  "severity_label": "err",
  "host": "59a3c2a24993",
  "hostname": "59a3c2a24993",
  "app_name": "honeypot",
  "message_json": {
    "ts": "2026-12-01T06:47:29Z",
    "ts_ms": 1796107649892,
    "type": "waf_alert",
    "hostname": "59a3c2a24993",
    "src_ip": "203.0.113.7",
    "tag": "bw_error",
    "data": {
      "level": "error",
      "conn": "69",
      "blocked": true,
      "id": "949110",
      "msg": "",
      "uri": "/wp-login/",
      "unique_id": "179610764944.076775",
      "score": 10,
      "client": "203.0.113.7",
      "request": "GET /wp-login/?log=admin&pwd=%27%20OR%201%3D1-- HTTP/1.1",
      "raw": "..."
    }
  },
  "ts": "2026-12-01T06:47:29Z",
  "ts_ms": 1796107649892,
  "type": "waf_alert",
  "src_ip": "203.0.113.7",
  "tag": "bw_error",
  "data": {
    "level": "error",
    "conn": "69",
    "blocked": true,
    "id": "949110",
    "msg": "",
    "uri": "/wp-login/",
    "unique_id": "179610764944.076775",
    "score": 10,
    "client": "203.0.113.7",
    "request": "GET /wp-login/?log=admin&pwd=%27%20OR%201%3D1-- HTTP/1.1",
    "raw": "..."
  }
}
```

> `hostname` 保留 forwarder 自己解析的值（`59a3c2a24993`），honeypot 的在 `message_json.hostname`；DSL 两者都取。

#### 解析规则（DSL 全文）

```json
{
  "metadata": {
    "name": "honeypot-web-events",
    "version": "1.0",
    "model_id": 0,
    "description": "honeypot-wordpress 统一 syslog 帧解析：access / fingerprint / waf_alert 三类事件落到 normalized_events（经 syslog-forwarder 封装，JSON 消息体平铺在 message_json）"
  },
  "matchers": [
    {
      "type": "field",
      "target": "type",
      "in": [
        "access",
        "fingerprint",
        "waf_alert"
      ]
    }
  ],
  "pipeline": [
    {
      "step": "aggregate",
      "function": "coalesce",
      "targets": [
        "$event.message_json.data",
        "$event.data"
      ],
      "into": "data"
    },
    {
      "step": "extract",
      "source": "ts",
      "target": "event_time",
      "type": "datetime",
      "transform": "parse_time",
      "args": [
        "RFC3339"
      ]
    },
    {
      "step": "transform",
      "target": "event_time",
      "function": "coalesce",
      "args": [
        "$event.event_time",
        "$event.ingest_time"
      ]
    },
    {
      "step": "extract",
      "type": "int",
      "source": "ts_ms",
      "target": "log_timestamp_ms",
      "default": 0
    },
    {
      "step": "extract",
      "source": "src_ip",
      "target": "src_ip",
      "default": ""
    },
    {
      "step": "transform",
      "target": "src_ip",
      "function": "coalesce",
      "args": [
        "$event.source_ip"
      ]
    },
    {
      "step": "extract",
      "source": "hostname",
      "target": "host",
      "default": ""
    },
    {
      "step": "transform",
      "target": "host",
      "function": "coalesce",
      "args": [
        "$event.host",
        "$event.hostname"
      ]
    },
    {
      "step": "extract",
      "source": "",
      "target": "log_type",
      "default": "honeypot_web"
    },
    {
      "step": "extract",
      "source": "type",
      "target": "event_type",
      "default": ""
    },
    {
      "step": "extract",
      "type": "int",

#### 字段映射

| `type` | normalized_events 列 | 取值 |
|---|---|---|
| 公共 | `event_time` / `log_timestamp_ms` | `ts`（RFC3339）/ `ts_ms`（毫秒整数） |
| | `src_ip` | `src_ip`，为空时回落 forwarder 的 `source_ip` |
| | `log_type` / `event_type` | 常量 `honeypot_web` / 事件的 `type` |
| | `payload` | `data` 整体 `to_json`，三类事件都保留完整原文 |
| | `host` / `tenant_id` / `customer_id` / `device_id` | forwarder 信封 / 数据源路由注入 |
| `access` | `message` | `"<METHOD> <URI>"`（`join`） |
| | `request` / `http_status` | `request_uri` / `status`（403 = 被 WAF 拦截） |
| | `alert_context` / `attack_tool` | 均为 `http_user_agent`（便于按 sqlmap / nikto 检索） |
| | `log_id` | nginx `request_id` |
| | `alert_category` / `alert_action` / `level` / `alert_severity` | `web_access` / `allowed` / 4 / 4（访问日志不是告警） |
| `fingerprint` | `wid` / `log_id` / `message` | `fp.visitor_id`（设备指纹哈希） |
| | `request` | `fp.page.url` |
| | `alert_action` | `fp.navigator.webdriver` 映射为 `automation` / `human`（不能直接放 bool，见下方坑） |
| | `attack_tool_category` | `fp.navigator.platform` |
| | `alert_category` | `browser_fingerprint` |
| `waf_alert` | `alert_sid` | ModSecurity 规则号（`942100` / `949110` …），`int` |
| | `alert_msg` | 规则描述 `msg`，为空（阻断评估行）时回落 `raw` |
| | `request` | nginx 请求行 `GET /wp-login/?... HTTP/1.1` |
| | `alert_context` / `log_id` / `wid` | 命中 `uri` / `unique_id` / `unique_id` |
| | `waf_risk_score` | CRS 异常分（阻断阈值 5，本例为 10） |
| | `alert_category` | `web_attack` |
| | `alert_action` / `level` / `alert_severity` | `blocked=true` → `blocked` / 2 / 2；否则 `detected` / 3 / 3 |

写 DSL 时踩过的坑（都是 caribbean DSL 解释器的实际行为，文档里没写全）：

- `source` 走点路径，**不认 `$event.` 前缀**；`$event.` / `$output.` 只能在 `transform`/`aggregate` 的 `args` 里用。
- `aggregate` 的 `concat` **忽略 separator**，要带分隔符请用 `join`。
- `transform coalesce` 的 `target` 必须先 `extract` 过，否则报「字段未抽取」。
- `alert_sid` 在 ClickHouse 里是 `Int64`，规则号必须 `"type": "int"`。
- **任何输出字段都不能是 Go `bool`**：ClickHouse `AppendRow` 对 String / Int64 列都报 `converting bool to String is unsupported`。源数据里的布尔值（如 `navigator.webdriver`）必须用 `map_value` 映射成字符串标签；规则里所有 extract 都显式标了 `type`。

#### 在 caribbean「运行测试」里验证这条规则

测试面板（`POST /api/v1/datacenter/models/{id}/parser-rules/test`）对样本有两种处理：**纯 JSON 原样喂给 DSL**；非 JSON 走 syslog-forwarder 封装（`data` 落在 `message_json.data`）。规则开头用一行 `aggregate coalesce` 把两种位置归一到 `$output.data`，所以下面两种贴法都能解析且结果相同：

| 贴什么 | 可行 | 说明 |
|---|---|---|
| 完整帧 `<187>Dec  1 06:47:29 59a3c2a24993 honeypot: {…}` | ✅ | 走 forwarder 路径，和线上完全一致，**推荐** |
| 只贴 JSON 部分 `{"ts":…,"type":"waf_alert",…}` | ✅ | 快速验证字段映射 |
| 上面的 forwarder 信封 JSON | ✅ | 验证平铺逻辑 |
| 多帧一起贴 / 带 ``` ``` 围栏 / 被转义的字符串字面量 | ❌ `事件未命中 DSL 条件` | 一次只能一条，不要带围栏和引号 |
| `tools/parse_logs.py` 的输出（`2026-…Z 127.0.0.1 waf_alert: {…}`） | ❌ 同上 | 那是本地落盘格式，不是输入格式 |
| 其它设备的 syslog | ❌ 同上 | 预期行为，`matchers` 只认 honeypot 的 `type` |

看到 `事件未命中 DSL 条件` 先对照这张表——它表示 `matchers` 没找到顶层 `type ∈ {access, fingerprint, waf_alert}`，不是 DSL 本身的问题。

      "source": "tenant_id",
      "target": "tenant_id",
      "default": 0
    },
    {
      "step": "extract",
      "type": "int",
      "source": "customer_id",
      "target": "customer_id",
      "default": 0
    },
    {
      "step": "extract",
      "source": "device_id",
      "target": "device_id",
      "default": ""
    },
    {
      "step": "extract",
      "source": "$output.data",
      "target": "payload",
      "transform": "to_json",
      "default": ""
    },
    {
      "step": "extract",
      "source": "",
      "target": "proto",
      "default": "tcp"
    },
    {
      "step": "route",
      "mode": "switch",
      "switch": {
        "key": "type",
        "cases": {
          "access": {
            "pipeline": [
              {
                "step": "aggregate",
                "function": "join",
                "targets": [
                  "$output.data.request_method",
                  "$output.data.request_uri"
                ],
                "into": "message",
                "separator": " "
              },
              {
                "step": "extract",
                "source": "$output.data.request_uri",
                "target": "request",
                "default": ""
              },
              {
                "step": "extract",
                "type": "int",
                "source": "$output.data.status",
                "target": "http_status",
                "default": 0
              },
              {
                "step": "extract",
                "source": "$output.data.request_id",
                "target": "log_id",
                "default": ""
              },
              {
                "step": "extract",
                "source": "$output.data.http_user_agent",
                "target": "alert_context",
                "default": ""
              },
              {
                "step": "extract",
                "source": "$output.data.http_user_agent",
                "target": "attack_tool",
                "default": ""
              },
              {
                "step": "extract",
                "source": "",
                "target": "alert_category",
                "default": "web_access"
              },
              {
                "step": "extract",
                "source": "",
                "target": "alert_action",
                "default": "allowed"
              },
              {
                "step": "extract",
                "source": "",
                "target": "level",
                "default": 4
              },
              {
                "step": "extract",
                "source": "",
                "target": "alert_severity",
                "default": 4
              }
            ]
          },
          "fingerprint": {
            "pipeline": [
              {
                "step": "extract",
                "source": "$output.data.fp.visitor_id",
                "target": "wid",
                "default": ""
              },
              {
                "step": "extract",
                "source": "$output.data.fp.visitor_id",
                "target": "log_id",
                "default": ""
              },
              {
                "step": "extract",
                "source": "$output.data.fp.visitor_id",
                "target": "message",
                "default": ""
              },
              {
                "step": "extract",
                "source": "$output.data.fp.page.url",
                "target": "request",
                "default": ""
              },
              {
                "step": "extract",
                "source": "$output.data.user_agent",
                "target": "alert_context",
                "default": ""
              },
              {
                "step": "extract",
                "source": "$output.data.fp.navigator.platform",
                "target": "attack_tool_category",
                "default": ""
              },
              {
                "step": "extract",
                "source": "$output.data.fp.navigator.webdriver",
                "target": "alert_action",
                "default": ""
              },
              {
                "step": "extract",
                "source": "",
                "target": "alert_category",
                "default": "browser_fingerprint"
              },
              {
                "step": "extract",
                "source": "",
                "target": "level",
                "default": 4
              },
              {
                "step": "extract",
                "source": "",
                "target": "alert_severity",
                "default": 4
              }
            ]
          },
          "waf_alert": {
            "pipeline": [
              {
                "step": "extract",
                "type": "int",
                "source": "$output.data.id",
                "target": "alert_sid",
                "default": 0
              },
              {
                "step": "extract",
                "source": "$output.data.msg",
                "target": "alert_msg",
                "default": ""
              },
              {
                "step": "extract",
                "source": "$output.data.msg",
                "target": "message",
                "default": ""
              },
              {
                "step": "transform",
                "target": "message",
                "function": "coalesce",
                "args": [
                  "$output.data.raw"
                ]
              },
              {
                "step": "extract",
                "source": "$output.data.request",
                "target": "request",
                "default": ""
              },
              {
                "step": "extract",
                "source": "$output.data.uri",
                "target": "alert_context",
                "default": ""
              },
              {
                "step": "extract",
                "source": "$output.data.unique_id",
                "target": "log_id",
                "default": ""
              },
              {
                "step": "extract",
                "source": "$output.data.unique_id",
                "target": "wid",
                "default": ""
              },
              {
                "step": "extract",
                "type": "int",
                "source": "$output.data.score",
                "target": "waf_risk_score",
                "default": 0
              },
              {
                "step": "extract",
                "source": "",
                "target": "alert_category",
                "default": "web_attack"
              },
              {
                "step": "route",
                "mode": "if_else",
                "if_else": {
                  "condition": {
                    "type": "field",
                    "target": "$output.data.blocked",
                    "equals": "true"
                  },
                  "then": {
                    "pipeline": [
                      {
                        "step": "extract",
                        "source": "",
                        "target": "level",
                        "default": 2
                      },
                      {
                        "step": "extract",
                        "source": "",
                        "target": "alert_severity",
                        "default": 2
                      },
                      {
                        "step": "extract",
                        "source": "",
                        "target": "alert_action",
                        "default": "blocked"
                      }
                    ]
                  },
                  "else": {
                    "pipeline": [
                      {
                        "step": "extract",
                        "source": "",
                        "target": "level",
                        "default": 3
                      },
                      {
                        "step": "extract",
                        "source": "",
                        "target": "alert_severity",
                        "default": 3
                      },
                      {
                        "step": "extract",
                        "source": "",
                        "target": "alert_action",
                        "default": "detected"
                      }
                    ]
                  }
                }
              }
            ]
          }
        },
        "default": {
          "pipeline": [
            {
              "step": "extract",
              "source": "message",
              "target": "message",
              "default": ""
            }
          ]
        }
      }
    },
    {
      "step": "validate",
      "rule": "not_null",
      "target": "event_time",
      "severity": "error",
      "message": "event_time 缺失"
    }
  ],
  "error_handling": {
    "on_extract_error": "ignore",
    "on_validate_error": "mark_failed"
  }
}
```

#### 部署清单（caribbean 侧）

| 文件 | 作用 |
|---|---|
| `deploy/conf/worker_honeypot_web.dsl.json` | 解析规则（上文） |
| `deploy/conf/worker-tasks/05-honeypot-web.yaml` | Worker 任务：topic `honeypot-web-logs` → `normalized_events` |
| `deploy/conf/config.docker.yaml` | `storage_defaults.log_models`（模型「蜜罐Web日志」58 字段）、`log_model_storages`、`parser_defaults.rules`（设备 / 数据源 / 规则绑定）三处各追加一段 |

Worker 任务定义：

```yaml
# 蜜罐 Web 日志 Worker 任务 —— honeypot-wordpress（WordPress 蜜罐：WAF 访问日志 / 浏览器指纹 / CRS 告警）
#
# 数据路径：
#   honeypot SYSLOG_FORWARD → syslog-forwarder（封装为 syslog-forwarder/v1，JSON 消息体平铺到 message_json）
#   → Kafka topic honeypot-web-logs → 本任务 → DSL worker_honeypot_web.dsl.json → normalized_events
#
# 一条 topic 里混合三类事件，由 DSL matchers 按 type 分流：
#   access      每个 HTTP 请求一条（含 UA / 状态码 / 请求体），alert_* 为默认值，level=4
#   fingerprint 页面注入脚本回传的设备指纹，wid = visitor_id，可与 access 按 src_ip 关联
#   waf_alert   ModSecurity 命中 CRS：alert_sid = 规则号，waf_risk_score = 异常分，
#               blocked=true 时 level/alert_severity=2，否则 3
worker_defaults:
  workers:
    - identifier: "worker-ids-alerts-default"
      tasks:
        - name: "蜜罐Web日志"
          description: "honeypot-wordpress 统一 syslog 帧：access / fingerprint / waf_alert 全字段落盘"
          enabled: true
          tenant_scope: "global"
          model_id: 6   # 新模型在全新环境按顺序分配（现有 1/2/5，此为下一个）；已有环境请以 dc_log_model 实际 id 为准
          parser_rule_reference: "honeypot-web-v1"
          labels:
            category: "honeypot"
            kind: "web"
          config:
            source:
              type: "kafka"
              config:
                brokers:
                  - "{{KAFKA_BROKERS}}"
                group_id: "caribbean-worker"
                client_id: "worker-honeypot-web-default"
                topic: "honeypot-web-logs"
                commit_interval: "5s"
                session_timeout: "30s"
                dial_timeout: "10s"
                read_timeout: "10s"
                write_timeout: "10s"
                event_topic: "ids-alerts-events"
                event_kafka:
                  brokers:
                    - "{{KAFKA_BROKERS}}"
                  client_id: "worker-honeypot-web-default-events"
            sink:
              type: "clickhouse"
              config:
                dsn: "{{CLICKHOUSE_DSN}}"
                database: "{{CLICKHOUSE_DATABASE}}"
                table: "normalized_events"
                compression: "lz4"
                columns:
                  - tenant_id
                  - model_id
                  - log_source_id
                  - event_id
                  - event_time
                  - kafka_timestamp
                  - device_id
                  - customer_id
                  - log_type
                  - log_id
                  - src_ip
                  - src_port
                  - dst_ip
                  - dst_port
                  - event_type
                  - message
                  - level
                  - payload
                  - log_timestamp_ms
                  - http_status
                  - waf_risk_score
                  - alert_action
                  - alert_category
                  - alert_msg
                  - alert_severity
                  - alert_sid
                  - alert_context
                  - attack_tool
                  - attack_tool_category
                  - host
                  - wid
                  - request
                  - proto
                static_fields:
                  tenant_id: 0
                  model_id: 6
            dsl:
              file: "./conf/worker_honeypot_web.dsl.json"
            batch:
              size: 100
              flush_interval: "1s"
            options:
              dlq_topic: "honeypot-web-logs.dlq"
```

**数据源路由**（bootstrap 不会写这两列，部署后必须手动绑定一次，否则 honeypot 的 syslog 会落到 forwarder 的默认 topic）：

```sql
-- dc_log_source：按来源 IP 把 honeypot 的 syslog 路由到专属 topic
UPDATE dc_log_source
   SET sender_ip   = '203.0.113.7',        -- honeypot 出口 IP；支持 CIDR / a-b 区段 / 逗号分隔多条
       kafka_topic = 'honeypot-web-logs'
 WHERE name = '蜜罐Web日志' AND source_type = 'syslog';
```

也可以在「数据源管理」界面里填同样的两项。然后在 honeypot 侧：`.env` 设 `SYSLOG_FORWARD=<forwarder>:5514`，`docker compose up -d`。

验证：

```bash
# caribbean 侧
go test ./internal/app/parser/ -run TestHoneypotWeb        # 用 honeypot 真实抓包帧验证 DSL
go test ./internal/config/  -run TestWorkerTaskOverlays    # 验证任务分片合并
# 有环境时直接查
# clickhouse: SELECT event_type, count() FROM normalized_events WHERE log_type='honeypot_web' GROUP BY 1
```


## 来源 IP

- 直连：`remote_addr` 就是客户端 IP。
- 本机 `curl 127.0.0.1:8088` 测试：看到的是 `172.19.0.1`（docker 网关），正常；从外部访问时是真实 IP。
- 经 CDN/LB：开 `USE_REAL_IP=yes` + `REAL_IP_FROM=<CDN网段>` + `REAL_IP_HEADER`，否则 `remote_addr` 是 CDN 地址。

## 已知限制

- `access` 事件的 `data.request_body` 是**原始请求体字节**（nginx 的 `\x22` / `\x5C` 转义已由 sidecar 还原）。它是一段任意文本，不保证是合法 JSON——攻击 payload 尤其如此；需要结构化时请自行 `json.loads` 并捕获异常。
- 容器启动时 nginx 会产生约 110 条 `[INIT]` 日志，本地 `error.log` 照常记录，但**不转发**到远端（`SYSLOG_BOOT_NOISE: "1"` 可关闭此过滤）。
- WebRTC 探测会向 Google STUN 发包；离线环境 1.5s 后超时放弃，不影响其它采集。
- 指纹数据未脱敏（canvas/WebGL 哈希、字体、媒体设备枚举），接入 SIEM 时注意合规。
- 配置变更需 `docker compose up -d` 重启容器生效，不支持热更新。

## 目录

| 路径 | 作用 |
|---|---|
| `compose.yaml` / `.env` | 单服务编排与配置 |
| `single/Dockerfile` | `FROM bunkerity/bunkerweb:1.6` + 3 个文件，无额外系统包 |
| `single/entrypoint.sh` | 启动时从环境变量渲染 nginx 配置，再启动 sidecar + nginx |
| `single/sidecar.py` | 指纹接口 + syslog 接收 / **归一化** / 落盘 / 转发（纯标准库） |
| `tests/test_normalise.py` | 归一化单元测试（用真实抓包报文）；改 sidecar 后跑 `python3 tests/test_normalise.py` |
| `single/static/fp.js` | 指纹脚本（自包含，无 CDN） |
| `tools/parse_logs.py` | 解析容器内日志；`--json` 输出纯 JSON |
| `wordpress/` | [wordpress-static](https://github.com/liubaicai/wordpress-static) 只读拷贝（无 .git） |
