#!/bin/bash
# honeypoint single-container entrypoint
#
# Wraps the official BunkerWeb (Docker image) so it runs WITHOUT scheduler/autoconf:
#   1. prepare /data exactly like the official entrypoint does
#   2. render nginx config from THIS CONTAINER'S ENVIRON VARIABLES (what scheduler would do)
#   3. self-signed default cert + ModSecurity audit preflight (official helpers)
#   4. start sidecar (fp endpoint + syslog listener/forwarder) in the background
#   5. exec nginx in the foreground (so `docker stop` signals reach it directly)
#
# Site-level settings are plain env vars (no bunkerweb.* labels needed):
#   SERVER_NAME, INJECT_BODY, USE_REVERSE_PROXY, REVERSE_PROXY_HOST_1, ...
# Global settings too: ACCESS_LOG, LOG_FORMAT, USE_MODSECURITY, MULTISITE, ...
set -euo pipefail

# shellcheck disable=SC1091
. /usr/share/bunkerweb/helpers/utils.sh
export SKIP_ASCII_BANNER=yes

BW=/usr/share/bunkerweb
VARS=/tmp/variables.env
HTTP_PORT="${HTTP_PORT:-8080}"
SITE="${SERVER_NAME:?SERVER_NAME must be set (e.g. honeypot.local)}"
SIDECAR_PORT="${SIDECAR_HTTP_PORT:-8000}"
SYSLOG_LOCAL="${SYSLOG_LOCAL:-127.0.0.1:514}"

log "HONEYPONT" "ℹ️" "single-container mode, site=${SITE}"

# ---- 1. /data (same as official entrypoint) --------------------------------
"$BW/helpers/data.sh" "HONEYPONT"
mkdir -p /data/logs /var/cache/bunkerweb/misc /var/tmp/bunkerweb
chown -R nginx:nginx /data/logs /var/cache/bunkerweb 2>/dev/null || true

# ---- 2. render config from environment -------------------------------------
# Defaults the official scheduler would inject; env vars with the same name override.
# Anything that is a BunkerWeb setting (present in settings.json or a plugin.json) is kept,
# the rest of the environment (PATH, HOME, ...) is dropped so the generator stays quiet.
render_defaults() {
  cat <<EOF
IS_LOADING=no
MULTISITE=${MULTISITE:-yes}
USE_BUNKERNET=${USE_BUNKERNET:-no}
SEND_ANONYMOUS_REPORT=${SEND_ANONYMOUS_REPORT:-no}
USE_IPV6=${USE_IPV6:-no}
API_LISTEN_IP=${API_LISTEN_IP:-127.0.0.1}
DNS_RESOLVERS=${DNS_RESOLVERS:-127.0.0.11}
MODSECURITY_CRS_VERSION=${MODSECURITY_CRS_VERSION:-4}
API_LISTEN_HTTP=${API_LISTEN_HTTP:-no}
API_HTTP_PORT=${API_HTTP_PORT:-5000}
API_LISTEN_HTTPS=${API_LISTEN_HTTPS:-no}
API_HTTPS_PORT=${API_HTTPS_PORT:-5443}
API_SERVER_NAME=${API_SERVER_NAME:-bwapi}
API_WHITELIST_IP=${API_WHITELIST_IP:-127.0.0.0/8}
API_TOKEN=${API_TOKEN:-}
USE_REAL_IP=${USE_REAL_IP:-no}
USE_PROXY_PROTOCOL=${USE_PROXY_PROTOCOL:-no}
REAL_IP_FROM=${REAL_IP_FROM:-127.0.0.1}
REAL_IP_HEADER=${REAL_IP_HEADER:-X-Forwarded-For}
HTTP_PORT=${HTTP_PORT:-8080}
HTTPS_PORT=${HTTPS_PORT:-8443}
USE_API=${USE_API:-no}
USE_UI=${USE_UI:-no}
USE_REDIS=${USE_REDIS:-no}
USE_METRICS=${USE_METRICS:-no}
AUTO_LETSENCRYPT=${AUTO_LETSENCRYPT:-no}
LISTEN_STREAM=${LISTEN_STREAM:-no}
DISABLE_DEFAULT_SERVER=${DISABLE_DEFAULT_SERVER:-yes}
LOG_LEVEL=${LOG_LEVEL:-notice}
ACCESS_LOG=${ACCESS_LOG:-syslog:server=${SYSLOG_LOCAL},tag=bw_access}
ERROR_LOG=${ERROR_LOG:-syslog:server=${SYSLOG_LOCAL},tag=bw_error}
LOG_FORMAT=${LOG_FORMAT:-\$remote_addr [\$time_iso8601] "\$request" \$status \$body_bytes_sent ua="\$http_user_agent"}
EOF
}
# Known non-BunkerWeb env keys to skip when dumping the environment
SKIP_RE='^(PATH|HOME|HOSTNAME|PWD|SHLVL|TERM|LANG|LC_[A-Z]+|PKG_RELEASE|NGINX_VERSION|NJS_VERSION|_|SIDECAR_HTTP_PORT|SYSLOG_LOCAL|SYSLOG_LISTEN_PORT|SYSLOG_FORWARD|LOG_DIR|FP_PATH|MAX_BODY|PYTHON_VERSION|PYTHON_PIP_VERSION|PYTHON_SETUPTOOLS_VERSION|PYTHON_GET_PIP_VERSION|GPG_KEY|DUMB_INIT_SETS_UNSET_PARENT|NGINX_ENTRYPOINT_.*|SKIP_ASCII_BANNER)$'

{
  render_defaults
  # all env vars except the skip list; BunkerWeb settings win over defaults above
  env | grep -v -E "$SKIP_RE" | grep -E '^[A-Z][A-Z0-9_]*=' || true
} > "$VARS"
# Later lines win for duplicate keys (env overrides defaults): collapse to last occurrence
python3 - "$VARS" <<'PY'
import sys
p=sys.argv[1]; seen={}; order=[]
for line in open(p, encoding="utf-8"):
    line=line.rstrip("\n")
    if not line or "=" not in line: continue
    k=line.split("=",1)[0]
    if k not in seen: order.append(k)
    seen[k]=line
with open(p,"w",encoding="utf-8") as f:
    for k in order: f.write(seen[k]+"\n")
PY

log "HONEYPONT" "ℹ️" "Rendering nginx config ..."
python3 "$BW/gen/main.py" --settings "$BW/settings.json" --templates "$BW/confs" \
  --core "$BW/core" --output /etc/nginx --target /etc/nginx --variables "$VARS"

# ---- 3. default cert + ModSecurity preflight (official logic) --------------
cert_dir=/var/cache/bunkerweb/misc
cert="$cert_dir/default-server-cert.pem"; key="$cert_dir/default-server-cert.key"
if [ ! -s "$cert" ] || [ ! -s "$key" ]; then
  log "HONEYPONT" "ℹ️" "Generating default self-signed certificate ..."
  openssl req -nodes -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 \
    -keyout "$key" -out "$cert" -days 3650 -subj "/CN=${SITE}" >/dev/null 2>&1
  chmod 600 "$key"; chmod 644 "$cert"
fi
python3 "$BW/utils/modsecurity_audit.py" /etc/nginx/variables.env

# ---- 4. sidecar: fp endpoint + syslog listener (must be up before nginx) ----
log "HONEYPONT" "ℹ️" "Starting sidecar on 127.0.0.1:${SIDECAR_PORT} ..."
python3 /opt/honeypoint/sidecar.py &
SIDECAR_PID=$!
trap 'kill "$SIDECAR_PID" 2>/dev/null || true' EXIT
# wait until the HTTP port answers (syslog UDP port is bound just before it in the same process)
ready=no
for _ in $(seq 1 100); do
  if (exec 3<>/dev/tcp/127.0.0.1/"$SIDECAR_PORT") 2>/dev/null; then exec 3>&- 3<&- || true; ready=yes; break; fi
  sleep 0.1
done
if [ "$ready" != "yes" ]; then
  log "HONEYPONT" "❌" "sidecar did not come up on port ${SIDECAR_PORT}"
  exit 1
fi

# ---- 5. nginx in foreground (PID 1 receives SIGTERM from docker stop) ------
log "HONEYPONT" "ℹ️" "Starting nginx ..."
rm -f /var/run/bunkerweb/nginx.pid
exec nginx -g "daemon off;"
