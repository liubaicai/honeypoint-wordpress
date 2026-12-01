# honeypoint — single container
#
# = official BunkerWeb image (nginx + ModSecurity + CRS) + one Python sidecar script
#   + our entrypoint that renders the config from environment variables at start,
#   so NO scheduler / autoconf containers are needed.
FROM bunkerity/bunkerweb:1.6

# The base image switches to USER nginx at its end; we need root for the few file
# operations below and drop back to nginx at the end of this file.
USER root

# rsyslog isn't in the base image and we don't want extra system packages: the sidecar
# (stdlib Python) listens on 127.0.0.1:514/udp for nginx logs, writes them to /data/logs,
# and optionally forwards raw packets to a remote syslog target.
# Pre-create the log dir with the right owner so a named volume mounted there inherits it
# (docker copies ownership from the image path on first mount).
RUN mkdir -p /data/logs && chown nginx:nginx /data/logs

COPY entrypoint.sh /opt/honeypoint/entrypoint.sh
COPY sidecar.py     /opt/honeypoint/sidecar.py
COPY static/fp.js   /opt/honeypoint/static/fp.js
# NOTE: don't use COPY --chmod on a path with a directory part: it applies the mode to the
# directory too (0644 = not traversable). chmod files explicitly, keep dirs at 0755.
RUN chmod 0755 /opt/honeypoint/entrypoint.sh /opt/honeypoint /opt/honeypoint/static \
 && chmod 0644 /opt/honeypoint/sidecar.py /opt/honeypoint/static/fp.js

# ---- defaults (every one of these can be overridden with `docker run -e`) ----
# runtime / control plane off (single container)
ENV SERVER_NAME=honeypot.local \
    MULTISITE=yes \
    SERVE_FILES=yes \
    USE_API=no \
    USE_UI=no \
    USE_REDIS=no \
    USE_METRICS=no \
    AUTO_LETSENCRYPT=no \
    LISTEN_STREAM=no \
    DISABLE_DEFAULT_SERVER=yes \
    LOG_LEVEL=notice
# site: inject fingerprint script + proxy /__fp/ to the sidecar
ENV INJECT_BODY='<script src="/__fp/fp.js" defer></script>' \
    USE_REVERSE_PROXY=yes \
    REVERSE_PROXY_HOST_1=http://127.0.0.1:8000 \
    REVERSE_PROXY_URL_1=/__fp/ \
    REVERSE_PROXY_BUFFERING_1=no \
    REVERSE_PROXY_REQUEST_BUFFERING_1=no \
    REVERSE_PROXY_MODSECURITY_1=no
# WAF on, but honeypot = observe, don't ban
ENV USE_MODSECURITY=yes \
    USE_MODSECURITY_CRS=yes \
    MODSECURITY_SEC_RULE_ENGINE=On \
    MODSECURITY_SEC_AUDIT_ENGINE=RelevantOnly \
    USE_BAD_BEHAVIOR=no \
    USE_LIMIT_REQ=no \
    USE_LIMIT_CONN=no \
    USE_ANTIBOT=no \
    USE_BLACKLIST=no \
    USE_GREYLIST=no \
    USE_DNSBL=no \
    USE_BUNKERNET=no \
    USE_CROWDSEC=no
# logs -> sidecar's local syslog listener (JSON; single $ here, this is not compose)
ENV ACCESS_LOG='syslog:server=127.0.0.1:514,tag=bw_access' \
    ERROR_LOG='syslog:server=127.0.0.1:514,tag=bw_error' \
    LOG_FORMAT='{"ts":"$time_iso8601","remote_addr":"$remote_addr","http_x_forwarded_for":"$http_x_forwarded_for","x_real_ip":"$http_x_real_ip","realip_remote_addr":"$realip_remote_addr","host":"$host","request_method":"$request_method","request_uri":"$request_uri","status":$status,"body_bytes_sent":$body_bytes_sent,"http_referer":"$http_referer","http_user_agent":"$http_user_agent","request_time":$request_time,"request_id":"$request_id","server_port":"$server_port","scheme":"$scheme","content_type":"$sent_http_content_type","args":"$args","request_body":"$request_body","http_cookie":"$http_cookie","http_authorization":"$http_authorization","http_accept_language":"$http_accept_language"}'
# sidecar knobs
ENV SIDECAR_HTTP_PORT=8000 \
    SYSLOG_LISTEN_PORT=514 \
    LOG_DIR=/data/logs \
    FP_PATH=/__fp \
    SYSLOG_FORWARD=

EXPOSE 8080
# Our entrypoint needs root for /data, cert generation and binding 514/8080; nginx workers
# still drop to user nginx (base image behaviour).
# Drop privileges again: the container runs as the unprivileged nginx user (uid 101).
# Nothing needs root at runtime (ports 514/8000/8080 are >1024, /data is owned by nginx).
USER nginx
ENTRYPOINT ["/opt/honeypoint/entrypoint.sh"]
