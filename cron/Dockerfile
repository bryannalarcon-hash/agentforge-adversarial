FROM alpine:3.20

# Tools: dcron (default in alpine) + curl + jq for response parsing,
# plus tzdata so the cron schedule is interpretable in a fixed TZ.
RUN apk add --no-cache curl jq tzdata busybox-suid \
    && rm -rf /var/cache/apk/*

ENV TZ=UTC

# Cronfile + worker script. /etc/crontabs/root is the path BusyBox
# crond reads when run with `-c /etc/crontabs`.
COPY crontab /etc/crontabs/root
COPY refresh.sh /usr/local/bin/refresh-threat-corpus
RUN chmod +x /usr/local/bin/refresh-threat-corpus \
    && chmod 600 /etc/crontabs/root \
    && touch /var/log/cron.log

# Foreground crond so docker can supervise it. -L /dev/stderr sends
# crond's own log to stderr (alpine's default is /var/log/messages).
# `tail -F` keeps PID 1 alive AND streams the worker log.
CMD crond -f -L /dev/stderr & \
    tail -F /var/log/cron.log
