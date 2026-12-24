FROM alpine:3.20

RUN apk add --no-cache openssh bash sudo python3 shadow

# Создаём пользователя jitadmin без пароля, но разблокированного для SSH-сертификатов
RUN adduser -D -s /bin/bash jitadmin \
    && sed -i 's/^jitadmin:!/jitadmin:*/' /etc/shadow \
    && echo "jitadmin ALL=(ALL) NOPASSWD: ALL" > /etc/sudoers.d/jitadmin \
    && chmod 0440 /etc/sudoers.d/jitadmin

# Подготовка каталогов SSH и тестовой среды
RUN mkdir -p /etc/ssh/ca /etc/ssh/principals /etc/app /var/www /etc/db /opt/backups /var/run/sshd \
    && printf "APP_ENV=production\nPORT=8080\nLOG_LEVEL=info\n" > /etc/app/app.conf \
    && printf "<!doctype html><html><body><h1>CyberKorme Prod Web</h1></body></html>\n" > /var/www/index.html \
    && printf "DB_HOST=127.0.0.1\nDB_PORT=5432\nBACKUP_DIR=/opt/backups\n" > /etc/db/db.conf \
    && printf "-- CyberKorme DB snapshot 2026-12-24\n" > /opt/backups/latest.sql \
    && chmod 0644 /etc/app/app.conf /var/www/index.html /etc/db/db.conf /opt/backups/latest.sql \
    && chown -R jitadmin:jitadmin /var/www

COPY sshd_config /etc/ssh/sshd_config
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
COPY jit_recorder.py /usr/local/bin/jit_recorder.py

RUN sed -i 's/\r$//' /etc/ssh/sshd_config /usr/local/bin/entrypoint.sh /usr/local/bin/jit_recorder.py \
    && chmod 0755 /usr/local/bin/entrypoint.sh /usr/local/bin/jit_recorder.py

EXPOSE 22

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
