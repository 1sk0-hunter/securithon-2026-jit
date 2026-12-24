#!/bin/bash
set -e

SERVER_ID="${SERVER_ID:-srv-web-01}"
JIT_API_URL="${JIT_API_URL:-http://host.docker.internal:8000}"
INTERNAL_NODE_TOKEN="${INTERNAL_NODE_TOKEN:-jit-node-secret-2026}"

# Генерируем хостовые ключи SSH при первом запуске
ssh-keygen -A

# Разрешаем сертификаты строго с principal, равным ID этого сервера
mkdir -p /etc/ssh/principals /etc/ssh/ca
echo "${SERVER_ID}" > /etc/ssh/principals/jitadmin
chmod 0644 /etc/ssh/principals/jitadmin

# Сохраняем параметры узла для jit_recorder.py (sshd очищает окружение сессии)
cat <<EOF > /etc/jit_node.env
SERVER_ID=${SERVER_ID}
JIT_API_URL=${JIT_API_URL}
INTERNAL_NODE_TOKEN=${INTERNAL_NODE_TOKEN}
EOF
chmod 0644 /etc/jit_node.env

exec /usr/sbin/sshd -D -e
