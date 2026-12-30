#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SECRETS_DIR="$ROOT_DIR/secrets"

export CHAT_SERVICE_DIR="${CHAT_SERVICE_DIR:-$(cd "$ROOT_DIR/../safeLLMChatMemoryDatabase" && pwd)}"
export MEMORY_SERVICE_DIR="${MEMORY_SERVICE_DIR:-$(cd "$ROOT_DIR/../safeLLMMemoryDatabase" && pwd)}"
export SAFELLM_DIR="${SAFELLM_DIR:-$(cd "$ROOT_DIR/../safeLLMEngine" && pwd)}"

CHAT_TOKEN="$CHAT_SERVICE_DIR/secrets/chat_api.token"
MEMORY_TOKEN="$MEMORY_SERVICE_DIR/secrets/memory_api.token"
SAFELLM_TOKEN="$SAFELLM_DIR/deploy/api.token"

if [ ! -f "$SAFELLM_TOKEN" ]; then
  echo "[safeLLMAuthGateway] HATA: safeLLMEngine API token bulunamadı: $SAFELLM_TOKEN" >&2
  echo "[safeLLMAuthGateway] Önce safeLLMEngine servisini başlatın." >&2
  exit 1
fi

if [ ! -f "$CHAT_TOKEN" ]; then
  echo "[safeLLMAuthGateway] HATA: chat API token bulunamadı: $CHAT_TOKEN" >&2
  echo "[safeLLMAuthGateway] Önce safeLLMChatMemoryDatabase servisini başlatın." >&2
  exit 1
fi
if [ ! -f "$MEMORY_TOKEN" ]; then
  echo "[safeLLMAuthGateway] HATA: memory API token bulunamadı: $MEMORY_TOKEN" >&2
  echo "[safeLLMAuthGateway] Önce safeLLMMemoryDatabase servisini başlatın." >&2
  exit 1
fi

export GATEWAY_UID="$(id -u)"
export GATEWAY_GID="$(id -g)"

mkdir -p "$SECRETS_DIR"
chmod 700 "$SECRETS_DIR"

umask 077

if [ ! -f "$SECRETS_DIR/auth_db_password.txt" ]; then
  openssl rand -hex 32 > "$SECRETS_DIR/auth_db_password.txt"
  chmod 600 "$SECRETS_DIR/auth_db_password.txt"
  echo "[safeLLMAuthGateway] Yeni auth_db PostgreSQL parolası oluşturuldu (0600): $SECRETS_DIR/auth_db_password.txt"
fi

if [ ! -f "$SECRETS_DIR/bootstrap_admin_password.txt" ]; then
  openssl rand -base64 24 | tr -d '\n' > "$SECRETS_DIR/bootstrap_admin_password.txt"
  printf '\n' >> "$SECRETS_DIR/bootstrap_admin_password.txt"
  chmod 600 "$SECRETS_DIR/bootstrap_admin_password.txt"
  echo "[safeLLMAuthGateway] İlk admin parolası oluşturuldu (0600): $SECRETS_DIR/bootstrap_admin_password.txt"
fi

echo "[safeLLMAuthGateway] Auth + RBAC + BFF Gateway (127.0.0.1:${GATEWAY_PORT:-8080}) başlatılıyor..."
exec docker compose -f "$ROOT_DIR/docker-compose.yml" up -d --build "$@"
