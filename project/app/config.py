"""Конфигурация и справочники JIT SSH-бастиона."""
import os
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_DIR / "data"
CA_DIR = DATA_DIR / "ca"
CERTS_DIR = DATA_DIR / "certs"
DB_PATH = DATA_DIR / "jit_audit.db"
BACKUP_PATH = DATA_DIR / "audit_backup.json"


def _load_dotenv() -> None:
    """Минимальная загрузка переменных из project/.env без лишних зависимостей."""
    env_file = PROJECT_DIR / ".env"
    if not env_file.exists():
        return
    for raw_line in env_file.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        os.environ.setdefault(key, value)


_load_dotenv()

API_PORT = int(os.environ.get("API_PORT", "8000"))
INTERNAL_NODE_TOKEN = os.environ.get("INTERNAL_NODE_TOKEN", "jit-node-secret-2026")
LLM_MODE = os.environ.get("LLM_MODE", "mock")
LLM_BASE_URL = os.environ.get("LLM_BASE_URL", "http://localhost:11434/v1")
LLM_MODEL = os.environ.get("LLM_MODEL", "qwen2.5:3b")
TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "").strip()

USERS = [
    {
        "id": "admin_ivan",
        "name": "Иван Петров (Системный администратор)",
        "role": "admin",
    },
    {
        "id": "admin_askar",
        "name": "Аскар Нурланов (DevOps-инженер)",
        "role": "admin",
    },
    {
        "id": "sec_dana",
        "name": "Дана Серикова (Офицер ИБ — Одобряющий)",
        "role": "approver",
    },
    {
        "id": "lead_timur",
        "name": "Тимур Алиев (Руководитель ИТ — Одобряющий)",
        "role": "approver",
    },
]

USERS_BY_ID = {u["id"]: u for u in USERS}

SERVERS = [
    {
        "id": "srv-web-01",
        "name": "srv-web-01 (Prod Web Linux)",
        "host": "localhost",
        "ssh_port": 2221,
        "ssh_user": "jitadmin",
        "description": "Веб-сервер приложений (/etc/app, /var/www)",
    },
    {
        "id": "srv-db-01",
        "name": "srv-db-01 (Prod Config & Data Linux)",
        "host": "localhost",
        "ssh_port": 2222,
        "ssh_user": "jitadmin",
        "description": "Сервер конфигураций и бэкапов (/etc/db, /opt/backups)",
    },
]

SERVERS_BY_ID = {s["id"]: s for s in SERVERS}
