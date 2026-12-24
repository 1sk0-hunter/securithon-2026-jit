r"""Скрипт чистого сброса демо-стенда перед защитой жюри (Б2.1).

Использование:
    cd d:\just_in_time_case\project
    .\.venv\Scripts\python.exe reset_demo.py
"""
import shutil
import subprocess
import sys
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

from app.ca import ensure_ca_keys, is_ca_ready
from app.config import BACKUP_PATH, CERTS_DIR, DB_PATH, SERVERS
from app.db import init_db, verify_audit_chain

CONTAINER_NAMES = ["jit-srv-web-01", "jit-srv-db-01"]

RESET_CONTAINER_CMD = (
    "mkdir -p /etc/app /var/www /etc/db /opt/backups && "
    "printf 'APP_ENV=production\\nPORT=8080\\nLOG_LEVEL=info\\n' > /etc/app/app.conf && "
    "printf '<!doctype html><html><body><h1>CyberKorme Prod Web</h1></body></html>\\n' > /var/www/index.html && "
    "printf 'DB_HOST=127.0.0.1\\nDB_PORT=5432\\nBACKUP_DIR=/opt/backups\\n' > /etc/db/db.conf && "
    "printf '-- CyberKorme DB snapshot 2026-12-24\\n' > /opt/backups/latest.sql && "
    "chmod 0644 /etc/app/app.conf /var/www/index.html /etc/db/db.conf /opt/backups/latest.sql && "
    "chown root:root /etc/app/app.conf /etc/db/db.conf /opt/backups/latest.sql && "
    "chown -R jitadmin:jitadmin /var/www && "
    "rm -rf /tmp/* /home/jitadmin/demo_* 2>/dev/null || true"
)


def reset_local_data() -> None:
    if DB_PATH.exists():
        DB_PATH.unlink()
    if BACKUP_PATH.exists():
        BACKUP_PATH.unlink()
    if CERTS_DIR.exists():
        shutil.rmtree(CERTS_DIR, ignore_errors=True)
    CERTS_DIR.mkdir(parents=True, exist_ok=True)
    ensure_ca_keys()
    init_db()


def reset_containers() -> list[tuple[str, bool, str]]:
    results: list[tuple[str, bool, str]] = []
    docker_exe = shutil.which("docker")
    if not docker_exe:
        return [("docker", False, "docker CLI не найден")]

    for cname in CONTAINER_NAMES:
        proc = subprocess.run(
            [docker_exe, "exec", cname, "/bin/sh", "-c", RESET_CONTAINER_CMD],
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            results.append((cname, True, "файлы и права восстановлены"))
        else:
            err = (proc.stderr or proc.stdout or "").strip()
            results.append((cname, False, err or f"exit {proc.returncode}"))
    return results


def main() -> int:
    print("=== Сброс демо-стенда CyberKorme JIT ===")
    reset_local_data()
    verify = verify_audit_chain()
    print(f"[OK] OpenSSH CA готов: {is_ca_ready()}")
    print(f"[OK] SQLite журнал очищен: records={verify['total_records']}, valid={verify['valid']}")
    print(f"[OK] Временные сертификаты удалены: {CERTS_DIR}")

    container_results = reset_containers()
    all_ok = is_ca_ready() and verify["valid"]
    for cname, ok, msg in container_results:
        tag = "OK" if ok else "WARN"
        print(f"[{tag}] {cname}: {msg}")
        if not ok:
            all_ok = False

    ports = ", ".join(f"{s['id']}:{s['ssh_port']}" for s in SERVERS)
    print(f"Целевые Linux-узлы: {ports}")
    print("Готово! Стенд чистый и готов к демонстрации жюри." if all_ok else "Завершено с предупреждениями.")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
