"""Централизованный SQLite-журнал с криптографической цепочкой хешей SHA-256."""
import hashlib
import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from app.config import DATA_DIR, DB_PATH

GENESIS_HASH = "0" * 64
_DB_LOCK = threading.RLock()


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@contextmanager
def get_connection(db_path: Path = DB_PATH) -> Iterator[sqlite3.Connection]:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def init_db(db_path: Path = DB_PATH) -> None:
    """Инициализирует таблицы grants, audit_events, audit_meta и session_chunks."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with _DB_LOCK, get_connection(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS grants (
                id TEXT PRIMARY KEY,
                admin_user TEXT NOT NULL,
                server_id TEXT NOT NULL,
                ttl_seconds INTEGER NOT NULL,
                purpose TEXT NOT NULL,
                status TEXT NOT NULL,
                risk_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                approved_by TEXT,
                approved_at TEXT,
                valid_from TEXT,
                expires_at TEXT,
                cert_key_id TEXT,
                cert_principal TEXT,
                closed_reason TEXT
            );

            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                seq_no INTEGER NOT NULL UNIQUE,
                ts TEXT NOT NULL,
                grant_id TEXT,
                admin_user TEXT NOT NULL,
                server_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                command_text TEXT NOT NULL DEFAULT '',
                details_json TEXT NOT NULL DEFAULT '{}',
                is_dangerous INTEGER NOT NULL DEFAULT 0,
                severity TEXT NOT NULL DEFAULT 'info',
                alert_reason TEXT NOT NULL DEFAULT '',
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS session_chunks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                grant_id TEXT NOT NULL,
                t REAL NOT NULL,
                stream TEXT NOT NULL,
                data TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_audit_seq ON audit_events(seq_no);
            CREATE INDEX IF NOT EXISTS idx_audit_grant ON audit_events(grant_id);
            CREATE INDEX IF NOT EXISTS idx_audit_admin ON audit_events(admin_user);
            CREATE INDEX IF NOT EXISTS idx_audit_server ON audit_events(server_id);
            CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(ts);
            CREATE INDEX IF NOT EXISTS idx_chunks_grant ON session_chunks(grant_id, id);
            """
        )
        conn.commit()


def compute_entry_hash(
    *,
    seq_no: int,
    ts: str,
    grant_id: str | None,
    admin_user: str,
    server_id: str,
    event_type: str,
    command_text: str,
    details_json: str,
    is_dangerous: bool,
    severity: str,
    alert_reason: str,
    prev_hash: str,
) -> str:
    """Вычисляет детерминированный SHA-256 хеш записи журнала."""
    payload = {
        "seq_no": int(seq_no),
        "ts": ts,
        "grant_id": grant_id or "",
        "admin_user": admin_user,
        "server_id": server_id,
        "event_type": event_type,
        "command_text": command_text,
        "details_json": details_json,
        "is_dangerous": bool(is_dangerous),
        "severity": severity,
        "alert_reason": alert_reason,
        "prev_hash": prev_hash,
    }
    canonical = json.dumps(
        payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _row_to_event(row: sqlite3.Row) -> dict[str, Any]:
    try:
        details = json.loads(row["details_json"]) if row["details_json"] else {}
    except json.JSONDecodeError:
        details = {"raw": row["details_json"]}
    return {
        "id": row["id"],
        "seq_no": row["seq_no"],
        "ts": row["ts"],
        "grant_id": row["grant_id"],
        "admin_user": row["admin_user"],
        "server_id": row["server_id"],
        "event_type": row["event_type"],
        "command_text": row["command_text"],
        "details": details,
        "is_dangerous": bool(row["is_dangerous"]),
        "severity": row["severity"],
        "alert_reason": row["alert_reason"],
        "prev_hash": row["prev_hash"],
        "entry_hash": row["entry_hash"],
    }


def append_audit_event(
    *,
    grant_id: str | None,
    admin_user: str,
    server_id: str,
    event_type: str,
    command_text: str = "",
    details: dict[str, Any] | None = None,
    is_dangerous: bool = False,
    severity: str = "info",
    alert_reason: str = "",
    ts: str | None = None,
    db_path: Path = DB_PATH,
) -> dict[str, Any]:
    """Добавляет новую запись в журнал с монотонным seq_no и SHA-256 цепочкой."""
    event_ts = ts or utc_now_iso()
    details_json = json.dumps(
        details or {}, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    )

    with _DB_LOCK, get_connection(db_path) as conn:
        last_row = conn.execute(
            "SELECT seq_no, entry_hash FROM audit_events ORDER BY seq_no DESC LIMIT 1"
        ).fetchone()
        meta_row = conn.execute(
            "SELECT value FROM audit_meta WHERE key = 'last_seq_no'"
        ).fetchone()

        max_seq_from_table = int(last_row["seq_no"]) if last_row else 0
        max_seq_from_meta = int(meta_row["value"]) if meta_row else 0
        next_seq = max(max_seq_from_table, max_seq_from_meta) + 1
        prev_hash = last_row["entry_hash"] if last_row else GENESIS_HASH

        entry_hash = compute_entry_hash(
            seq_no=next_seq,
            ts=event_ts,
            grant_id=grant_id,
            admin_user=admin_user,
            server_id=server_id,
            event_type=event_type,
            command_text=command_text,
            details_json=details_json,
            is_dangerous=is_dangerous,
            severity=severity,
            alert_reason=alert_reason,
            prev_hash=prev_hash,
        )

        cursor = conn.execute(
            """
            INSERT INTO audit_events (
                seq_no, ts, grant_id, admin_user, server_id, event_type,
                command_text, details_json, is_dangerous, severity,
                alert_reason, prev_hash, entry_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                next_seq,
                event_ts,
                grant_id,
                admin_user,
                server_id,
                event_type,
                command_text,
                details_json,
                1 if is_dangerous else 0,
                severity,
                alert_reason,
                prev_hash,
                entry_hash,
            ),
        )
        conn.execute(
            "INSERT OR REPLACE INTO audit_meta (key, value) VALUES ('last_seq_no', ?)",
            (str(next_seq),),
        )
        conn.execute(
            "INSERT OR REPLACE INTO audit_meta (key, value) VALUES ('last_hash', ?)",
            (entry_hash,),
        )
        conn.commit()

        row = conn.execute(
            "SELECT * FROM audit_events WHERE id = ?", (cursor.lastrowid,)
        ).fetchone()
        return _row_to_event(row)


def verify_audit_chain(db_path: Path = DB_PATH) -> dict[str, Any]:
    """Полностью пересчитывает цепочку SHA-256 и находит изменения и удаления записей."""
    with _DB_LOCK, get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM audit_events ORDER BY seq_no ASC, id ASC"
        ).fetchall()
        meta_seq_row = conn.execute(
            "SELECT value FROM audit_meta WHERE key = 'last_seq_no'"
        ).fetchone()
        meta_hash_row = conn.execute(
            "SELECT value FROM audit_meta WHERE key = 'last_hash'"
        ).fetchone()

    errors: list[dict[str, Any]] = []
    expected_seq = 1
    expected_prev_hash = GENESIS_HASH
    last_hash = GENESIS_HASH

    for row in rows:
        seq_no = int(row["seq_no"])
        record_id = int(row["id"])

        if seq_no > expected_seq:
            missing_list = list(range(expected_seq, seq_no))
            missing_label = (
                f"#{missing_list[0]}"
                if len(missing_list) == 1
                else f"#{missing_list[0]}..#{missing_list[-1]}"
            )
            errors.append(
                {
                    "seq_no": expected_seq,
                    "record_id": None,
                    "error_type": "record_deleted",
                    "message": (
                        f"Обнаружено удаление записи {missing_label}: "
                        f"пропущен порядковый номер и разорвана связь prev_hash перед #{seq_no}"
                    ),
                    "expected_hash": expected_prev_hash,
                    "actual_hash": row["prev_hash"],
                }
            )
        elif row["prev_hash"] != expected_prev_hash:
            errors.append(
                {
                    "seq_no": seq_no,
                    "record_id": record_id,
                    "error_type": "prev_hash_mismatch",
                    "message": (
                        f"Нарушена связь цепочки в записи #{seq_no}: "
                        f"prev_hash не совпадает с хешем предыдущей записи"
                    ),
                    "expected_hash": expected_prev_hash,
                    "actual_hash": row["prev_hash"],
                }
            )

        calc_hash = compute_entry_hash(
            seq_no=seq_no,
            ts=row["ts"],
            grant_id=row["grant_id"],
            admin_user=row["admin_user"],
            server_id=row["server_id"],
            event_type=row["event_type"],
            command_text=row["command_text"],
            details_json=row["details_json"],
            is_dangerous=bool(row["is_dangerous"]),
            severity=row["severity"],
            alert_reason=row["alert_reason"],
            prev_hash=row["prev_hash"],
        )

        if calc_hash != row["entry_hash"]:
            errors.append(
                {
                    "seq_no": seq_no,
                    "record_id": record_id,
                    "error_type": "hash_mismatch",
                    "message": (
                        f"Обнаружено несанкционированное изменение записи #{seq_no}: "
                        f"хеш не совпадает с цепочкой"
                    ),
                    "expected_hash": calc_hash,
                    "actual_hash": row["entry_hash"],
                }
            )

        expected_prev_hash = row["entry_hash"]
        last_hash = row["entry_hash"]
        expected_seq = seq_no + 1

    # Проверяем удаление хвостовых записей по контрольной мета-метке
    if meta_seq_row is not None:
        recorded_last_seq = int(meta_seq_row["value"])
        if recorded_last_seq >= expected_seq:
            errors.append(
                {
                    "seq_no": expected_seq,
                    "record_id": None,
                    "error_type": "record_deleted",
                    "message": (
                        f"Обнаружено удаление последних записей журнала "
                        f"(#{expected_seq}..#{recorded_last_seq})"
                    ),
                    "expected_hash": meta_hash_row["value"] if meta_hash_row else "",
                    "actual_hash": last_hash,
                }
            )

    return {
        "valid": len(errors) == 0,
        "total_records": len(rows),
        "checked_records": len(rows),
        "last_hash": last_hash,
        "errors": errors,
    }


def count_active_grants_and_alerts(db_path: Path = DB_PATH) -> tuple[int, int]:
    """Возвращает (active_grants, unread_alerts) для /health."""
    now_iso = utc_now_iso()
    with _DB_LOCK, get_connection(db_path) as conn:
        active_row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM grants WHERE status = 'active' AND (expires_at IS NULL OR expires_at > ?)",
            (now_iso,),
        ).fetchone()
        alerts_row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM audit_events WHERE is_dangerous = 1 OR event_type IN ('session_killed', 'dangerous_alert')"
        ).fetchone()
    return int(active_row["cnt"]), int(alerts_row["cnt"])
