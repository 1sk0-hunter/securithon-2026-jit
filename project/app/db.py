"""Централизованный SQLite-журнал с цепочкой хешей SHA-256, грантами и записями сессий."""
import hashlib
import json
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from app.config import BACKUP_PATH, DATA_DIR, DB_PATH

GENESIS_HASH = "0" * 64
_DB_LOCK = threading.RLock()


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def to_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_now_iso() -> str:
    return to_iso(utc_now())


def parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    cleaned = value.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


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


def _append_audit_event_in_conn(
    conn: sqlite3.Connection,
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
) -> dict[str, Any]:
    event_ts = ts or utc_now_iso()
    details_json = json.dumps(
        details or {}, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    )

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
    row = conn.execute(
        "SELECT * FROM audit_events WHERE id = ?", (cursor.lastrowid,)
    ).fetchone()
    return _row_to_event(row)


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
    with _DB_LOCK, get_connection(db_path) as conn:
        event = _append_audit_event_in_conn(
            conn,
            grant_id=grant_id,
            admin_user=admin_user,
            server_id=server_id,
            event_type=event_type,
            command_text=command_text,
            details=details,
            is_dangerous=is_dangerous,
            severity=severity,
            alert_reason=alert_reason,
            ts=ts,
        )
        conn.commit()
        return event


def _row_to_grant(row: sqlite3.Row, now: datetime | None = None) -> dict[str, Any]:
    cur_now = now or utc_now()
    try:
        risk = json.loads(row["risk_json"]) if row["risk_json"] else {}
    except json.JSONDecodeError:
        risk = {}

    remaining = 0
    if row["status"] == "active" and row["expires_at"]:
        exp_dt = parse_iso(row["expires_at"])
        if exp_dt is not None:
            remaining = max(0, int((exp_dt - cur_now).total_seconds()))

    return {
        "id": row["id"],
        "admin_user": row["admin_user"],
        "server_id": row["server_id"],
        "ttl_seconds": int(row["ttl_seconds"]),
        "purpose": row["purpose"],
        "status": row["status"],
        "risk": risk,
        "created_at": row["created_at"],
        "approved_by": row["approved_by"],
        "approved_at": row["approved_at"],
        "valid_from": row["valid_from"],
        "expires_at": row["expires_at"],
        "remaining_seconds": remaining,
        "cert_key_id": row["cert_key_id"],
        "cert_principal": row["cert_principal"],
        "closed_reason": row["closed_reason"],
    }


def _expire_stale_grants_in_conn(conn: sqlite3.Connection) -> None:
    now = utc_now()
    active_rows = conn.execute(
        "SELECT * FROM grants WHERE status = 'active' AND expires_at IS NOT NULL"
    ).fetchall()
    for row in active_rows:
        exp_dt = parse_iso(row["expires_at"])
        if exp_dt is not None and now >= exp_dt:
            reason = "Срок действия временного доступа истёк"
            conn.execute(
                "UPDATE grants SET status = 'expired', closed_reason = ? WHERE id = ?",
                (reason, row["id"]),
            )
            _append_audit_event_in_conn(
                conn,
                grant_id=row["id"],
                admin_user=row["admin_user"],
                server_id=row["server_id"],
                event_type="grant_expired",
                command_text="",
                details={"expires_at": row["expires_at"]},
            )


def create_grant(
    *,
    admin_user: str,
    server_id: str,
    ttl_seconds: int,
    purpose: str,
    risk: dict[str, Any],
    db_path: Path = DB_PATH,
) -> dict[str, Any]:
    grant_id = f"g_{uuid.uuid4().hex[:6]}"
    created_at = utc_now_iso()
    risk_json = json.dumps(risk, ensure_ascii=False)

    with _DB_LOCK, get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO grants (
                id, admin_user, server_id, ttl_seconds, purpose, status,
                risk_json, created_at
            ) VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)
            """,
            (grant_id, admin_user, server_id, int(ttl_seconds), purpose, risk_json, created_at),
        )
        _append_audit_event_in_conn(
            conn,
            grant_id=grant_id,
            admin_user=admin_user,
            server_id=server_id,
            event_type="grant_requested",
            command_text="",
            details={
                "ttl_seconds": int(ttl_seconds),
                "purpose": purpose,
                "risk_level": risk.get("risk_level", "low"),
            },
        )
        conn.commit()
        row = conn.execute("SELECT * FROM grants WHERE id = ?", (grant_id,)).fetchone()
        return _row_to_grant(row)


def list_grants(
    *,
    status: str | None = None,
    admin_user: str | None = None,
    server_id: str | None = None,
    db_path: Path = DB_PATH,
) -> list[dict[str, Any]]:
    with _DB_LOCK, get_connection(db_path) as conn:
        _expire_stale_grants_in_conn(conn)
        conn.commit()

        clauses: list[str] = []
        params: list[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(status)
        if admin_user:
            clauses.append("admin_user = ?")
            params.append(admin_user)
        if server_id:
            clauses.append("server_id = ?")
            params.append(server_id)

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = conn.execute(
            f"SELECT * FROM grants {where} ORDER BY created_at DESC", params
        ).fetchall()
        now = utc_now()
        return [_row_to_grant(r, now=now) for r in rows]


def get_grant(grant_id: str, db_path: Path = DB_PATH) -> dict[str, Any] | None:
    with _DB_LOCK, get_connection(db_path) as conn:
        _expire_stale_grants_in_conn(conn)
        conn.commit()
        row = conn.execute("SELECT * FROM grants WHERE id = ?", (grant_id,)).fetchone()
        if row is None:
            return None
        return _row_to_grant(row)


def activate_grant(
    *,
    grant_id: str,
    approver_user: str,
    comment: str,
    valid_from: datetime,
    expires_at: datetime,
    cert_key_id: str,
    cert_principal: str,
    db_path: Path = DB_PATH,
) -> dict[str, Any]:
    approved_at_iso = utc_now_iso()
    vf_iso = to_iso(valid_from)
    exp_iso = to_iso(expires_at)

    with _DB_LOCK, get_connection(db_path) as conn:
        conn.execute(
            """
            UPDATE grants
            SET status = 'active',
                approved_by = ?,
                approved_at = ?,
                valid_from = ?,
                expires_at = ?,
                cert_key_id = ?,
                cert_principal = ?,
                closed_reason = NULL
            WHERE id = ?
            """,
            (approver_user, approved_at_iso, vf_iso, exp_iso, cert_key_id, cert_principal, grant_id),
        )
        row = conn.execute("SELECT * FROM grants WHERE id = ?", (grant_id,)).fetchone()
        _append_audit_event_in_conn(
            conn,
            grant_id=grant_id,
            admin_user=row["admin_user"],
            server_id=row["server_id"],
            event_type="grant_approved",
            command_text="",
            details={
                "approved_by": approver_user,
                "comment": comment,
                "valid_from": vf_iso,
                "expires_at": exp_iso,
                "cert_key_id": cert_key_id,
                "cert_principal": cert_principal,
            },
        )
        conn.commit()
        return _row_to_grant(row)


def update_grant_status(
    *,
    grant_id: str,
    new_status: str,
    actor: str,
    reason: str,
    event_type: str,
    set_approved_by: bool = False,
    db_path: Path = DB_PATH,
) -> dict[str, Any]:
    with _DB_LOCK, get_connection(db_path) as conn:
        if set_approved_by:
            conn.execute(
                """
                UPDATE grants
                SET status = ?, approved_by = ?, approved_at = ?, closed_reason = ?
                WHERE id = ?
                """,
                (new_status, actor, utc_now_iso(), reason, grant_id),
            )
        else:
            conn.execute(
                "UPDATE grants SET status = ?, closed_reason = ? WHERE id = ?",
                (new_status, reason, grant_id),
            )
        row = conn.execute("SELECT * FROM grants WHERE id = ?", (grant_id,)).fetchone()
        _append_audit_event_in_conn(
            conn,
            grant_id=grant_id,
            admin_user=row["admin_user"],
            server_id=row["server_id"],
            event_type=event_type,
            command_text="",
            details={"actor": actor, "reason": reason},
        )
        conn.commit()
        return _row_to_grant(row)


def search_events(
    *,
    admin_user: str | None = None,
    server_id: str | None = None,
    time_from: str | None = None,
    time_to: str | None = None,
    command_query: str | None = None,
    event_type: str | None = None,
    only_dangerous: bool = False,
    grant_id: str | None = None,
    limit: int = 200,
    ascending: bool = False,
    db_path: Path = DB_PATH,
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []

    if admin_user:
        clauses.append("LOWER(admin_user) LIKE ?")
        params.append(f"%{admin_user.strip().lower()}%")
    if server_id:
        clauses.append("server_id = ?")
        params.append(server_id.strip())
    if time_from:
        clauses.append("ts >= ?")
        params.append(time_from.strip())
    if time_to:
        clauses.append("ts <= ?")
        params.append(time_to.strip())
    if command_query:
        q = f"%{command_query.strip().lower()}%"
        clauses.append("(LOWER(command_text) LIKE ? OR LOWER(details_json) LIKE ?)")
        params.extend([q, q])
    if event_type:
        clauses.append("event_type = ?")
        params.append(event_type.strip())
    if only_dangerous:
        clauses.append("is_dangerous = 1")
    if grant_id:
        clauses.append("grant_id = ?")
        params.append(grant_id.strip())

    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    order = "ASC" if ascending else "DESC"
    safe_limit = max(1, min(int(limit), 1000))
    params.append(safe_limit)

    with _DB_LOCK, get_connection(db_path) as conn:
        rows = conn.execute(
            f"SELECT * FROM audit_events {where} ORDER BY seq_no {order} LIMIT ?",
            params,
        ).fetchall()
        return [_row_to_event(r) for r in rows]


def list_alerts(limit: int = 100, db_path: Path = DB_PATH) -> list[dict[str, Any]]:
    safe_limit = max(1, min(int(limit), 500))
    with _DB_LOCK, get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT * FROM audit_events
            WHERE is_dangerous = 1 OR event_type IN ('dangerous_alert', 'session_killed', 'tamper_detected')
            ORDER BY seq_no DESC
            LIMIT ?
            """,
            (safe_limit,),
        ).fetchall()
        return [_row_to_event(r) for r in rows]


def append_session_chunks(
    grant_id: str, frames: list[dict[str, Any]], db_path: Path = DB_PATH
) -> int:
    if not frames:
        return 0
    now_iso = utc_now_iso()
    with _DB_LOCK, get_connection(db_path) as conn:
        last_row = conn.execute(
            "SELECT MAX(t) AS max_t FROM session_chunks WHERE grant_id = ?",
            (grant_id,),
        ).fetchone()
        base_t = float(last_row["max_t"]) + 0.25 if last_row and last_row["max_t"] is not None else 0.0
        first_frame_t = float(frames[0].get("t", 0.0))
        shift = base_t - first_frame_t if base_t > 0.0 and first_frame_t < base_t else 0.0

        rows_to_insert = []
        for fr in frames:
            t_val = round(max(0.0, float(fr.get("t", 0.0)) + shift), 3)
            stream = str(fr.get("stream", "o"))[:1] or "o"
            data = str(fr.get("data", ""))
            rows_to_insert.append((grant_id, t_val, stream, data, now_iso))

        conn.executemany(
            "INSERT INTO session_chunks (grant_id, t, stream, data, created_at) VALUES (?, ?, ?, ?, ?)",
            rows_to_insert,
        )
        conn.commit()
        return len(rows_to_insert)


def get_session_recording(grant_id: str, db_path: Path = DB_PATH) -> dict[str, Any] | None:
    grant = get_grant(grant_id, db_path=db_path)
    if grant is None:
        return None

    with _DB_LOCK, get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT t, stream, data, created_at FROM session_chunks WHERE grant_id = ? ORDER BY id ASC",
            (grant_id,),
        ).fetchall()

    frames = [
        {"t": float(r["t"]), "stream": r["stream"], "data": r["data"]}
        for r in rows
    ]
    started_at = rows[0]["created_at"] if rows else grant.get("valid_from") or grant.get("created_at")
    ended_at = rows[-1]["created_at"] if rows else grant.get("expires_at")

    start_dt = parse_iso(started_at) or utc_now()
    header = json.dumps(
        {
            "version": 2,
            "width": 100,
            "height": 26,
            "timestamp": int(start_dt.timestamp()),
            "title": f"JIT Session {grant_id} ({grant['admin_user']}@{grant['server_id']})",
        },
        ensure_ascii=False,
    )
    cast_lines = [header] + [
        json.dumps([fr["t"], fr["stream"], fr["data"]], ensure_ascii=False)
        for fr in frames
    ]

    return {
        "grant_id": grant_id,
        "admin_user": grant["admin_user"],
        "server_id": grant["server_id"],
        "purpose": grant["purpose"],
        "started_at": started_at,
        "ended_at": ended_at,
        "frame_count": len(frames),
        "frames": frames,
        "asciicast": "\n".join(cast_lines),
    }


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


def demo_tamper_audit(
    *,
    mode: str,
    seq_no: int | None = None,
    new_command_text: str = "ls -la",
    db_path: Path = DB_PATH,
    backup_path: Path = BACKUP_PATH,
) -> dict[str, Any]:
    """Демо-подделка или удаление записи напрямую в SQLite в обход хеш-цепочки."""
    with _DB_LOCK, get_connection(db_path) as conn:
        rows = conn.execute("SELECT * FROM audit_events ORDER BY seq_no ASC").fetchall()
        if not rows:
            raise ValueError("Журнал пуст — нет записей для демонстрации подделки")

        target_seq = seq_no
        if target_seq is None:
            cmd_rows = [r for r in rows if r["event_type"] == "command"]
            target_seq = int((cmd_rows[-1] if cmd_rows else rows[-1])["seq_no"])

        target_row = conn.execute(
            "SELECT * FROM audit_events WHERE seq_no = ?", (target_seq,)
        ).fetchone()
        if target_row is None:
            raise ValueError(f"Запись с seq_no={target_seq} не найдена")

        # Сохраняем бэкап оригинального журнала один раз до первого tamper
        if not backup_path.exists():
            meta_rows = conn.execute("SELECT key, value FROM audit_meta").fetchall()
            backup_data = {
                "audit_events": [dict(r) for r in rows],
                "audit_meta": [dict(m) for m in meta_rows],
            }
            backup_path.parent.mkdir(parents=True, exist_ok=True)
            backup_path.write_text(
                json.dumps(backup_data, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )

        if mode == "modify":
            conn.execute(
                "UPDATE audit_events SET command_text = ? WHERE seq_no = ?",
                (new_command_text, target_seq),
            )
        elif mode == "delete":
            conn.execute(
                "DELETE FROM audit_events WHERE seq_no = ?",
                (target_seq,),
            )
        else:
            raise ValueError("Режим mode должен быть 'modify' или 'delete'")
        conn.commit()

    return {
        "tampered": True,
        "mode": mode,
        "seq_no": target_seq,
        "backup_saved": backup_path.exists(),
    }


def demo_restore_audit(
    db_path: Path = DB_PATH, backup_path: Path = BACKUP_PATH
) -> dict[str, Any]:
    """Восстанавливает исходный журнал после демонстрации подделки."""
    if not backup_path.exists():
        raise FileNotFoundError("Резервная копия журнала не найдена")

    backup_data = json.loads(backup_path.read_text(encoding="utf-8"))
    with _DB_LOCK, get_connection(db_path) as conn:
        conn.execute("DELETE FROM audit_events")
        conn.execute("DELETE FROM audit_meta")
        for r in backup_data.get("audit_events", []):
            conn.execute(
                """
                INSERT INTO audit_events (
                    id, seq_no, ts, grant_id, admin_user, server_id, event_type,
                    command_text, details_json, is_dangerous, severity,
                    alert_reason, prev_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    r["id"],
                    r["seq_no"],
                    r["ts"],
                    r["grant_id"],
                    r["admin_user"],
                    r["server_id"],
                    r["event_type"],
                    r["command_text"],
                    r["details_json"],
                    r["is_dangerous"],
                    r["severity"],
                    r["alert_reason"],
                    r["prev_hash"],
                    r["entry_hash"],
                ),
            )
        for m in backup_data.get("audit_meta", []):
            conn.execute(
                "INSERT INTO audit_meta (key, value) VALUES (?, ?)",
                (m["key"], m["value"]),
            )
        conn.commit()

    backup_path.unlink(missing_ok=True)
    return {"restored": True, "verify": verify_audit_chain(db_path)}


def count_active_grants_and_alerts(db_path: Path = DB_PATH) -> tuple[int, int]:
    """Возвращает (active_grants, unread_alerts) для /health."""
    with _DB_LOCK, get_connection(db_path) as conn:
        _expire_stale_grants_in_conn(conn)
        conn.commit()
        active_row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM grants WHERE status = 'active'"
        ).fetchone()
        alerts_row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM audit_events WHERE is_dangerous = 1 OR event_type IN ('session_killed', 'dangerous_alert')"
        ).fetchone()
    return int(active_row["cnt"]), int(alerts_row["cnt"])
