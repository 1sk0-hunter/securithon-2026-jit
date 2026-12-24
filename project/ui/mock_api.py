"""Локальный офлайн-движок симуляции API (только для тумблера «Демо-офлайн режим»).

Повторяет контракт `Контракты API.md` v1.0: реальные хеши SHA-256,
правило 4 глаз (403), авто-истечение TTL, запись фреймов `asciicast v2`
и локальную интеграцию с `project/app/ai/` (в режиме `mock`).
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import streamlit as st

_PROJECT_DIR = Path(__file__).resolve().parent.parent
if str(_PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(_PROJECT_DIR))

try:
    from app.ai import (
        analyze_command_event as _ai_analyze_cmd,
        evaluate_access_request as _ai_eval_req,
        generate_session_report as _ai_gen_report,
    )
except Exception:
    _ai_analyze_cmd = None
    _ai_eval_req = None
    _ai_gen_report = None

GENESIS_HASH = "0" * 64

DEFAULT_USERS = [
    {"id": "admin_ivan", "name": "Иван Петров (Системный администратор)", "role": "admin"},
    {"id": "admin_askar", "name": "Аскар Нурланов (DevOps-инженер)", "role": "admin"},
    {"id": "sec_dana", "name": "Дана Серикова (Офицер ИБ — Одобряющий)", "role": "approver"},
    {"id": "lead_timur", "name": "Тимур Алиев (Руководитель ИТ — Одобряющий)", "role": "approver"},
]

DEFAULT_SERVERS = [
    {
        "id": "srv-web-01",
        "name": "srv-web-01 (Prod Web Linux)",
        "host": "localhost",
        "ssh_port": 2221,
        "ssh_user": "jitadmin",
        "description": "Веб-сервер приложений (/etc/app, /var/www)",
        "online": False,
    },
    {
        "id": "srv-db-01",
        "name": "srv-db-01 (Prod Config & Data Linux)",
        "host": "localhost",
        "ssh_port": 2222,
        "ssh_user": "jitadmin",
        "description": "Сервер конфигураций и бэкапов (/etc/db, /opt/backups)",
        "online": False,
    },
]


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_iso(dt: datetime | None = None) -> str:
    return (dt or _utc_now()).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    raw = str(ts).strip()
    try:
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _hash_event(ev: dict[str, Any]) -> str:
    details_json = json.dumps(
        ev.get("details") or {},
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    )
    payload = {
        "seq_no": int(ev["seq_no"]),
        "ts": ev["ts"],
        "grant_id": ev.get("grant_id") or "",
        "admin_user": ev["admin_user"],
        "server_id": ev["server_id"],
        "event_type": ev["event_type"],
        "command_text": ev.get("command_text", ""),
        "details_json": details_json,
        "is_dangerous": bool(ev.get("is_dangerous", False)),
        "severity": ev.get("severity", "info"),
        "alert_reason": ev.get("alert_reason", ""),
        "prev_hash": ev["prev_hash"],
    }
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _append_event(
    state: dict[str, Any],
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
    seq_no = max(state["last_seq_no"], max((e["seq_no"] for e in state["events"]), default=0)) + 1
    prev_hash = state["events"][-1]["entry_hash"] if state["events"] else GENESIS_HASH
    ev: dict[str, Any] = {
        "id": seq_no,
        "seq_no": seq_no,
        "ts": ts or _utc_iso(),
        "grant_id": grant_id,
        "admin_user": admin_user,
        "server_id": server_id,
        "event_type": event_type,
        "command_text": command_text,
        "details": details or {},
        "is_dangerous": bool(is_dangerous),
        "severity": severity,
        "alert_reason": alert_reason,
        "prev_hash": prev_hash,
    }
    ev["entry_hash"] = _hash_event(ev)
    state["events"].append(ev)
    state["last_seq_no"] = seq_no
    state["last_hash"] = ev["entry_hash"]
    return ev


def _init_state() -> dict[str, Any]:
    if "jit_mock_state" in st.session_state:
        return st.session_state["jit_mock_state"]

    state: dict[str, Any] = {
        "grants": {},
        "events": [],
        "chunks": {},
        "last_seq_no": 0,
        "last_hash": GENESIS_HASH,
        "backup": None,
        "files": {
            "/etc/app/app.conf": ("APP_ENV=production\nPORT=8080\nLOG_LEVEL=info\n", "0644"),
            "/tmp/jit_demo.conf": ("# demo config\n", "0644"),
            "/var/www/index.html": ("<h1>CyberKorme Prod Web</h1>\n", "0644"),
        },
    }
    st.session_state["jit_mock_state"] = state

    seed_id = "g_demo01"
    start_dt = _utc_now() - timedelta(minutes=8)
    exp_dt = start_dt + timedelta(seconds=60)
    state["grants"][seed_id] = {
        "id": seed_id,
        "admin_user": "admin_ivan",
        "server_id": "srv-web-01",
        "ttl_seconds": 60,
        "purpose": "Проверка конфигурации /etc/app/app.conf и статуса веб-службы по тикету INC-204",
        "status": "expired",
        "risk": {
            "risk_score": 15,
            "risk_level": "low",
            "reasons": ["Указан номер тикета/инцидента", "Короткое окно доступа (60 сек)"],
            "expected_scope": ["config_read", "service_check"],
            "recommendation": "approve",
            "source": "mock",
        },
        "created_at": _utc_iso(start_dt - timedelta(seconds=20)),
        "approved_by": "sec_dana",
        "approved_at": _utc_iso(start_dt - timedelta(seconds=5)),
        "valid_from": _utc_iso(start_dt),
        "expires_at": _utc_iso(exp_dt),
        "remaining_seconds": 0,
        "cert_key_id": seed_id,
        "cert_principal": "srv-web-01",
        "closed_reason": "Истёк срок действия сертификата (TTL)",
    }
    _append_event(
        state,
        grant_id=seed_id,
        admin_user="admin_ivan",
        server_id="srv-web-01",
        event_type="grant_requested",
        details={"ttl_seconds": 60},
        ts=_utc_iso(start_dt - timedelta(seconds=20)),
    )
    _append_event(
        state,
        grant_id=seed_id,
        admin_user="admin_ivan",
        server_id="srv-web-01",
        event_type="grant_approved",
        details={"approved_by": "sec_dana"},
        ts=_utc_iso(start_dt - timedelta(seconds=5)),
    )
    _append_event(
        state,
        grant_id=seed_id,
        admin_user="admin_ivan",
        server_id="srv-web-01",
        event_type="command",
        command_text="cat /etc/app/app.conf && uname -a",
        details={"exit_code": 0},
        ts=_utc_iso(start_dt + timedelta(seconds=4)),
    )
    _append_event(
        state,
        grant_id=seed_id,
        admin_user="admin_ivan",
        server_id="srv-web-01",
        event_type="file_change",
        command_text='echo "# tuned" >> /tmp/jit_demo.conf',
        details={"path": "/tmp/jit_demo.conf", "op": "append"},
        ts=_utc_iso(start_dt + timedelta(seconds=11)),
    )
    _append_event(
        state,
        grant_id=seed_id,
        admin_user="admin_ivan",
        server_id="srv-web-01",
        event_type="perm_change",
        command_text="chmod 777 /etc/app/app.conf",
        details={"path": "/etc/app/app.conf", "old_mode": "0644", "new_mode": "0777"},
        is_dangerous=True,
        severity="critical",
        alert_reason="Критическое ослабление прав доступа (chmod 777 / запись для всех)",
        ts=_utc_iso(start_dt + timedelta(seconds=18)),
    )
    _append_event(
        state,
        grant_id=seed_id,
        admin_user="admin_ivan",
        server_id="srv-web-01",
        event_type="grant_expired",
        details={"reason": "TTL 60s"},
        ts=_utc_iso(exp_dt),
    )
    state["chunks"][seed_id] = [
        {"t": 0.0, "stream": "o", "data": "[JIT] Вход выполнен: admin_ivan@srv-web-01 (TTL: 60s)\r\n"},
        {"t": 4.0, "stream": "i", "data": "cat /etc/app/app.conf && uname -a\n"},
        {"t": 4.1, "stream": "o", "data": "APP_ENV=production\r\nPORT=8080\r\nLOG_LEVEL=info\r\nLinux srv-web-01 6.6.0 x86_64\r\n"},
        {"t": 11.0, "stream": "i", "data": 'echo "# tuned" >> /tmp/jit_demo.conf\n'},
        {"t": 11.2, "stream": "o", "data": "[JIT] file_change зафиксирован: /tmp/jit_demo.conf\r\n"},
        {"t": 18.0, "stream": "i", "data": "chmod 777 /etc/app/app.conf\n"},
        {"t": 18.1, "stream": "o", "data": "[ALERT CRITICAL] Опасное изменение прав (0644 -> 0777)\r\n"},
        {"t": 60.0, "stream": "o", "data": "[JIT] Срок доступа истёк — сессия принудительно завершена (SIGKILL)\r\n"},
    ]
    return state


def _refresh_grant(state: dict[str, Any], grant: dict[str, Any]) -> None:
    if grant["status"] == "active" and grant.get("expires_at"):
        exp_dt = _parse_iso(grant["expires_at"])
        if exp_dt:
            rem = int((exp_dt - _utc_now()).total_seconds())
            if rem <= 0:
                grant["status"] = "expired"
                grant["remaining_seconds"] = 0
                grant["closed_reason"] = "Истёк срок действия сертификата (TTL)"
                _append_event(
                    state,
                    grant_id=grant["id"],
                    admin_user=grant["admin_user"],
                    server_id=grant["server_id"],
                    event_type="grant_expired",
                    details={"reason": "TTL expired"},
                )
                state.setdefault("chunks", {}).setdefault(grant["id"], []).append(
                    {
                        "t": float(grant["ttl_seconds"]),
                        "stream": "o",
                        "data": "[JIT] Срок доступа истёк — сессия принудительно завершена\r\n",
                    }
                )
            else:
                grant["remaining_seconds"] = rem
    else:
        grant["remaining_seconds"] = 0


def _verify_chain(state: dict[str, Any]) -> dict[str, Any]:
    rows = sorted(state["events"], key=lambda x: x["seq_no"])
    errors: list[dict[str, Any]] = []
    expected_seq = 1
    expected_prev = GENESIS_HASH
    last_hash = GENESIS_HASH

    for row in rows:
        seq_no = int(row["seq_no"])
        if seq_no > expected_seq:
            errors.append(
                {
                    "seq_no": expected_seq,
                    "record_id": None,
                    "error_type": "record_deleted",
                    "message": f"Обнаружено удаление записи #{expected_seq}: пропущен порядковый номер перед #{seq_no}",
                    "expected_hash": expected_prev,
                    "actual_hash": row["prev_hash"],
                }
            )
        elif row["prev_hash"] != expected_prev:
            errors.append(
                {
                    "seq_no": seq_no,
                    "record_id": row["id"],
                    "error_type": "prev_hash_mismatch",
                    "message": f"Нарушена связь цепочки в записи #{seq_no}",
                    "expected_hash": expected_prev,
                    "actual_hash": row["prev_hash"],
                }
            )
        calc = _hash_event(row)
        if calc != row["entry_hash"]:
            errors.append(
                {
                    "seq_no": seq_no,
                    "record_id": row["id"],
                    "error_type": "hash_mismatch",
                    "message": f"Обнаружено несанкционированное изменение записи #{seq_no}: хеш не совпадает с цепочкой",
                    "expected_hash": calc,
                    "actual_hash": row["entry_hash"],
                }
            )
        expected_prev = row["entry_hash"]
        last_hash = row["entry_hash"]
        expected_seq = seq_no + 1

    if state["last_seq_no"] >= expected_seq:
        errors.append(
            {
                "seq_no": expected_seq,
                "record_id": None,
                "error_type": "record_deleted",
                "message": f"Обнаружено удаление последних записей журнала (#{expected_seq}..#{state['last_seq_no']})",
                "expected_hash": state["last_hash"],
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


def _call_ai_mock(fn: Any, *args: Any, **kwargs: Any) -> Any:
    old_mode = os.environ.get("LLM_MODE")
    os.environ["LLM_MODE"] = "mock"
    try:
        return fn(*args, **kwargs)
    finally:
        if old_mode is None:
            os.environ.pop("LLM_MODE", None)
        else:
            os.environ["LLM_MODE"] = old_mode


def mock_request(
    method: str,
    path: str,
    params: dict[str, Any] | None = None,
    payload: dict[str, Any] | None = None,
) -> tuple[int, Any]:
    state = _init_state()
    for g in state["grants"].values():
        _refresh_grant(state, g)

    params = params or {}
    payload = payload or {}

    if method == "GET" and path == "/health":
        v = _verify_chain(state)
        active = sum(1 for g in state["grants"].values() if g["status"] == "active")
        alerts = sum(
            1
            for e in state["events"]
            if e.get("is_dangerous")
            or e.get("event_type") in ("session_killed", "dangerous_alert", "ssh_login_denied")
        )
        return 200, {
            "status": "ok",
            "llm_mode": "mock (offline)",
            "ca_ready": True,
            "audit_chain_valid": v["valid"],
            "active_grants": active,
            "unread_alerts": alerts,
        }
    if method == "GET" and path == "/users":
        return 200, DEFAULT_USERS
    if method == "GET" and path == "/servers":
        return 200, [dict(s, online=True) for s in DEFAULT_SERVERS]

    if method == "POST" and path == "/requests":
        admin_user = payload.get("admin_user", "admin_ivan")
        server_id = payload.get("server_id", "srv-web-01")
        ttl = int(payload.get("ttl_seconds", 60))
        purpose = str(payload.get("purpose", "")).strip()
        if ttl < 20 or ttl > 3600:
            return 400, {"detail": "Допустимый срок доступа ttl_seconds: от 20 до 3600 сек"}
        if not purpose:
            return 400, {"detail": "Укажите цель доступа"}
        if _ai_eval_req:
            risk = _call_ai_mock(_ai_eval_req, admin_user, server_id, purpose, ttl)
        else:
            risk = {
                "risk_score": 20 if len(purpose) >= 15 else 75,
                "risk_level": "low" if len(purpose) >= 15 else "high",
                "reasons": ["Локальная эвристика офлайн-режима"],
                "expected_scope": ["config_read"],
                "recommendation": "approve" if len(purpose) >= 15 else "review",
                "source": "mock",
            }
        gid = f"g_{uuid.uuid4().hex[:6]}"
        grant = {
            "id": gid,
            "admin_user": admin_user,
            "server_id": server_id,
            "ttl_seconds": ttl,
            "purpose": purpose,
            "status": "pending",
            "risk": risk,
            "created_at": _utc_iso(),
            "approved_by": None,
            "approved_at": None,
            "valid_from": None,
            "expires_at": None,
            "remaining_seconds": 0,
            "cert_key_id": None,
            "cert_principal": None,
            "closed_reason": None,
        }
        state["grants"][gid] = grant
        _append_event(
            state,
            grant_id=gid,
            admin_user=admin_user,
            server_id=server_id,
            event_type="grant_requested",
            details={"purpose": purpose, "ttl_seconds": ttl, "risk_score": risk["risk_score"]},
        )
        return 200, copy.deepcopy(grant)

    if method == "GET" and path == "/grants":
        items = list(state["grants"].values())
        if params.get("status"):
            items = [g for g in items if g["status"] == params["status"]]
        if params.get("admin_user"):
            items = [g for g in items if g["admin_user"] == params["admin_user"]]
        if params.get("server_id"):
            items = [g for g in items if g["server_id"] == params["server_id"]]
        items.sort(key=lambda g: g["created_at"], reverse=True)
        return 200, copy.deepcopy(items)

    parts = [p for p in path.split("/") if p]
    if len(parts) >= 2 and parts[0] == "grants":
        gid = parts[1]
        grant = state["grants"].get(gid)
        if not grant:
            return 404, {"detail": f"Грант {gid} не найден"}
        if len(parts) == 2 and method == "GET":
            return 200, copy.deepcopy(grant)

        action = parts[2] if len(parts) > 2 else ""
        if action == "approve" and method == "POST":
            approver = payload.get("approver_user", "")
            user_meta = next((u for u in DEFAULT_USERS if u["id"] == approver), None)
            if not user_meta or user_meta["role"] != "approver" or approver == grant["admin_user"]:
                return 403, {
                    "detail": "Нарушено правило 4 глаз: одобрять заявку может только второе лицо с ролью approver"
                }
            if grant["status"] != "pending":
                return 400, {"detail": f"Нельзя одобрить заявку в статусе {grant['status']}"}
            now = _utc_now()
            exp = now + timedelta(seconds=grant["ttl_seconds"])
            grant.update(
                {
                    "status": "active",
                    "approved_by": approver,
                    "approved_at": _utc_iso(now),
                    "valid_from": _utc_iso(now),
                    "expires_at": _utc_iso(exp),
                    "remaining_seconds": grant["ttl_seconds"],
                    "cert_key_id": gid,
                    "cert_principal": grant["server_id"],
                }
            )
            _append_event(
                state,
                grant_id=gid,
                admin_user=grant["admin_user"],
                server_id=grant["server_id"],
                event_type="grant_approved",
                details={"approved_by": approver, "comment": payload.get("comment", "")},
            )
            state["chunks"][gid] = [
                {
                    "t": 0.0,
                    "stream": "o",
                    "data": f"[JIT] Вход выполнен: {grant['admin_user']}@{grant['server_id']} (TTL: {grant['ttl_seconds']}s)\r\n",
                }
            ]
            return 200, copy.deepcopy(grant)

        if action == "deny" and method == "POST":
            approver = payload.get("approver_user", "")
            user_meta = next((u for u in DEFAULT_USERS if u["id"] == approver), None)
            if not user_meta or user_meta["role"] != "approver" or approver == grant["admin_user"]:
                return 403, {"detail": "Отклонять заявку может только второе лицо с ролью approver"}
            grant["status"] = "denied"
            grant["closed_reason"] = payload.get("reason", "Отклонено одобряющим")
            _append_event(
                state,
                grant_id=gid,
                admin_user=grant["admin_user"],
                server_id=grant["server_id"],
                event_type="grant_denied",
                details={"approver": approver, "reason": grant["closed_reason"]},
            )
            return 200, copy.deepcopy(grant)

        if action == "credentials" and method == "GET":
            if grant["status"] != "active" or grant["remaining_seconds"] <= 0:
                return 403, {"detail": "Временный SSH-сертификат недоступен: доступ не активен или срок истёк"}
            srv = next((s for s in DEFAULT_SERVERS if s["id"] == grant["server_id"]), DEFAULT_SERVERS[0])
            key_path = f"project/data/certs/{gid}/id_ed25519"
            cert_path = f"project/data/certs/{gid}/id_ed25519-cert.pub"
            return 200, {
                "grant_id": gid,
                "server_id": grant["server_id"],
                "host": srv["host"],
                "ssh_port": srv["ssh_port"],
                "ssh_user": srv["ssh_user"],
                "expires_at": grant["expires_at"],
                "remaining_seconds": grant["remaining_seconds"],
                "key_path": key_path,
                "cert_path": cert_path,
                "certificate_pub": f"ssh-ed25519-cert-v01@openssh.com MOCK_DEMO_CERT_{gid}",
                "cert_details": (
                    f"Type: ssh-ed25519-cert-v01@openssh.com user certificate\n"
                    f'Key ID: "{gid}"\n'
                    f"Valid: from {grant['valid_from']} to {grant['expires_at']}\n"
                    f"Principals:\n        {grant['server_id']}\n"
                    f"Critical Options:\n"
                    f"        force-command /usr/local/bin/jit_recorder.py --grant-id {gid} --admin {grant['admin_user']} --server {grant['server_id']}"
                ),
                "ssh_command": (
                    f'ssh -i "{key_path}" -o CertificateFile="{cert_path}" '
                    f"-o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL "
                    f"-p {srv['ssh_port']} {srv['ssh_user']}@{srv['host']}"
                ),
            }

        if action == "exec" and method == "POST":
            cmd = str(payload.get("command", "")).strip()
            if grant["status"] != "active" or grant["remaining_seconds"] <= 0:
                _append_event(
                    state,
                    grant_id=gid,
                    admin_user=grant["admin_user"],
                    server_id=grant["server_id"],
                    event_type="ssh_login_denied",
                    command_text=cmd,
                    details={"reason": f"status={grant['status']}"},
                )
                return 403, {
                    "detail": (
                        f"Вход отклонён сервером OpenSSH: статус {grant['status']}, "
                        "срок действия временного SSH-сертификата истёк (Permission denied)"
                    )
                }
            event_type = "command"
            details: dict[str, Any] = {"mode": "offline_demo"}
            stdout = ""
            stderr = ""
            if "chmod " in cmd:
                event_type = "perm_change"
                parts_c = cmd.split()
                new_mode = parts_c[1] if len(parts_c) > 1 else "0644"
                target = parts_c[2] if len(parts_c) > 2 else "/tmp/jit_demo.conf"
                old_mode = state["files"].get(target, ("", "0644"))[1]
                details.update({"path": target, "old_mode": old_mode, "new_mode": new_mode})
                content = state["files"].get(target, ("", old_mode))[0]
                state["files"][target] = (content, new_mode)
                stdout = f"-rw-r----- 1 jitadmin jitadmin 42 {target} (mode {old_mode} -> {new_mode})\n"
            elif "echo " in cmd and ">>" in cmd:
                event_type = "file_change"
                details.update({"path": "/tmp/jit_demo.conf", "op": "append"})
                prev, mode = state["files"].get("/tmp/jit_demo.conf", ("", "0644"))
                state["files"]["/tmp/jit_demo.conf"] = (prev + "# tuned\n", mode)
                stdout = state["files"]["/tmp/jit_demo.conf"][0]
            elif cmd.startswith("sudo ") or " sudo " in cmd:
                event_type = "priv_esc"
                stdout = "uid=0(root) gid=0(root) groups=0(root)\napp-notes.txt\n"
            elif "/etc/shadow" in cmd:
                stdout = "root:$6$DEMO_MASKED_HASH::0:99999:7:::\n"
            elif "cat /etc/app/app.conf" in cmd:
                stdout = state["files"]["/etc/app/app.conf"][0] + (
                    f"Linux {grant['server_id']} 6.6.0-alpine x86_64\n" if "uname" in cmd else ""
                )
            else:
                stdout = f"[demo {grant['server_id']}]$ выполнена команда: {cmd}\n"

            if _ai_analyze_cmd:
                analysis = _call_ai_mock(
                    _ai_analyze_cmd, grant["purpose"], grant["server_id"], event_type, cmd, details
                )
            else:
                dangerous = any(k in cmd for k in ("chmod 777", "/etc/shadow", "rm -rf /", "iptables -F"))
                analysis = {
                    "is_dangerous": dangerous,
                    "severity": "critical" if dangerous else "info",
                    "category": "perm_weakening" if "777" in cmd else ("secret_theft" if "shadow" in cmd else "normal"),
                    "matches_purpose": not dangerous,
                    "reason": "Опасная команда выявлена правилами" if dangerous else "Команда в рамках цели",
                    "recommend_revoke": dangerous,
                    "source": "mock",
                }

            _append_event(
                state,
                grant_id=gid,
                admin_user=grant["admin_user"],
                server_id=grant["server_id"],
                event_type=event_type,
                command_text=cmd,
                details=details,
                is_dangerous=analysis["is_dangerous"],
                severity=analysis["severity"],
                alert_reason=analysis["reason"] if analysis["is_dangerous"] else "",
            )
            chunks = state["chunks"].setdefault(gid, [])
            t_base = round(chunks[-1]["t"] + 2.1, 1) if chunks else 1.0
            chunks.append({"t": t_base, "stream": "i", "data": cmd + "\n"})
            chunks.append({"t": round(t_base + 0.2, 1), "stream": "o", "data": stdout.replace("\n", "\r\n")})
            if analysis["is_dangerous"]:
                chunks.append(
                    {
                        "t": round(t_base + 0.3, 1),
                        "stream": "o",
                        "data": f"[ALERT {str(analysis['severity']).upper()}] {analysis['reason']}\r\n",
                    }
                )
            return 200, {
                "grant_id": gid,
                "command": cmd,
                "exit_code": 0,
                "stdout": stdout,
                "stderr": stderr,
                "remaining_seconds": grant["remaining_seconds"],
                "analysis": analysis,
            }

        if action == "revoke" and method == "POST":
            grant["status"] = "revoked"
            grant["remaining_seconds"] = 0
            grant["closed_reason"] = payload.get("reason", "Принудительно отозвано ИБ")
            _append_event(
                state,
                grant_id=gid,
                admin_user=grant["admin_user"],
                server_id=grant["server_id"],
                event_type="session_killed",
                details={"actor": payload.get("actor", "sec_dana"), "reason": grant["closed_reason"]},
                is_dangerous=True,
                severity="high",
                alert_reason="Сессия принудительно завершена офицером ИБ",
            )
            state["chunks"].setdefault(gid, []).append(
                {
                    "t": round((state["chunks"].get(gid) or [{"t": 0}])[-1]["t"] + 1.0, 1),
                    "stream": "o",
                    "data": "[JIT] Сессия экстренно отозвана офицером ИБ (SIGKILL)\r\n",
                }
            )
            return 200, copy.deepcopy(grant)

        if action == "complete" and method == "POST":
            grant["status"] = "completed"
            grant["remaining_seconds"] = 0
            grant["closed_reason"] = "Завершено администратором досрочно"
            _append_event(
                state,
                grant_id=gid,
                admin_user=grant["admin_user"],
                server_id=grant["server_id"],
                event_type="grant_completed",
                details={"actor": payload.get("actor", grant["admin_user"])},
            )
            return 200, copy.deepcopy(grant)

        if action == "report" and method == "GET":
            evs = [e for e in state["events"] if e.get("grant_id") == gid]
            if _ai_gen_report:
                md = _call_ai_mock(_ai_gen_report, grant, evs)
            else:
                md = f"# Отчёт аудита сессии `{gid}`\n\n- Событий: {len(evs)}"
            return 200, {"grant_id": gid, "report_markdown": md}

    if method == "GET" and path == "/events":
        evs = list(state["events"])
        if params.get("admin_user"):
            q = params["admin_user"].lower()
            evs = [e for e in evs if q in e["admin_user"].lower()]
        if params.get("server_id"):
            evs = [e for e in evs if e["server_id"] == params["server_id"]]
        if params.get("event_type"):
            evs = [e for e in evs if e["event_type"] == params["event_type"]]
        if params.get("grant_id"):
            evs = [e for e in evs if e.get("grant_id") == params["grant_id"]]
        if str(params.get("only_dangerous", "")).lower() == "true":
            evs = [e for e in evs if e.get("is_dangerous")]
        if params.get("command_query"):
            q = params["command_query"].lower()
            evs = [
                e
                for e in evs
                if q in (e.get("command_text") or "").lower()
                or q in json.dumps(e.get("details") or {}, ensure_ascii=False).lower()
            ]
        t_from = _parse_iso(params.get("time_from"))
        t_to = _parse_iso(params.get("time_to"))
        if t_from:
            evs = [e for e in evs if (_parse_iso(e["ts"]) or t_from) >= t_from]
        if t_to:
            evs = [e for e in evs if (_parse_iso(e["ts"]) or t_to) <= t_to]
        evs.sort(key=lambda e: e["seq_no"], reverse=True)
        return 200, copy.deepcopy(evs[: int(params.get("limit", 200))])

    if method == "GET" and path == "/alerts":
        alerts = [
            e
            for e in state["events"]
            if e.get("is_dangerous")
            or e.get("event_type") in ("session_killed", "tamper_detected", "dangerous_alert", "ssh_login_denied")
        ]
        alerts.sort(key=lambda e: e["seq_no"], reverse=True)
        return 200, copy.deepcopy(alerts)

    if len(parts) == 3 and parts[0] == "sessions" and parts[2] == "recording" and method == "GET":
        gid = parts[1]
        grant = state["grants"].get(gid)
        if not grant:
            return 404, {"detail": f"Сессия {gid} не найдена"}
        frames = state["chunks"].get(gid, [])
        header = json.dumps({"version": 2, "width": 100, "height": 26, "timestamp": int(time.time())})
        cast_lines = [header] + [json.dumps([f["t"], f["stream"], f["data"]], ensure_ascii=False) for f in frames]
        return 200, {
            "grant_id": gid,
            "admin_user": grant["admin_user"],
            "server_id": grant["server_id"],
            "purpose": grant["purpose"],
            "started_at": grant["valid_from"] or grant["created_at"],
            "ended_at": grant["expires_at"],
            "frame_count": len(frames),
            "frames": copy.deepcopy(frames),
            "asciicast": "\n".join(cast_lines),
        }

    if method == "GET" and path == "/audit/verify":
        return 200, _verify_chain(state)

    if method == "POST" and path == "/demo/tamper":
        if state["backup"] is None:
            state["backup"] = {
                "events": copy.deepcopy(state["events"]),
                "last_seq_no": state["last_seq_no"],
                "last_hash": state["last_hash"],
            }
        mode = payload.get("mode", "modify")
        seq_no = int(payload.get("seq_no", 1))
        target = next((e for e in state["events"] if e["seq_no"] == seq_no), None)
        if not target:
            return 404, {"detail": f"Запись #{seq_no} не найдена"}
        if mode == "delete":
            state["events"] = [e for e in state["events"] if e["seq_no"] != seq_no]
            return 200, {"ok": True, "tampered": True, "mode": "delete", "seq_no": seq_no, "tampered_seq_no": seq_no}
        target["command_text"] = payload.get("new_command_text", "ls -la")
        return 200, {"ok": True, "tampered": True, "mode": "modify", "seq_no": seq_no, "tampered_seq_no": seq_no}

    if method == "POST" and path == "/demo/restore":
        if state["backup"] is None:
            return 200, {"ok": False, "restored": False, "detail": "Снапшот для восстановления отсутствует"}
        count = len(state["backup"]["events"])
        state["events"] = copy.deepcopy(state["backup"]["events"])
        state["last_seq_no"] = state["backup"]["last_seq_no"]
        state["last_hash"] = state["backup"]["last_hash"]
        state["backup"] = None
        return 200, {"ok": True, "restored": True, "restored_records": count}

    return 404, {"detail": f"Неизвестный офлайн-эндпоинт: {method} {path}"}
