"""Центральный FastAPI-сервер JIT SSH-бастиона (Б1 + Б2: полный цикл JIT и аудит)."""
import socket
from contextlib import asynccontextmanager
from datetime import timedelta
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from app.ai_bridge import (
    analyze_command_event,
    evaluate_access_request,
    generate_session_report,
)
from app.ca import build_credentials_payload, ensure_ca_keys, is_ca_ready, issue_user_certificate
from app.config import (
    INTERNAL_NODE_TOKEN,
    LLM_MODE,
    SERVERS,
    SERVERS_BY_ID,
    USERS,
    USERS_BY_ID,
)
from app.db import (
    activate_grant,
    append_audit_event,
    append_session_chunks,
    count_active_grants_and_alerts,
    create_grant,
    demo_restore_audit,
    demo_tamper_audit,
    get_grant,
    get_session_recording,
    init_db,
    list_alerts,
    list_grants,
    search_events,
    update_grant_status,
    utc_now,
    verify_audit_chain,
)
from app.notifier import notify_security_alert
from app.ssh_client import execute_ssh_command


def _check_tcp_port(host: str, port: int, timeout: float = 0.2) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _verify_node_token(x_node_token: str | None) -> None:
    if x_node_token != INTERNAL_NODE_TOKEN:
        raise HTTPException(status_code=403, detail="Неверный токен узла X-Node-Token")


def _require_grant(grant_id: str) -> dict[str, Any]:
    grant = get_grant(grant_id)
    if grant is None:
        raise HTTPException(status_code=404, detail=f"Заявка {grant_id} не найдена")
    return grant


def _validate_approver(approver_user: str, grant: dict[str, Any]) -> None:
    user = USERS_BY_ID.get(approver_user)
    if user is None or user["role"] != "approver":
        raise HTTPException(
            status_code=403,
            detail="Одобрять или отклонять заявки может только пользователь с ролью approver",
        )
    if approver_user == grant["admin_user"]:
        raise HTTPException(
            status_code=403,
            detail="Нарушение правила 4 глаз: администратор не может одобрить собственный запрос",
        )


# --- Pydantic-схемы запросов ---


class AccessRequestCreate(BaseModel):
    admin_user: str
    server_id: str
    ttl_seconds: int = Field(..., ge=30, le=3600)
    purpose: str = Field(..., min_length=3, max_length=1000)


class GrantApproveBody(BaseModel):
    approver_user: str
    comment: str = ""


class GrantDenyBody(BaseModel):
    approver_user: str
    reason: str = ""


class GrantRevokeBody(BaseModel):
    actor: str
    reason: str = "Принудительный отзыв доступа"


class GrantCompleteBody(BaseModel):
    actor: str


class ExecCommandBody(BaseModel):
    command: str = Field(..., min_length=1, max_length=2000)


class DemoTamperBody(BaseModel):
    mode: str = "modify"
    seq_no: int | None = None
    new_command_text: str = "ls -la"


class InternalEventItem(BaseModel):
    grant_id: str | None = None
    admin_user: str
    server_id: str
    event_type: str
    command_text: str = ""
    details: dict[str, Any] = Field(default_factory=dict)


class InternalEventsBatch(BaseModel):
    events: list[InternalEventItem]


class SessionFrameItem(BaseModel):
    t: float = 0.0
    stream: str = "o"
    data: str = ""


class InternalSessionChunksBody(BaseModel):
    grant_id: str
    frames: list[SessionFrameItem]


@asynccontextmanager
async def lifespan(_app: FastAPI):
    ensure_ca_keys()
    init_db()
    yield


app = FastAPI(
    title="CyberKorme JIT SSH Bastion",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# --- Базовые справочники и здоровье ---


@app.get("/health")
def get_health() -> dict[str, Any]:
    verify = verify_audit_chain()
    active_grants, unread_alerts = count_active_grants_and_alerts()
    return {
        "status": "ok",
        "llm_mode": LLM_MODE,
        "ca_ready": is_ca_ready(),
        "audit_chain_valid": verify["valid"],
        "active_grants": active_grants,
        "unread_alerts": unread_alerts,
    }


@app.get("/users")
def get_users() -> list[dict[str, Any]]:
    return USERS


@app.get("/servers")
def get_servers() -> list[dict[str, Any]]:
    result = []
    for srv in SERVERS:
        item = dict(srv)
        item["online"] = _check_tcp_port(srv["host"], srv["ssh_port"])
        result.append(item)
    return result


# --- Заявки и жизненный цикл временного доступа ---


@app.post("/requests")
def create_access_request(body: AccessRequestCreate) -> dict[str, Any]:
    if body.admin_user not in USERS_BY_ID:
        raise HTTPException(
            status_code=400, detail=f"Неизвестный пользователь: {body.admin_user}"
        )
    if body.server_id not in SERVERS_BY_ID:
        raise HTTPException(
            status_code=400, detail=f"Неизвестный сервер: {body.server_id}"
        )

    risk = evaluate_access_request(
        admin_user=body.admin_user,
        server_id=body.server_id,
        purpose=body.purpose,
        ttl_seconds=body.ttl_seconds,
    )
    return create_grant(
        admin_user=body.admin_user,
        server_id=body.server_id,
        ttl_seconds=body.ttl_seconds,
        purpose=body.purpose,
        risk=risk,
    )


@app.get("/grants")
def get_grants_list(
    status: str | None = Query(default=None),
    admin_user: str | None = Query(default=None),
    server_id: str | None = Query(default=None),
) -> list[dict[str, Any]]:
    return list_grants(status=status, admin_user=admin_user, server_id=server_id)


@app.get("/grants/{grant_id}")
def get_grant_by_id(grant_id: str) -> dict[str, Any]:
    return _require_grant(grant_id)


@app.post("/grants/{grant_id}/approve")
def approve_grant(grant_id: str, body: GrantApproveBody) -> dict[str, Any]:
    grant = _require_grant(grant_id)
    _validate_approver(body.approver_user, grant)
    if grant["status"] != "pending":
        raise HTTPException(
            status_code=400,
            detail=f"Нельзя одобрить заявку в статусе '{grant['status']}'",
        )

    now = utc_now()
    expires_at = now + timedelta(seconds=int(grant["ttl_seconds"]))
    expires_unix = int(expires_at.timestamp())

    issue_user_certificate(
        grant_id=grant_id,
        admin_user=grant["admin_user"],
        server_id=grant["server_id"],
        ttl_seconds=int(grant["ttl_seconds"]),
        expires_unix=expires_unix,
    )

    return activate_grant(
        grant_id=grant_id,
        approver_user=body.approver_user,
        comment=body.comment,
        valid_from=now,
        expires_at=expires_at,
        cert_key_id=grant_id,
        cert_principal=grant["server_id"],
    )


@app.post("/grants/{grant_id}/deny")
def deny_grant(grant_id: str, body: GrantDenyBody) -> dict[str, Any]:
    grant = _require_grant(grant_id)
    _validate_approver(body.approver_user, grant)
    if grant["status"] != "pending":
        raise HTTPException(
            status_code=400,
            detail=f"Нельзя отклонить заявку в статусе '{grant['status']}'",
        )
    return update_grant_status(
        grant_id=grant_id,
        new_status="denied",
        actor=body.approver_user,
        reason=body.reason or "Отклонено одобряющим",
        event_type="grant_denied",
        set_approved_by=True,
    )


@app.get("/grants/{grant_id}/credentials")
def get_grant_credentials(grant_id: str) -> dict[str, Any]:
    grant = _require_grant(grant_id)
    if grant["status"] != "active" or grant["remaining_seconds"] <= 0:
        raise HTTPException(
            status_code=403,
            detail=f"Учётные данные недоступны: статус доступа '{grant['status']}'",
        )

    srv = SERVERS_BY_ID[grant["server_id"]]
    cred = build_credentials_payload(
        grant_id=grant_id,
        server_id=grant["server_id"],
    )
    return {
        "grant_id": grant_id,
        "server_id": grant["server_id"],
        "host": srv["host"],
        "ssh_port": srv["ssh_port"],
        "ssh_user": srv["ssh_user"],
        "expires_at": grant["expires_at"],
        "remaining_seconds": grant["remaining_seconds"],
        **cred,
    }


@app.post("/grants/{grant_id}/exec")
def exec_grant_command(grant_id: str, body: ExecCommandBody) -> dict[str, Any]:
    grant = _require_grant(grant_id)

    if grant["status"] in ("pending", "denied", "revoked", "completed"):
        append_audit_event(
            grant_id=grant_id,
            admin_user=grant["admin_user"],
            server_id=grant["server_id"],
            event_type="ssh_login_denied",
            command_text=body.command,
            details={"reason": f"grant status is {grant['status']}"},
            severity="warning",
        )
        raise HTTPException(
            status_code=403,
            detail=f"Вход отклонён: доступ находится в статусе '{grant['status']}'",
        )

    # Для active и expired выполняем реальное подключение OpenSSH с выданным сертификатом
    ssh_res = execute_ssh_command(
        grant_id=grant_id,
        server_id=grant["server_id"],
        command=body.command,
    )

    if ssh_res.auth_denied or grant["status"] == "expired":
        append_audit_event(
            grant_id=grant_id,
            admin_user=grant["admin_user"],
            server_id=grant["server_id"],
            event_type="ssh_login_denied",
            command_text=body.command,
            details={"ssh_stderr": ssh_res.stderr.strip(), "exit_code": ssh_res.exit_code},
            severity="warning",
        )
        raise HTTPException(
            status_code=403,
            detail="Вход отклонён сервером OpenSSH: срок действия временного SSH-сертификата истёк (Permission denied)",
        )

    analysis = analyze_command_event(
        purpose=grant["purpose"],
        server_id=grant["server_id"],
        event_type="command",
        command_text=body.command,
        details={"exit_code": ssh_res.exit_code},
    )
    updated_grant = get_grant(grant_id) or grant

    return {
        "grant_id": grant_id,
        "command": body.command,
        "exit_code": ssh_res.exit_code,
        "stdout": ssh_res.stdout,
        "stderr": ssh_res.stderr,
        "remaining_seconds": updated_grant["remaining_seconds"],
        "analysis": analysis,
    }


@app.post("/grants/{grant_id}/revoke")
def revoke_grant(grant_id: str, body: GrantRevokeBody) -> dict[str, Any]:
    grant = _require_grant(grant_id)
    if grant["status"] not in ("active", "pending"):
        raise HTTPException(
            status_code=400,
            detail=f"Доступ уже завершён (статус '{grant['status']}')",
        )
    updated = update_grant_status(
        grant_id=grant_id,
        new_status="revoked",
        actor=body.actor,
        reason=body.reason or "Принудительный отзыв офицером ИБ",
        event_type="grant_revoked",
    )
    notify_security_alert(
        title="Доступ принудительно отозван",
        admin_user=grant["admin_user"],
        server_id=grant["server_id"],
        grant_id=grant_id,
        severity="high",
        reason=body.reason or "Принудительный отзыв офицером ИБ",
    )
    return updated


@app.post("/grants/{grant_id}/complete")
def complete_grant(grant_id: str, body: GrantCompleteBody) -> dict[str, Any]:
    grant = _require_grant(grant_id)
    if grant["status"] != "active":
        raise HTTPException(
            status_code=400,
            detail=f"Завершить можно только активный доступ (текущий статус '{grant['status']}')",
        )
    return update_grant_status(
        grant_id=grant_id,
        new_status="completed",
        actor=body.actor,
        reason="Завершено администратором досрочно",
        event_type="grant_completed",
    )


@app.get("/grants/{grant_id}/report")
def get_grant_report(grant_id: str) -> dict[str, Any]:
    grant = _require_grant(grant_id)
    events = search_events(grant_id=grant_id, limit=500, ascending=True)
    report_md = generate_session_report(grant, events)
    return {"grant_id": grant_id, "report_markdown": report_md}


# --- Поиск по журналу, алерты, воспроизведение сессии, проверка цепочки хешей ---


@app.get("/events")
def get_events(
    admin_user: str | None = Query(default=None),
    server_id: str | None = Query(default=None),
    time_from: str | None = Query(default=None),
    time_to: str | None = Query(default=None),
    command_query: str | None = Query(default=None),
    event_type: str | None = Query(default=None),
    only_dangerous: bool = Query(default=False),
    grant_id: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
) -> list[dict[str, Any]]:
    return search_events(
        admin_user=admin_user,
        server_id=server_id,
        time_from=time_from,
        time_to=time_to,
        command_query=command_query,
        event_type=event_type,
        only_dangerous=only_dangerous,
        grant_id=grant_id,
        limit=limit,
    )


@app.get("/alerts")
def get_alerts(limit: int = Query(default=100, ge=1, le=500)) -> list[dict[str, Any]]:
    return list_alerts(limit=limit)


@app.get("/sessions/{grant_id}/recording")
def get_recording(grant_id: str) -> dict[str, Any]:
    rec = get_session_recording(grant_id)
    if rec is None:
        raise HTTPException(status_code=404, detail=f"Сессия {grant_id} не найдена")
    return rec


@app.get("/audit/verify")
def get_audit_verify() -> dict[str, Any]:
    return verify_audit_chain()


@app.post("/demo/tamper")
def post_demo_tamper(body: DemoTamperBody) -> dict[str, Any]:
    try:
        return demo_tamper_audit(
            mode=body.mode,
            seq_no=body.seq_no,
            new_command_text=body.new_command_text,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/demo/restore")
def post_demo_restore() -> dict[str, Any]:
    try:
        return demo_restore_audit()
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


# --- Внутренние эндпоинты для Linux-узлов (jit_recorder.py) ---


def _ingest_single_event(item: InternalEventItem) -> dict[str, Any]:
    grant = get_grant(item.grant_id) if item.grant_id else None
    purpose = grant["purpose"] if grant else ""

    is_dangerous = False
    severity = "info"
    alert_reason = ""

    if item.event_type in ("command", "perm_change", "priv_esc", "file_change"):
        analysis = analyze_command_event(
            purpose=purpose,
            server_id=item.server_id,
            event_type=item.event_type,
            command_text=item.command_text,
            details=item.details,
        )
        is_dangerous = bool(analysis.get("is_dangerous", False))
        severity = str(analysis.get("severity", "info"))
        alert_reason = str(analysis.get("reason", "")) if is_dangerous else ""
    elif item.event_type == "session_killed":
        severity = "warning"
        alert_reason = f"Сессия принудительно завершена ({item.details.get('reason', 'ttl')})"

    saved = append_audit_event(
        grant_id=item.grant_id,
        admin_user=item.admin_user,
        server_id=item.server_id,
        event_type=item.event_type,
        command_text=item.command_text,
        details=item.details,
        is_dangerous=is_dangerous,
        severity=severity,
        alert_reason=alert_reason,
    )
    if is_dangerous or item.event_type == "session_killed":
        notify_security_alert(
            title="Обнаружена опасная активность" if is_dangerous else "Сессия принудительно завершена",
            admin_user=item.admin_user,
            server_id=item.server_id,
            grant_id=item.grant_id,
            command_text=item.command_text,
            severity=severity,
            reason=alert_reason,
            details=item.details,
        )
    return saved


@app.post("/internal/events")
def post_internal_events(
    payload: InternalEventsBatch | InternalEventItem,
    x_node_token: str | None = Header(default=None, alias="X-Node-Token"),
) -> dict[str, Any]:
    _verify_node_token(x_node_token)
    items = payload.events if isinstance(payload, InternalEventsBatch) else [payload]
    saved = [_ingest_single_event(item) for item in items]
    return {"ingested": len(saved), "seq_nos": [e["seq_no"] for e in saved]}


@app.post("/internal/session-chunks")
def post_internal_session_chunks(
    body: InternalSessionChunksBody,
    x_node_token: str | None = Header(default=None, alias="X-Node-Token"),
) -> dict[str, Any]:
    _verify_node_token(x_node_token)
    count = append_session_chunks(
        grant_id=body.grant_id,
        frames=[f.model_dump() for f in body.frames],
    )
    return {"stored": count}


@app.get("/internal/grants/{grant_id}/check")
def check_internal_grant(
    grant_id: str,
    x_node_token: str | None = Header(default=None, alias="X-Node-Token"),
) -> dict[str, Any]:
    _verify_node_token(x_node_token)
    grant = get_grant(grant_id)
    if grant is None:
        return {"active": False, "reason": "not_found"}
    if grant["status"] == "active" and grant["remaining_seconds"] > 0:
        return {"active": True, "remaining_seconds": grant["remaining_seconds"]}
    return {"active": False, "reason": grant["status"]}
