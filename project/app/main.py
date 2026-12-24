"""Центральный FastAPI-сервер JIT SSH-бастиона (Б1: базовый каркас, CA, аудит)."""
import socket
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.ca import ensure_ca_keys, is_ca_ready
from app.config import LLM_MODE, SERVERS, USERS
from app.db import count_active_grants_and_alerts, init_db, verify_audit_chain


def _check_tcp_port(host: str, port: int, timeout: float = 0.2) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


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


@app.get("/audit/verify")
def get_audit_verify() -> dict[str, Any]:
    return verify_audit_chain()
