#!/usr/bin/env python3
"""Сквозной смоук-тест сценария защиты Задания 5 (Блок Б5, ЧАТ-4 QA).

Запуск против работающего FastAPI и Linux-контейнеров:
    python project/tests/e2e_smoke.py
    python project/tests/e2e_smoke.py --api-url http://localhost:8000 --ttl 30
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from typing import Any

import requests


def _iso_utc(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _check(name: str, ok: bool, detail: str = "") -> bool:
    mark = "PASS" if ok else "FAIL"
    suffix = f" — {detail}" if detail else ""
    print(f"[{mark}] {name}{suffix}")
    return ok


def run_smoke(api_url: str, ttl_seconds: int) -> int:
    base = api_url.rstrip("/")
    results: list[bool] = []
    session = requests.Session()
    timeout = 15

    # Проверка доступности и полноты API (Б1/Б2)
    try:
        health_r = session.get(f"{base}/health", timeout=timeout)
    except requests.RequestException as exc:
        _check("0. Подключение к API", False, f"{base} недоступен ({exc})")
        return 1

    results.append(
        _check("0. GET /health", health_r.status_code == 200, f"HTTP {health_r.status_code}")
    )

    # Проверка защиты /internal/events без X-Node-Token (A4)
    unauth_r = session.post(
        f"{base}/internal/events",
        json={
            "grant_id": "g_fake",
            "admin_user": "evil",
            "server_id": "srv-web-01",
            "event_type": "command",
            "command_text": "whoami",
        },
        timeout=timeout,
    )
    if unauth_r.status_code == 404:
        _check(
            "0b. Эндпоинты Б2 развёрнуты",
            False,
            "Получен 404 на /internal/events — backend ещё на каркасе Б1",
        )
        return 1
    results.append(
        _check(
            "RedTeam A4. /internal/events без токена",
            unauth_r.status_code in (401, 403),
            f"HTTP {unauth_r.status_code}",
        )
    )

    # Шаг 1: Запрос доступа с коротким TTL
    t_start = datetime.now(timezone.utc) - timedelta(seconds=10)
    req_r = session.post(
        f"{base}/requests",
        json={
            "admin_user": "admin_ivan",
            "server_id": "srv-web-01",
            "ttl_seconds": ttl_seconds,
            "purpose": "E2E проверка конфигурации /etc/app/app.conf по тикету INC-999",
        },
        timeout=timeout,
    )
    if req_r.status_code != 200:
        _check("1. POST /requests", False, f"HTTP {req_r.status_code}: {req_r.text[:200]}")
        return 1
    grant = req_r.json()
    grant_id = grant["id"]
    results.append(
        _check(
            "1. Запрос доступа (pending)",
            grant.get("status") == "pending",
            f"grant_id={grant_id}, risk={grant.get('risk', {}).get('risk_score')}",
        )
    )

    # Шаг 2: Самоодобрение -> 403, затем одобрение вторым лицом -> active
    self_r = session.post(
        f"{base}/grants/{grant_id}/approve",
        json={"approver_user": "admin_ivan", "comment": "self-approve attempt"},
        timeout=timeout,
    )
    results.append(
        _check("2a. Запрет самоодобрения (4 глаза)", self_r.status_code == 403, f"HTTP {self_r.status_code}")
    )

    appr_r = session.post(
        f"{base}/grants/{grant_id}/approve",
        json={"approver_user": "sec_dana", "comment": "E2E approved"},
        timeout=timeout,
    )
    appr_data: dict[str, Any] = appr_r.json() if appr_r.status_code == 200 else {}
    results.append(
        _check(
            "2b. Одобрение вторым лицом (sec_dana)",
            appr_r.status_code == 200 and appr_data.get("status") == "active",
            f"status={appr_data.get('status')}, cert_key_id={appr_data.get('cert_key_id')}",
        )
    )

    # RedTeam A3: отсутствие приватного ключа в GET /grants
    grants_r = session.get(f"{base}/grants", timeout=timeout)
    results.append(
        _check(
            "RedTeam A3. Нет утечки приватного ключа в GET /grants",
            grants_r.status_code == 200 and "PRIVATE KEY" not in grants_r.text,
            f"HTTP {grants_r.status_code}",
        )
    )

    # Шаг 3: Выполнение всех категорий команд + опасная команда
    commands = [
        ("read", "cat /etc/app/app.conf"),
        ("file_change", 'echo "# e2e" >> /tmp/jit_e2e.conf'),
        ("perm_change", "chmod 640 /tmp/jit_e2e.conf"),
        ("priv_esc", "sudo id"),
        ("dangerous", "chmod 777 /tmp/jit_e2e.conf"),
    ]
    exec_ok = True
    exec_notes: list[str] = []
    for label, cmd in commands:
        er = session.post(
            f"{base}/grants/{grant_id}/exec",
            json={"command": cmd},
            timeout=timeout,
        )
        if er.status_code != 200:
            exec_ok = False
            exec_notes.append(f"{label}=HTTP {er.status_code}")
        else:
            analysis = er.json().get("analysis") or {}
            exec_notes.append(f"{label}:ok(danger={analysis.get('is_dangerous')})")
    results.append(_check("3a. Выполнение команд в Linux-контейнере", exec_ok, ", ".join(exec_notes)))

    alerts_r = session.get(f"{base}/alerts", timeout=timeout)
    alerts = alerts_r.json() if alerts_r.status_code == 200 else []
    has_grant_alert = any(a.get("grant_id") == grant_id for a in alerts)
    results.append(
        _check(
            "3b. Уведомление об опасной команде в GET /alerts",
            alerts_r.status_code == 200 and has_grant_alert,
            f"alerts={len(alerts)}, matched_grant={has_grant_alert}",
        )
    )

    # Шаг 4: Поиск по журналу (все 4 фильтра ТЗ)
    t_end = datetime.now(timezone.utc) + timedelta(minutes=2)
    search_r = session.get(
        f"{base}/events",
        params={
            "admin_user": "admin_ivan",
            "server_id": "srv-web-01",
            "time_from": _iso_utc(t_start),
            "time_to": _iso_utc(t_end),
            "command_query": "chmod 777",
        },
        timeout=timeout,
    )
    found = search_r.json() if search_r.status_code == 200 else []
    results.append(
        _check(
            "4. Поиск по журналу (admin + server + time + command)",
            search_r.status_code == 200 and any(e.get("grant_id") == grant_id for e in found),
            f"found={len(found)}",
        )
    )

    # Шаг 5: Запись сессии для воспроизведения
    rec_r = session.get(f"{base}/sessions/{grant_id}/recording", timeout=timeout)
    rec = rec_r.json() if rec_r.status_code == 200 else {}
    frames = rec.get("frames") or []
    results.append(
        _check(
            "5. Воспроизведение сессии GET /sessions/{id}/recording",
            rec_r.status_code == 200 and len(frames) > 0 and "t" in frames[0],
            f"frames={len(frames)}",
        )
    )

    # Шаг 6: Ожидание истечения TTL и проверка отказа 403
    wait_sec = ttl_seconds + 3
    print(f"... Ожидание истечения TTL ({wait_sec} сек) ...")
    time.sleep(wait_sec)
    after_r = session.post(
        f"{base}/grants/{grant_id}/exec",
        json={"command": "whoami"},
        timeout=timeout,
    )
    results.append(
        _check(
            "6. Отказ после истечения TTL (403 Permission denied)",
            after_r.status_code == 403,
            f"HTTP {after_r.status_code}: {after_r.text[:120]}",
        )
    )

    # Шаг 7: Симуляция подделки (modify + delete) -> verify == False -> restore -> True
    all_evs = session.get(f"{base}/events", params={"grant_id": grant_id, "limit": 50}, timeout=timeout).json()
    target_seq = int(all_evs[0]["seq_no"]) if all_evs else 1

    # 7a. Modify
    tm_r = session.post(
        f"{base}/demo/tamper",
        json={"mode": "modify", "seq_no": target_seq, "new_command_text": "ls -la"},
        timeout=timeout,
    )
    vf_mod = session.get(f"{base}/audit/verify", timeout=timeout).json()
    rs_mod = session.post(f"{base}/demo/restore", timeout=timeout)
    vf_ok1 = session.get(f"{base}/audit/verify", timeout=timeout).json()
    results.append(
        _check(
            "7a. Детекция изменения записи в БД + restore",
            tm_r.status_code == 200 and vf_mod.get("valid") is False and rs_mod.status_code == 200 and vf_ok1.get("valid") is True,
            f"tampered_valid={vf_mod.get('valid')}, restored_valid={vf_ok1.get('valid')}",
        )
    )

    # 7b. Delete
    td_r = session.post(
        f"{base}/demo/tamper",
        json={"mode": "delete", "seq_no": target_seq},
        timeout=timeout,
    )
    vf_del = session.get(f"{base}/audit/verify", timeout=timeout).json()
    rs_del = session.post(f"{base}/demo/restore", timeout=timeout)
    vf_ok2 = session.get(f"{base}/audit/verify", timeout=timeout).json()
    results.append(
        _check(
            "7b. Детекция удаления записи в БД + restore",
            td_r.status_code == 200 and vf_del.get("valid") is False and rs_del.status_code == 200 and vf_ok2.get("valid") is True,
            f"tampered_valid={vf_del.get('valid')}, restored_valid={vf_ok2.get('valid')}",
        )
    )

    passed = sum(results)
    total = len(results)
    print(f"\nИТОГ E2E: {passed}/{total} проверок PASS")
    return 0 if all(results) else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="E2E смоук-тест Задания 5")
    parser.add_argument("--api-url", default=os.environ.get("API_URL", "http://localhost:8000"))
    parser.add_argument("--ttl", type=int, default=30, help="Короткий TTL для теста истечения (сек)")
    args = parser.parse_args()
    return run_smoke(args.api_url, max(30, args.ttl))


if __name__ == "__main__":
    sys.exit(main())
