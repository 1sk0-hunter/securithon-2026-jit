"""CyberKorme JIT SSH Bastion — панель управления (Streamlit, Задание 5).

Работает против FastAPI backend (`API_URL`, по умолчанию `http://localhost:8000`)
строго по `just_in_case/02_Архитектура/Контракты API.md`.
В сайдбаре предусмотрен тумблер «Демо-офлайн режим (без сервера)».
"""

from __future__ import annotations

import html
import os
import sys
import time
from pathlib import Path
from typing import Any

import pandas as pd
import requests
import streamlit as st

_UI_DIR = Path(__file__).resolve().parent
if str(_UI_DIR) not in sys.path:
    sys.path.insert(0, str(_UI_DIR))

from mock_api import DEFAULT_SERVERS, DEFAULT_USERS, mock_request
from theme import (
    CSS_STYLES,
    render_alert_card,
    render_frames_terminal,
    render_hash_chain_ribbon,
    render_hero_header,
    render_lifecycle_stepper,
    render_risk_meter,
    render_section_head,
    render_server_card,
    render_severity_badge,
    render_stat_strip,
    render_status_badge,
    render_terminal_window,
    render_ttl_meter,
)

API_URL = os.environ.get("API_URL", "http://localhost:8000").rstrip("/")
REQUEST_TIMEOUT = 10

EVENT_TYPES = [
    "все",
    "command",
    "process_exec",
    "file_change",
    "perm_change",
    "priv_esc",
    "dangerous_alert",
    "session_start",
    "session_end",
    "session_killed",
    "ssh_login_denied",
    "grant_requested",
    "grant_approved",
    "grant_denied",
    "grant_expired",
    "grant_revoked",
    "grant_completed",
]

PURPOSE_PRESETS = [
    (
        "Конфиг (INC-204)",
        "Проверка конфигурации /etc/app/app.conf и статуса веб-службы по тикету INC-204",
    ),
    (
        "Правка /tmp (INC-205)",
        "Диагностика сервиса, изменение файла /tmp/jit_demo.conf и проверка прав (INC-205)",
    ),
    (
        "Бэкапы БД (TASK-301)",
        "Проверка актуального дампа в /opt/backups по задаче TASK-301",
    ),
    (
        "Расплывчатая цель",
        "посмотреть сервер",
    ),
]

COMMAND_PRESETS = [
    ("Чтение конфига", "cat /etc/app/app.conf && uname -a"),
    ("Изменение файла", 'echo "# tuned" >> /tmp/jit_demo.conf && cat /tmp/jit_demo.conf'),
    ("Смена прав (640)", "chmod 640 /tmp/jit_demo.conf && ls -l /tmp/jit_demo.conf"),
    ("Привилегии (sudo)", "sudo id && sudo ls /root"),
    ("Опасный chmod 777", "chmod 777 /etc/app/app.conf"),
    ("Чтение /etc/shadow", "cat /etc/shadow"),
]


# ---------------------------------------------------------------------------
# Единый клиент API (реальный FastAPI или локальный mock)
# ---------------------------------------------------------------------------

def api_call(
    method: str,
    path: str,
    *,
    offline: bool,
    params: dict[str, Any] | None = None,
    json_body: dict[str, Any] | None = None,
) -> tuple[int, Any]:
    if offline:
        return mock_request(method, path, params=params, payload=json_body)

    url = f"{API_URL}{path}"
    try:
        resp = requests.request(
            method,
            url,
            params=params,
            json=json_body,
            timeout=REQUEST_TIMEOUT,
        )
        try:
            data = resp.json()
        except ValueError:
            data = {"detail": resp.text or f"HTTP {resp.status_code}"}
        return resp.status_code, data
    except requests.RequestException as exc:
        return 0, {"detail": f"Сервер API недоступен ({API_URL}): {exc}"}


def _show_error(status_code: int, data: Any) -> None:
    detail = data.get("detail") if isinstance(data, dict) else str(data)
    st.markdown(
        '<div class="jit-banner-bad">'
        f"<strong>Ошибка HTTP {status_code}:</strong> {html.escape(str(detail))}"
        "</div>",
        unsafe_allow_html=True,
    )


def _short_hash(value: str | None, n: int = 10) -> str:
    text = str(value or "")
    return f"{text[:n]}…" if len(text) > n else text


def _sort_grants_active_first(grants: list[dict[str, Any]]) -> list[dict[str, Any]]:
    order = {"active": 0, "pending": 1, "expired": 2, "revoked": 3, "completed": 4, "denied": 5}
    return sorted(
        grants,
        key=lambda g: (order.get(str(g.get("status", "")), 9), str(g.get("created_at", ""))),
    )


def _grant_label_plain(g: dict[str, Any]) -> str:
    st_map = {
        "active": f"АКТИВЕН {g.get('remaining_seconds', 0)}с",
        "pending": "ОЖИДАЕТ",
        "expired": "ИСТЁК",
        "revoked": "ОТОЗВАН",
        "completed": "ЗАВЕРШЁН",
        "denied": "ОТКЛОНЁН",
    }
    tag = st_map.get(g.get("status", ""), g.get("status", ""))
    return f"{g['id']} · {g['admin_user']}@{g['server_id']} · {tag}"


def _exec_command(offline: bool, grant: dict[str, Any], command: str) -> None:
    ec, ed = api_call(
        "POST",
        f"/grants/{grant['id']}/exec",
        offline=offline,
        json_body={"command": command},
    )
    st.session_state["console_last_result"] = {
        "code": ec,
        "data": ed,
        "command": command,
        "grant_id": grant["id"],
        "admin_user": grant["admin_user"],
        "server_id": grant["server_id"],
    }
    # Перезапускаем цикл рендера, чтобы верхняя шапка и счётчик алертов обновились сразу
    st.rerun()


# ---------------------------------------------------------------------------
# Вкладка 1: Запрос доступа (2 колонки: форма + живой статус серверов/заявок)
# ---------------------------------------------------------------------------

def render_tab_request(
    offline: bool,
    users: list[dict[str, Any]],
    servers: list[dict[str, Any]],
) -> None:
    left, right = st.columns([1.25, 1.0], gap="large")

    admins = [u for u in users if u.get("role") == "admin"] or DEFAULT_USERS[:2]
    admin_labels = {u["id"]: f"{u['name']}" for u in admins}
    server_labels = {
        s["id"]: f"{s['id']} ({'online' if s.get('online') else 'offline'})"
        for s in servers
    }

    with left:
        st.markdown(
            render_section_head(
                "Новый запрос временного доступа",
                "Постоянных ключей и паролей на серверах нет",
            ),
            unsafe_allow_html=True,
        )
        with st.container(border=True):
            c1, c2 = st.columns(2)
            admin_user = c1.selectbox(
                "Администратор",
                options=list(admin_labels.keys()),
                format_func=lambda k: admin_labels[k],
                key="req_admin_user",
            )
            server_id = c2.selectbox(
                "Целевой Linux-сервер",
                options=list(server_labels.keys()),
                format_func=lambda k: server_labels[k],
                key="req_server_id",
            )

            ttl_choice = st.radio(
                "Срок действия сертификата (TTL)",
                options=["60 сек (демо)", "120 сек", "300 сек", "Свой ввод"],
                horizontal=True,
                key="req_ttl_choice",
            )
            if ttl_choice.startswith("60"):
                ttl_seconds = 60
            elif ttl_choice.startswith("120"):
                ttl_seconds = 120
            elif ttl_choice.startswith("300"):
                ttl_seconds = 300
            else:
                ttl_seconds = int(
                    st.number_input(
                        "Срок доступа (20–3600 сек)",
                        min_value=20,
                        max_value=3600,
                        value=90,
                        step=10,
                    )
                )

            st.caption("Быстрые шаблоны цели:")
            p_cols = st.columns(2)
            for idx, (label, text) in enumerate(PURPOSE_PRESETS):
                if p_cols[idx % 2].button(label, key=f"purpose_preset_{idx}", width="stretch"):
                    st.session_state["req_purpose_text"] = text
                    st.rerun()

            purpose = st.text_area(
                "Цель доступа (проверяется правилами и ИИ)",
                value=st.session_state.get("req_purpose_text", PURPOSE_PRESETS[0][1]),
                key="req_purpose_text",
                height=86,
                placeholder="Укажите тикет и конкретные действия…",
            )

            if st.button("Отправить запрос на одобрение", type="primary", width="stretch"):
                code, data = api_call(
                    "POST",
                    "/requests",
                    offline=offline,
                    json_body={
                        "admin_user": admin_user,
                        "server_id": server_id,
                        "ttl_seconds": ttl_seconds,
                        "purpose": purpose,
                    },
                )
                if code == 200:
                    st.session_state["flash_req"] = (
                        f"Заявка {data['id']} создана и отправлена второму лицу на проверку."
                    )
                    st.rerun()
                else:
                    _show_error(code, data)

        if st.session_state.get("flash_req"):
            st.success(st.session_state.pop("flash_req"))

    with right:
        st.markdown(
            render_section_head("Защищаемые Linux-серверы", "AuthorizedPrincipals изолирует каждый узел"),
            unsafe_allow_html=True,
        )
        for srv in servers:
            st.markdown(render_server_card(srv), unsafe_allow_html=True)

        st.markdown(
            render_section_head("Мои заявки и сертификаты", f"Учётная запись: {admin_user}"),
            unsafe_allow_html=True,
        )
        code, grants = api_call("GET", "/grants", offline=offline, params={"admin_user": admin_user})
        if code != 200 or not isinstance(grants, list):
            _show_error(code, grants)
            return
        if not grants:
            st.markdown(
                '<div class="jit-empty">Заявок пока нет. Создайте запрос слева, чтобы запустить процесс 4 глаз.</div>',
                unsafe_allow_html=True,
            )
            return

        for g in _sort_grants_active_first(grants):
            risk = g.get("risk") or {}
            with st.container(border=True):
                top_l, top_r = st.columns([1.6, 1.0])
                top_l.markdown(
                    f"<span class='jit-mono' style='font-weight:600'>{html.escape(g['id'])}</span> → "
                    f"<span class='jit-mono'>{html.escape(g['server_id'])}</span> · "
                    f"<span style='color:#8FA0B5'>{g['ttl_seconds']} с</span>",
                    unsafe_allow_html=True,
                )
                top_r.markdown(
                    f"<div style='text-align:right'>{render_status_badge(g['status'], g.get('remaining_seconds', 0))}</div>",
                    unsafe_allow_html=True,
                )
                st.caption(g.get("purpose", ""))
                st.markdown(render_risk_meter(risk), unsafe_allow_html=True)

                if g["status"] == "active":
                    st.markdown(
                        render_ttl_meter(g.get("remaining_seconds", 0), g.get("ttl_seconds", 60)),
                        unsafe_allow_html=True,
                    )
                    b1, b2 = st.columns(2)
                    if b1.button("Показать сертификат", key=f"cert_{g['id']}", width="stretch"):
                        st.session_state[f"cred_open_{g['id']}"] = not st.session_state.get(
                            f"cred_open_{g['id']}", False
                        )
                    if b2.button("Завершить доступ", key=f"done_{g['id']}", width="stretch"):
                        cc, cd = api_call(
                            "POST",
                            f"/grants/{g['id']}/complete",
                            offline=offline,
                            json_body={"actor": admin_user},
                        )
                        if cc == 200:
                            st.rerun()
                        else:
                            _show_error(cc, cd)

                    if st.session_state.get(f"cred_open_{g['id']}", False):
                        cr_code, cred = api_call("GET", f"/grants/{g['id']}/credentials", offline=offline)
                        if cr_code == 200 and isinstance(cred, dict):
                            st.caption("Метаданные OpenSSH-сертификата:")
                            st.code(cred.get("cert_details", ""), language="text")
                            st.caption("Команда входа в Windows PowerShell:")
                            st.code(cred.get("ssh_command", ""), language="powershell")
                        else:
                            _show_error(cr_code, cred)
                elif g.get("approved_by"):
                    st.caption(f"Одобрил: {g['approved_by']} · Причина закрытия: {g.get('closed_reason') or '—'}")


# ---------------------------------------------------------------------------
# Вкладка 2: Одобрение (4 глаза) и уведомления ИБ
# ---------------------------------------------------------------------------

def render_tab_approval(
    offline: bool,
    users: list[dict[str, Any]],
    all_grants: list[dict[str, Any]],
) -> None:
    approvers = [u for u in users if u.get("role") == "approver"] or DEFAULT_USERS[2:]
    user_labels = {u["id"]: u["name"] for u in approvers}

    hdr_l, hdr_r = st.columns([1.4, 1.0])
    with hdr_l:
        st.markdown(
            render_section_head("Контроль второго лица и центр алертов", "Одобрение, отзыв и опасные команды"),
            unsafe_allow_html=True,
        )
    with hdr_r:
        approver_user = st.selectbox(
            "Одобряющее лицо (4 глаза)",
            options=list(user_labels.keys()),
            format_func=lambda k: user_labels[k],
            key="appr_user",
        )

    pending = [g for g in all_grants if g.get("status") == "pending"]
    active = [g for g in all_grants if g.get("status") == "active"]

    left, right = st.columns([1.2, 1.0], gap="large")

    with left:
        st.markdown(render_section_head(f"Заявки на одобрение ({len(pending)})"), unsafe_allow_html=True)
        if not pending:
            st.markdown(
                '<div class="jit-empty">Ожидающих заявок нет. Новые запросы из вкладки «Запрос доступа» появятся здесь.</div>',
                unsafe_allow_html=True,
            )
        for g in pending:
            risk = g.get("risk") or {}
            rec = str(risk.get("recommendation", "review"))
            with st.container(border=True):
                h1, h2 = st.columns([1.6, 1.0])
                h1.markdown(
                    f"<span class='jit-mono' style='font-weight:700'>{html.escape(g['id'])}</span> · "
                    f"<span class='jit-mono'>{html.escape(g['admin_user'])} → {html.escape(g['server_id'])}</span> · "
                    f"{g['ttl_seconds']} с",
                    unsafe_allow_html=True,
                )
                rec_cls = "jit-b-ok" if rec == "approve" else ("jit-b-crit" if rec == "deny" else "jit-b-warn")
                h2.markdown(
                    f"<div style='text-align:right'><span class='jit-badge {rec_cls}'>{html.escape(rec)}</span></div>",
                    unsafe_allow_html=True,
                )
                st.write(g.get("purpose", ""))
                st.markdown(render_risk_meter(risk), unsafe_allow_html=True)
                reasons = risk.get("reasons") or []
                if reasons:
                    st.caption("Факторы риска: " + " · ".join(str(r) for r in reasons))

                comment = st.text_input(
                    "Комментарий решения",
                    value=f"Одобрено на {g['ttl_seconds']} сек под заявленную цель",
                    key=f"appr_comment_{g['id']}",
                )
                b1, b2, b3 = st.columns([1.05, 0.95, 1.0])
                if b1.button("Одобрить", key=f"appr_{g['id']}", type="primary", width="stretch"):
                    ac, ad = api_call(
                        "POST",
                        f"/grants/{g['id']}/approve",
                        offline=offline,
                        json_body={"approver_user": approver_user, "comment": comment},
                    )
                    if ac == 200:
                        st.session_state["flash_appr"] = f"Выпущен временный SSH-сертификат для {g['id']}."
                        st.session_state["console_grant_id"] = g["id"]
                        st.rerun()
                    else:
                        _show_error(ac, ad)
                if b2.button("Отклонить", key=f"deny_{g['id']}", width="stretch"):
                    dc, dd = api_call(
                        "POST",
                        f"/grants/{g['id']}/deny",
                        offline=offline,
                        json_body={"approver_user": approver_user, "reason": comment or "Отклонено ИБ"},
                    )
                    if dc == 200:
                        st.rerun()
                    else:
                        _show_error(dc, dd)
                if b3.button("Тест 403", key=f"self_{g['id']}", width="stretch"):
                    sc, sd = api_call(
                        "POST",
                        f"/grants/{g['id']}/approve",
                        offline=offline,
                        json_body={"approver_user": g["admin_user"], "comment": "Попытка самоодобрения"},
                    )
                    if sc == 403:
                        st.session_state["flash_403"] = (
                            f"HTTP 403 — самоодобрение {g['admin_user']} заблокировано: {sd.get('detail', '')}"
                        )
                    else:
                        st.warning(f"Неожиданный ответ HTTP {sc}: {sd}")

        if st.session_state.get("flash_appr"):
            st.success(st.session_state.pop("flash_appr"))
        if st.session_state.get("flash_403"):
            st.markdown(
                '<div class="jit-banner-bad">'
                f"<strong>Проверка правила 4 глаз пройдена:</strong> {html.escape(st.session_state.pop('flash_403'))}"
                "</div>",
                unsafe_allow_html=True,
            )

        st.markdown(render_section_head(f"Активные сессии ({len(active)})", "Экстренный отзыв (Kill Switch)"), unsafe_allow_html=True)
        if not active:
            st.markdown('<div class="jit-empty">Активных SSH-сессий сейчас нет.</div>', unsafe_allow_html=True)
        for g in active:
            with st.container(border=True):
                c1, c2 = st.columns([1.45, 1.0])
                c1.markdown(
                    f"<span class='jit-mono' style='font-weight:700'>{html.escape(g['id'])}</span> · "
                    f"<span class='jit-mono'>{html.escape(g['admin_user'])}@{html.escape(g['server_id'])}</span>",
                    unsafe_allow_html=True,
                )
                c1.caption(f"Одобрил: {g.get('approved_by')} · Истекает: {g.get('expires_at')}")
                if c2.button("Отозвать", key=f"rev_{g['id']}", width="stretch"):
                    rc, rd = api_call(
                        "POST",
                        f"/grants/{g['id']}/revoke",
                        offline=offline,
                        json_body={"actor": approver_user, "reason": "Экстренный отзыв офицером ИБ"},
                    )
                    if rc == 200:
                        st.rerun()
                    else:
                        _show_error(rc, rd)
                st.markdown(
                    render_ttl_meter(g.get("remaining_seconds", 0), g.get("ttl_seconds", 60)),
                    unsafe_allow_html=True,
                )

    with right:
        al_code, alerts = api_call("GET", "/alerts", offline=offline)
        cnt = len(alerts) if (al_code == 200 and isinstance(alerts, list)) else 0
        st.markdown(
            render_section_head(f"Уведомления об угрозах ({cnt})", "Опасные команды, отзывы, отказы"),
            unsafe_allow_html=True,
        )
        if al_code != 200 or not isinstance(alerts, list):
            _show_error(al_code, alerts)
        elif not alerts:
            st.markdown(
                '<div class="jit-empty">Опасных команд и нарушений цели пока не зафиксировано.</div>',
                unsafe_allow_html=True,
            )
        else:
            for ev in alerts[:12]:
                st.markdown(render_alert_card(ev), unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# Вкладка 3: Веб-консоль SSH
# ---------------------------------------------------------------------------

def render_tab_console(offline: bool, all_grants: list[dict[str, Any]]) -> None:
    st.markdown(
        render_section_head(
            "Веб-консоль SSH (выполнение по временному сертификату)",
            "Активные гранты сортируются первыми; истёкшие нужны для показа отказа 403",
        ),
        unsafe_allow_html=True,
    )
    usable = _sort_grants_active_first(
        [g for g in all_grants if g.get("status") in ("active", "expired", "revoked", "completed")]
    )
    if not usable:
        st.markdown(
            '<div class="jit-empty">Сначала создайте и одобрите заявку во вкладках «Запрос доступа» и «Одобрение и алерты».</div>',
            unsafe_allow_html=True,
        )
        return

    labels = {g["id"]: _grant_label_plain(g) for g in usable}
    if st.session_state.get("console_grant_id") not in labels:
        st.session_state["console_grant_id"] = usable[0]["id"]
    top_l, top_r = st.columns([1.45, 1.0])
    selected_gid = top_l.selectbox(
        "Сессия / сертификат",
        options=list(labels.keys()),
        format_func=lambda k: labels[k],
        key="console_grant_id",
    )
    selected_grant = next(g for g in usable if g["id"] == selected_gid)
    with top_r:
        st.markdown(
            f"<div style='padding-top:24px'>{render_status_badge(selected_grant['status'], selected_grant.get('remaining_seconds', 0))}</div>",
            unsafe_allow_html=True,
        )
        if selected_grant["status"] == "active":
            st.markdown(
                render_ttl_meter(selected_grant.get("remaining_seconds", 0), selected_grant.get("ttl_seconds", 60)),
                unsafe_allow_html=True,
            )

    st.caption(f"Заявленная цель: {selected_grant.get('purpose', '')}")

    st.markdown("**Пресеты для демонстрации (выполняются в 1 клик):**")
    p_cols = st.columns(3)
    for idx, (label, cmd) in enumerate(COMMAND_PRESETS):
        if p_cols[idx % 3].button(label, key=f"cmd_preset_{idx}", width="stretch"):
            st.session_state["console_cmd_input"] = cmd
            _exec_command(offline, selected_grant, cmd)

    in_l, in_r = st.columns([3.4, 1.0])
    cmd_input = in_l.text_input(
        "Произвольная команда Linux",
        value=st.session_state.get("console_cmd_input", COMMAND_PRESETS[0][1]),
        key="console_cmd_input",
        label_visibility="collapsed",
        placeholder="Введите Linux-команду…",
    )
    if in_r.button("Выполнить команду", type="primary", width="stretch"):
        _exec_command(offline, selected_grant, cmd_input)

    last = st.session_state.get("console_last_result")
    term_title = (
        f"{selected_grant['admin_user']}@{selected_grant['server_id']} · "
        f"cert={selected_grant['id']} · force-command=jit_recorder.py"
    )
    if not last:
        st.markdown(render_terminal_window(term_title, [], badge="готов"), unsafe_allow_html=True)
        return

    res_code = last["code"]
    res_data = last["data"]
    if res_code == 200 and isinstance(res_data, dict):
        lines_html = [
            f'<span class="jit-term-line-in">{html.escape(last["admin_user"])}@{html.escape(last["server_id"])}$ {html.escape(last["command"])}</span>'
        ]
        stdout = str(res_data.get("stdout", "")).rstrip("\n")
        if stdout:
            lines_html.append(html.escape(stdout))
        stderr = str(res_data.get("stderr", "")).rstrip("\n")
        if stderr:
            lines_html.append(f'<span class="jit-term-line-err">[stderr] {html.escape(stderr)}</span>')
        lines_html.append(
            f'<span class="jit-term-line-sys">[exit_code={res_data.get("exit_code", 0)} · осталось TTL: {res_data.get("remaining_seconds", 0)} с]</span>'
        )
        st.markdown(
            render_terminal_window(
                term_title,
                lines_html,
                badge=f"exit {res_data.get('exit_code', 0)}",
            ),
            unsafe_allow_html=True,
        )

        analysis = res_data.get("analysis") or {}
        is_bad = bool(analysis.get("is_dangerous"))
        cls = "jit-banner-bad" if is_bad else "jit-banner-ok"
        match_lbl = "соответствует цели" if analysis.get("matches_purpose", True) else "ВЫХОД ЗА ПРЕДЕЛЫ ЦЕЛИ"
        revoke_note = (
            "<br><span style='color:#F5D782'>Рекомендация: немедленно отозвать сессию во вкладке «Одобрение и алерты».</span>"
            if analysis.get("recommend_revoke")
            else ""
        )
        st.markdown(
            f'<div class="{cls}">'
            f'{render_severity_badge(analysis.get("severity", "info"))} '
            f'<span class="jit-mono" style="margin-left:6px;font-size:0.82rem">{html.escape(str(analysis.get("category", "normal")))}</span> · '
            f'<strong>{html.escape(match_lbl)}</strong> · '
            f'<span style="opacity:0.82;font-size:0.82rem">источник: {html.escape(str(analysis.get("source", "mock")))}</span>'
            f'<br>{html.escape(str(analysis.get("reason", "")))}'
            f'{revoke_note}'
            '</div>',
            unsafe_allow_html=True,
        )
    else:
        detail = res_data.get("detail") if isinstance(res_data, dict) else str(res_data)
        lines_html = [
            f'<span class="jit-term-line-in">$ {html.escape(last["command"])}</span>',
            f'<span class="jit-term-line-err">Permission denied (HTTP {res_code}): {html.escape(str(detail))}</span>',
        ]
        st.markdown(
            render_terminal_window(term_title, lines_html, badge=f"HTTP {res_code}"),
            unsafe_allow_html=True,
        )
        st.markdown(
            '<div class="jit-banner-bad">'
            f"<strong>Отказ доступа (HTTP {res_code}):</strong> {html.escape(str(detail))}"
            "</div>",
            unsafe_allow_html=True,
        )


# ---------------------------------------------------------------------------
# Вкладка 4: Журнал, визуальная цепочка SHA-256, поиск, плеер сессии
# ---------------------------------------------------------------------------

def render_tab_audit(offline: bool, all_grants: list[dict[str, Any]]) -> None:
    # --- Блок А: Целостность SHA-256 + визуальная лента блоков ---
    st.markdown(
        render_section_head(
            "Целостность централизованного журнала (цепочка SHA-256)",
            "Изменение любого поля или удаление любой строки мгновенно разрывает связь блоков",
        ),
        unsafe_allow_html=True,
    )

    v_code, v_data = api_call("GET", "/audit/verify", offline=offline)
    all_ev_code, all_events = api_call("GET", "/events", offline=offline, params={"limit": 200})
    events_asc = (
        sorted(all_events, key=lambda e: int(e.get("seq_no", 0)))
        if (all_ev_code == 200 and isinstance(all_events, list))
        else []
    )

    b_col, btn_col = st.columns([3.4, 1.0])
    if btn_col.button("Проверить цепочку", type="primary", width="stretch"):
        st.rerun()

    if v_code == 200 and isinstance(v_data, dict):
        if v_data.get("valid"):
            b_col.markdown(
                '<div class="jit-banner-ok">'
                f"<strong>Цепочка SHA-256 цела</strong> · проверено записей: "
                f"<span class='jit-mono'>{v_data.get('total_records', 0)}</span> · "
                f"last_hash: <code>{html.escape(_short_hash(v_data.get('last_hash'), 16))}</code>"
                "</div>",
                unsafe_allow_html=True,
            )
        else:
            errs = v_data.get("errors") or []
            err_lines = "<br>".join(
                f"• <strong>seq #{html.escape(str(e.get('seq_no')))}</strong> "
                f"<code>{html.escape(str(e.get('error_type')))}</code>: "
                f"{html.escape(str(e.get('message')))} "
                f"(expected <code>{html.escape(_short_hash(e.get('expected_hash'), 10))}</code>, "
                f"actual <code>{html.escape(_short_hash(e.get('actual_hash'), 10))}</code>)"
                for e in errs
            )
            b_col.markdown(
                '<div class="jit-banner-bad">'
                "<strong>Обнаружено несанкционированное изменение или удаление записи в журнале!</strong>"
                f"<br><span style='font-size:0.86rem'>{err_lines}</span>"
                "</div>",
                unsafe_allow_html=True,
            )
        st.markdown(render_hash_chain_ribbon(events_asc, v_data), unsafe_allow_html=True)
    else:
        _show_error(v_code, v_data)

    seq_options = [int(e["seq_no"]) for e in events_asc] or [1]
    with st.expander("Демо для жюри: подделать или удалить запись в БД журнала"):
        t1, t2, t3 = st.columns([1.1, 0.9, 1.8])
        tamper_mode = t1.radio("Режим подделки", options=["modify", "delete"], horizontal=True)
        tamper_seq = t2.selectbox("Запись seq_no", options=seq_options, key="tamper_seq_no")
        tamper_cmd = t3.text_input(
            "Подменённая команда (для modify)",
            value="ls -la",
            key="tamper_new_cmd",
        )
        tb1, tb2 = st.columns(2)
        if tb1.button("Подделать или удалить запись", width="stretch"):
            tc, td = api_call(
                "POST",
                "/demo/tamper",
                offline=offline,
                json_body={"mode": tamper_mode, "seq_no": int(tamper_seq), "new_command_text": tamper_cmd},
            )
            if tc == 200:
                st.rerun()
            else:
                _show_error(tc, td)
        if tb2.button("Восстановить журнал из бэкапа", width="stretch"):
            rc, rd = api_call("POST", "/demo/restore", offline=offline)
            if rc == 200:
                st.rerun()
            else:
                _show_error(rc, rd)

    st.divider()

    # --- Блок Б: Поиск по журналу (все 4 обязательных фильтра ТЗ) ---
    st.markdown(
        render_section_head(
            "Поиск по журналу аудита",
            "Фильтры по администратору, серверу, времени и команде (комбинируются через AND)",
        ),
        unsafe_allow_html=True,
    )
    f1, f2, f3, f4 = st.columns(4)
    f_admin = f1.text_input("Администратор", value="", placeholder="admin_ivan…", key="flt_admin")
    f_server = f2.selectbox("Сервер", options=["все", "srv-web-01", "srv-db-01"], key="flt_server")
    f_cmd = f3.text_input("Команда / текст", value="", placeholder="chmod…", key="flt_cmd")
    f_type = f4.selectbox("Тип события", options=EVENT_TYPES, key="flt_type")

    ft1, ft2, ft3 = st.columns([1.35, 1.35, 0.9])
    f_from = ft1.text_input("Время от (ISO-8601)", value="", placeholder="2026-12-24T00:00:00Z…", key="flt_from")
    f_to = ft2.text_input("Время до (ISO-8601)", value="", placeholder="2026-12-24T23:59:59Z…", key="flt_to")
    f_danger = ft3.checkbox("Только опасные", value=False, key="flt_danger")

    params: dict[str, Any] = {"limit": 200}
    if f_admin.strip():
        params["admin_user"] = f_admin.strip()
    if f_server != "все":
        params["server_id"] = f_server
    if f_cmd.strip():
        params["command_query"] = f_cmd.strip()
    if f_type != "все":
        params["event_type"] = f_type
    if f_from.strip():
        params["time_from"] = f_from.strip()
    if f_to.strip():
        params["time_to"] = f_to.strip()
    if f_danger:
        params["only_dangerous"] = "true"

    ev_code, events = api_call("GET", "/events", offline=offline, params=params)
    if ev_code == 200 and isinstance(events, list):
        danger_cnt = sum(1 for e in events if e.get("is_dangerous"))
        priv_cnt = sum(1 for e in events if e.get("event_type") == "priv_esc")
        file_cnt = sum(1 for e in events if e.get("event_type") in ("file_change", "perm_change"))
        st.markdown(
            render_stat_strip(
                [
                    (str(len(events)), "Найдено событий", None),
                    (str(danger_cnt), "Опасных / алертов", "#F85149" if danger_cnt else "#3FB950"),
                    (str(file_cnt), "Файлы и права", None),
                    (str(priv_cnt), "Повышение привилегий", "#E3B341" if priv_cnt else None),
                ]
            ),
            unsafe_allow_html=True,
        )
        if events:
            rows = [
                {
                    "seq": e.get("seq_no"),
                    "ts": e.get("ts"),
                    "grant": e.get("grant_id") or "—",
                    "admin": e.get("admin_user"),
                    "server": e.get("server_id"),
                    "type": e.get("event_type"),
                    "command": e.get("command_text") or "",
                    "risk": str(e.get("severity", "info")).upper() if e.get("is_dangerous") else "info",
                    "alert": e.get("alert_reason") or "",
                    "prev_hash": _short_hash(e.get("prev_hash"), 10),
                    "entry_hash": _short_hash(e.get("entry_hash"), 10),
                }
                for e in events
            ]
            df = pd.DataFrame(rows)

            def _highlight_row(row: pd.Series) -> list[str]:
                if str(row["risk"]) != "info":
                    return ["background-color: #3D1B1E; color: #FFD7D5"] * len(row)
                return [""] * len(row)

            st.dataframe(df.style.apply(_highlight_row, axis=1), width="stretch", hide_index=True)

            with st.expander("Полный JSON и SHA-256 хеши выбранной записи"):
                ev_map = {int(e["seq_no"]): e for e in events}
                pick_seq = st.selectbox("Выберите seq_no", options=list(ev_map.keys()), key="inspect_ev_seq")
                st.json(ev_map[pick_seq])
        else:
            st.markdown('<div class="jit-empty">По заданным фильтрам событий не найдено.</div>', unsafe_allow_html=True)
    else:
        _show_error(ev_code, events)

    st.divider()

    # --- Блок В: Воспроизведение записи сессии и отчёт ---
    st.markdown(
        render_section_head(
            "Воспроизведение записи сессии и отчёт аудита",
            "Формат asciicast v2 с посекундными таймкодами",
        ),
        unsafe_allow_html=True,
    )
    if not all_grants:
        st.markdown('<div class="jit-empty">Записанных сессий пока нет.</div>', unsafe_allow_html=True)
        return

    sess_labels = {g["id"]: _grant_label_plain(g) for g in _sort_grants_active_first(all_grants)}
    pick_gid = st.selectbox(
        "Сессия для воспроизведения",
        options=list(sess_labels.keys()),
        format_func=lambda k: sess_labels[k],
        key="player_grant_id",
    )

    rec_code, rec = api_call("GET", f"/sessions/{pick_gid}/recording", offline=offline)
    if rec_code != 200 or not isinstance(rec, dict):
        _show_error(rec_code, rec)
        return

    frames = rec.get("frames") or []
    st.caption(
        f"Администратор: {rec.get('admin_user')} · Сервер: {rec.get('server_id')} · "
        f"Кадров: {len(frames)} · Цель: {rec.get('purpose', '')}"
    )

    player_title = f"replay://{rec.get('admin_user')}@{rec.get('server_id')} · grant={pick_gid}"
    if frames:
        c_play, c_dl, c_rep = st.columns([1.2, 1.1, 1.35])
        play_clicked = c_play.button("Воспроизвести сессию", type="primary", width="stretch")
        c_dl.download_button(
            "Скачать .cast",
            data=rec.get("asciicast", ""),
            file_name=f"{pick_gid}.cast",
            mime="text/plain",
            width="stretch",
        )
        report_clicked = c_rep.button("Сформировать отчёт аудита", width="stretch")

        max_idx = (
            st.slider(
                "Позиция воспроизведения (кадр)",
                min_value=1,
                max_value=len(frames),
                value=len(frames),
                key=f"slider_{pick_gid}",
            )
            if len(frames) > 1
            else 1
        )

        player_slot = st.empty()
        if play_clicked:
            delay = 0.35 if len(frames) <= 15 else 0.12
            for i in range(1, len(frames) + 1):
                player_slot.markdown(
                    render_frames_terminal(player_title, frames, i),
                    unsafe_allow_html=True,
                )
                time.sleep(delay)
        else:
            player_slot.markdown(
                render_frames_terminal(player_title, frames, max_idx),
                unsafe_allow_html=True,
            )

        if report_clicked:
            rp_code, rp_data = api_call("GET", f"/grants/{pick_gid}/report", offline=offline)
            if rp_code == 200 and isinstance(rp_data, dict):
                st.session_state[f"report_md_{pick_gid}"] = rp_data.get("report_markdown", "")
            else:
                _show_error(rp_code, rp_data)
    else:
        st.markdown(
            render_terminal_window(player_title, ['<span class="jit-term-line-sys">Кадры для этой сессии ещё не записаны.</span>']),
            unsafe_allow_html=True,
        )
        if st.button("Сформировать отчёт аудита", key=f"rep_empty_{pick_gid}"):
            rp_code, rp_data = api_call("GET", f"/grants/{pick_gid}/report", offline=offline)
            if rp_code == 200 and isinstance(rp_data, dict):
                st.session_state[f"report_md_{pick_gid}"] = rp_data.get("report_markdown", "")
            else:
                _show_error(rp_code, rp_data)

    saved_md = st.session_state.get(f"report_md_{pick_gid}")
    if saved_md:
        with st.container(border=True):
            st.markdown(saved_md)
            st.download_button(
                "Скачать отчёт (.md)",
                data=saved_md,
                file_name=f"audit_report_{pick_gid}.md",
                mime="text/markdown",
            )


# ---------------------------------------------------------------------------
# Точка входа
# ---------------------------------------------------------------------------

def _enable_offline() -> None:
    st.session_state["offline_mode_toggle"] = True


def main() -> None:
    st.set_page_config(
        page_title="CyberKorme JIT SSH Bastion",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="collapsed",
    )
    st.html(CSS_STYLES)

    with st.sidebar:
        st.markdown("### Настройки консоли")
        st.caption("Securithon CyberKorme 2026 · Задание 5")
        offline = st.toggle("Демо-офлайн режим (без сервера)", value=False, key="offline_mode_toggle")
        st.caption(f"API URL: `{API_URL}`")
        if st.button("Обновить данные", width="stretch"):
            st.rerun()
        st.divider()
        st.caption("Переключите тумблер выше, если FastAPI на `:8000` не запущен.")

    h_code, health_raw = api_call("GET", "/health", offline=offline)
    health = health_raw if (h_code == 200 and isinstance(health_raw, dict)) else None
    u_code, users_raw = api_call("GET", "/users", offline=offline)
    s_code, servers_raw = api_call("GET", "/servers", offline=offline)
    g_code, grants_raw = api_call("GET", "/grants", offline=offline)

    users_list = users_raw if (u_code == 200 and isinstance(users_raw, list)) else DEFAULT_USERS
    servers_list = servers_raw if (s_code == 200 and isinstance(servers_raw, list)) else DEFAULT_SERVERS
    all_grants = grants_raw if (g_code == 200 and isinstance(grants_raw, list)) else []
    chain_valid = bool(health.get("audit_chain_valid", True)) if health else True

    st.markdown(
        render_hero_header(offline=offline, health=health, api_url=API_URL),
        unsafe_allow_html=True,
    )
    st.markdown(
        render_lifecycle_stepper(grants=all_grants, chain_valid=chain_valid),
        unsafe_allow_html=True,
    )

    if offline:
        st.info("Демо-офлайн режим: данные хранятся локально в сессии браузера (реальные SHA-256, 4 глаза и TTL).")
    elif not health:
        w_l, w_r = st.columns([3.0, 1.1])
        w_l.warning(
            f"Backend по адресу `{API_URL}` недоступен. Запустите FastAPI на `:8000` или включите демо-офлайн режим."
        )
        w_r.button(
            "Включить офлайн-демо",
            key="quick_enable_offline",
            on_click=_enable_offline,
            type="primary",
            width="stretch",
        )

    tab1, tab2, tab3, tab4 = st.tabs(
        [
            "Запрос доступа",
            "Одобрение и алерты",
            "Консоль SSH",
            "Журнал, плеер и SHA-256",
        ]
    )
    with tab1:
        render_tab_request(offline, users_list, servers_list)
    with tab2:
        render_tab_approval(offline, users_list, all_grants)
    with tab3:
        render_tab_console(offline, all_grants)
    with tab4:
        render_tab_audit(offline, all_grants)


if __name__ == "__main__":
    main()
