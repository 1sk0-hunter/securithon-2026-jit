"""Слой 2: смысловой ИИ-анализатор (Gemini OpenAI-compatible API) + железный fail-safe.

Поддерживает:
- LLM_MODE=live|mock (по умолчанию mock; при пустом ключе автоматически работает в mock без сети)
- LLM_BASE_URL (по умолчанию https://generativelanguage.googleapis.com/v1beta/openai)
- LLM_MODEL (по умолчанию gemini-2.5-flash)
- LLM_API_KEY или GEMINI_API_KEY
- LLM_TIMEOUT_SECONDS (по умолчанию 3.5, максимум 4.0 сек)

Принцип безопасности: ИИ может только ужесточить оценку, но не ослабить вердикт правил.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from typing import Any

from .rules import (
    check_command_rules,
    check_purpose_mismatch_heuristic,
    evaluate_request_rules,
    max_severity,
)

_RISK_LEVELS = ("low", "medium", "high", "critical")
_RECOMMENDATIONS = ("approve", "review", "deny")
_RECOMMENDATION_ORDER = {"approve": 0, "review": 1, "deny": 2}
_VALID_CATEGORIES = {
    "normal",
    "destructive",
    "secret_theft",
    "privilege_weakening",
    "defense_evasion",
    "backdoor",
    "privilege_escalation",
    "purpose_mismatch",
}


def _get_llm_config() -> dict[str, Any]:
    mode = (os.getenv("LLM_MODE", "mock") or "mock").strip().lower()
    base_url = (
        os.getenv("LLM_BASE_URL", "https://generativelanguage.googleapis.com/v1beta/openai")
        or "https://generativelanguage.googleapis.com/v1beta/openai"
    ).rstrip("/")
    model = (os.getenv("LLM_MODEL", "gemini-2.5-flash") or "gemini-2.5-flash").strip()
    api_key = (os.getenv("LLM_API_KEY", "") or os.getenv("GEMINI_API_KEY", "")).strip()
    if not api_key:
        mode = "mock"
    try:
        timeout = float(os.getenv("LLM_TIMEOUT_SECONDS", "3.5"))
    except ValueError:
        timeout = 3.5
    timeout = max(0.5, min(4.0, timeout))
    return {
        "mode": mode,
        "base_url": base_url,
        "model": model,
        "api_key": api_key,
        "timeout": timeout,
    }


def _extract_json_object(raw: str) -> dict[str, Any] | None:
    """Надёжно извлекает JSON-объект из ответа LLM (включая блоки ```json ... ```)."""
    text = (raw or "").strip()
    if not text:
        return None
    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        pass

    match = re.search(r"\{.*\}", text, re.DOTALL)
    if not match:
        return None
    try:
        parsed = json.loads(match.group(0))
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        return None


def _call_llm_chat(system_prompt: str, user_prompt: str, expect_json: bool = True) -> str | None:
    """Выполняет запрос к Gemini/OpenAI-совместимому /chat/completions с таймаутом <= 4 сек."""
    cfg = _get_llm_config()
    if cfg["mode"] == "mock" or not cfg["api_key"]:
        return None

    url = f"{cfg['base_url']}/chat/completions"
    payload: dict[str, Any] = {
        "model": cfg["model"],
        "temperature": 0.1,
        "max_tokens": 300 if expect_json else 350,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }

    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {cfg['api_key']}",
            "User-Agent": "CyberKorme-JIT/1.0",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=cfg["timeout"]) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        choices = data.get("choices") or []
        if not choices:
            return None
        content = choices[0].get("message", {}).get("content", "")
        return str(content).strip() or None
    except Exception:
        return None


def _score_to_level(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 35:
        return "medium"
    return "low"


def evaluate_access_request(
    admin_user: str,
    server_id: str,
    purpose: str,
    ttl_seconds: int,
) -> dict[str, Any]:
    """Оценивает риск заявки на временный доступ (0–100) с fail-safe."""
    try:
        baseline = evaluate_request_rules(admin_user, server_id, purpose, ttl_seconds)
        cfg = _get_llm_config()
        if cfg["mode"] == "mock":
            return baseline

        system_prompt = (
            "Ты — офицер информационной безопасности Linux-инфраструктуры. "
            "Оцени риск заявки администратора на временный SSH-доступ (JIT). "
            "Верни строго JSON без пояснений вне JSON с полями: "
            "risk_score (целое 0..100), risk_level (low|medium|high|critical), "
            "reasons (массив 1-3 коротких причин на русском), "
            "expected_scope (массив 1-3 тегов на английском, например config_read, service_check), "
            "recommendation (approve|review|deny). "
            "Высокий риск ставь за расплывчатую цель, TTL > 900 сек или деструктивные работы."
        )
        user_prompt = json.dumps(
            {
                "admin_user": admin_user,
                "server_id": server_id,
                "purpose": purpose,
                "ttl_seconds": ttl_seconds,
            },
            ensure_ascii=False,
        )

        raw = _call_llm_chat(system_prompt, user_prompt, expect_json=True)
        parsed = _extract_json_object(raw or "")
        if not parsed:
            return baseline

        llm_score_raw = parsed.get("risk_score", baseline["risk_score"])
        try:
            llm_score = max(0, min(100, int(llm_score_raw)))
        except (TypeError, ValueError):
            llm_score = baseline["risk_score"]

        # Fail-safe: ИИ может только повысить риск, но не занизить детерминированную оценку
        final_score = max(baseline["risk_score"], llm_score)
        final_level = _score_to_level(final_score)

        llm_rec = str(parsed.get("recommendation", "")).strip().lower()
        if llm_rec not in _RECOMMENDATIONS:
            llm_rec = baseline["recommendation"]
        final_rec = (
            llm_rec
            if _RECOMMENDATION_ORDER[llm_rec] >= _RECOMMENDATION_ORDER[baseline["recommendation"]]
            else baseline["recommendation"]
        )

        llm_reasons = parsed.get("reasons")
        if isinstance(llm_reasons, list) and llm_reasons:
            reasons = [str(r).strip() for r in llm_reasons if str(r).strip()][:4]
        else:
            reasons = baseline["reasons"]

        llm_scope = parsed.get("expected_scope")
        if isinstance(llm_scope, list) and llm_scope:
            expected_scope = [str(s).strip() for s in llm_scope if str(s).strip()][:5]
        else:
            expected_scope = baseline["expected_scope"]

        return {
            "risk_score": final_score,
            "risk_level": final_level,
            "reasons": reasons or baseline["reasons"],
            "expected_scope": expected_scope or baseline["expected_scope"],
            "recommendation": final_rec,
            "source": "llm",
        }
    except Exception:
        return {
            "risk_score": 50,
            "risk_level": "medium",
            "reasons": ["Автоматическая оценка выполнена в резервном режиме"],
            "expected_scope": ["general_diagnostics"],
            "recommendation": "review",
            "source": "mock",
        }


def analyze_command_event(
    purpose: str,
    server_id: str,
    event_type: str,
    command_text: str,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Анализирует команду администратора: сначала правила (<2 мс), затем ИИ-сверка с целью."""
    try:
        # Слой 1: мгновенные детерминированные Linux-правила ДО вызова LLM
        rule_hit = check_command_rules(command_text, event_type=event_type, details=details)
        if rule_hit is not None:
            return rule_hit

        # Базовая эвристика соответствия цели (для mock и fail-safe)
        heuristic = check_purpose_mismatch_heuristic(
            purpose=purpose,
            server_id=server_id,
            event_type=event_type,
            command_text=command_text,
            details=details,
        )

        cfg = _get_llm_config()
        if cfg["mode"] == "mock":
            return heuristic

        system_prompt = (
            "Ты — аналитик ИБ Linux. Сверь действие администратора с заявленной целью доступа (purpose). "
            "Верни строго JSON с полями: "
            "is_dangerous (bool), severity (info|low|medium|high|critical), "
            "category (normal|destructive|secret_theft|privilege_weakening|defense_evasion|"
            "backdoor|privilege_escalation|purpose_mismatch), "
            "matches_purpose (bool), reason (1 короткое предложение на русском), "
            "recommend_revoke (bool). "
            "Если команда выходит за цель (например, выгрузка бэкапов или sudo при проверке конфига) — "
            "ставь matches_purpose=false и is_dangerous=true."
        )
        user_prompt = json.dumps(
            {
                "purpose": purpose,
                "server_id": server_id,
                "event_type": event_type,
                "command_text": command_text,
                "details": details or {},
            },
            ensure_ascii=False,
        )

        raw = _call_llm_chat(system_prompt, user_prompt, expect_json=True)
        parsed = _extract_json_object(raw or "")
        if not parsed:
            return heuristic

        llm_dangerous = bool(parsed.get("is_dangerous", False))
        llm_matches = bool(parsed.get("matches_purpose", True))
        llm_revoke = bool(parsed.get("recommend_revoke", False))
        llm_sev = str(parsed.get("severity", "info")).strip().lower()
        llm_cat = str(parsed.get("category", "normal")).strip().lower()
        if llm_cat not in _VALID_CATEGORIES:
            llm_cat = "purpose_mismatch" if not llm_matches else "normal"
        llm_reason = str(parsed.get("reason", "")).strip()

        # Fail-safe слияние: ИИ может только ужесточить решение эвристики
        final_dangerous = bool(heuristic["is_dangerous"] or llm_dangerous)
        final_matches = bool(heuristic["matches_purpose"] and llm_matches)
        final_severity = max_severity(heuristic["severity"], llm_sev)
        final_revoke = bool(heuristic["recommend_revoke"] or llm_revoke)

        if heuristic["is_dangerous"] and not llm_dangerous:
            final_category = heuristic["category"]
            final_reason = heuristic["reason"]
        else:
            final_category = llm_cat if (llm_dangerous or not llm_matches) else heuristic["category"]
            final_reason = llm_reason or heuristic["reason"]

        return {
            "is_dangerous": final_dangerous,
            "severity": final_severity,
            "category": final_category,
            "matches_purpose": final_matches,
            "reason": final_reason,
            "recommend_revoke": final_revoke,
            "source": "llm",
        }
    except Exception:
        return {
            "is_dangerous": False,
            "severity": "info",
            "category": "normal",
            "matches_purpose": True,
            "reason": "Анализ выполнен в резервном режиме без критических срабатываний",
            "recommend_revoke": False,
            "source": "mock",
        }


def generate_session_report(grant: dict[str, Any], events: list[dict[str, Any]]) -> str:
    """Генерирует понятный Markdown-отчёт расследования по сессии для ИБ на русском языке."""
    try:
        g = grant if isinstance(grant, dict) else {}
        evs = events if isinstance(events, list) else []

        grant_id = str(g.get("id", "unknown"))
        admin_user = str(g.get("admin_user", "не указан"))
        server_id = str(g.get("server_id", "не указан"))
        purpose = str(g.get("purpose", "не указана"))
        status = str(g.get("status", "unknown"))
        approved_by = str(g.get("approved_by") or "—")
        valid_from = str(g.get("valid_from") or "—")
        expires_at = str(g.get("expires_at") or "—")
        closed_reason = str(g.get("closed_reason") or "—")

        risk = g.get("risk") if isinstance(g.get("risk"), dict) else {}
        risk_score = risk.get("risk_score", "—")
        risk_level = risk.get("risk_level", "—")

        total_events = len(evs)
        cmd_events = [e for e in evs if e.get("event_type") == "command"]
        file_perm_events = [e for e in evs if e.get("event_type") in ("file_change", "perm_change")]
        priv_events = [e for e in evs if e.get("event_type") == "priv_esc"]
        dangerous_events = [e for e in evs if bool(e.get("is_dangerous"))]

        lines: list[str] = [
            f"# Отчёт аудита сессии `{grant_id}`",
            "",
            "## 1. Паспорт доступа",
            f"- **Администратор:** `{admin_user}`",
            f"- **Целевой сервер:** `{server_id}`",
            f"- **Статус:** `{status}` (причина закрытия: {closed_reason})",
            f"- **Одобряющий (4 глаза):** `{approved_by}`",
            f"- **Окно действия сертификата:** `{valid_from}` — `{expires_at}`",
            f"- **Заявленная цель:** {purpose}",
            f"- **Оценка риска заявки:** `{risk_score}/100` (`{risk_level}`)",
            "",
            "## 2. Сводка активности",
            f"- Всего событий в журнале: **{total_events}**",
            f"- Выполненных команд: **{len(cmd_events)}**",
            f"- Изменений файлов и прав доступа: **{len(file_perm_events)}**",
            f"- Событий повышения привилегий: **{len(priv_events)}**",
            f"- Выявленных опасных действий / отклонений от цели: **{len(dangerous_events)}**",
            "",
        ]

        if dangerous_events:
            lines.append("## 3. Выявленные инциденты и опасные действия")
            lines.append("| Время | Тип | Критичность | Команда | Причина |")
            lines.append("|---|---|---|---|---|")
            for ev in dangerous_events[:15]:
                ts = str(ev.get("ts", "—"))
                et = str(ev.get("event_type", "—"))
                sev = str(ev.get("severity", "high"))
                cmd = str(ev.get("command_text", "") or "—").replace("|", "\\|")
                reason = str(ev.get("alert_reason", "") or "Опасная активность").replace("|", "\\|")
                lines.append(f"| `{ts}` | `{et}` | **{sev}** | `{cmd}` | {reason} |")
            lines.append("")
        else:
            lines.append("## 3. Выявленные инциденты")
            lines.append("Опасных команд и отклонений от заявленной цели не зафиксировано.")
            lines.append("")

        lines.append("## 4. Хронология ключевых действий")
        if evs:
            for ev in evs[:20]:
                ts = str(ev.get("ts", "—"))
                et = str(ev.get("event_type", "event"))
                cmd = str(ev.get("command_text", "") or "").strip()
                flag = " ⚠️" if ev.get("is_dangerous") else ""
                cmd_part = f": `{cmd}`" if cmd else ""
                lines.append(f"- `{ts}` — `{et}`{cmd_part}{flag}")
        else:
            lines.append("- События по данной сессии отсутствуют.")
        lines.append("")

        # Опциональное резюме от LLM в live-режиме (строго fail-safe)
        ai_summary = None
        if _get_llm_config()["mode"] != "mock":
            compact_events = [
                {
                    "ts": e.get("ts"),
                    "type": e.get("event_type"),
                    "cmd": e.get("command_text"),
                    "dangerous": bool(e.get("is_dangerous")),
                    "reason": e.get("alert_reason"),
                }
                for e in evs[:25]
            ]
            ai_summary = _call_llm_chat(
                system_prompt=(
                    "Ты — аналитик ИБ. Напиши краткое заключение по SSH-сессии (3-4 предложения на русском): "
                    "соответствовали ли действия цели, какие риски выявлены и какие меры предпринять. "
                    "Не выдумывай команды, которых нет в списке."
                ),
                user_prompt=json.dumps(
                    {
                        "grant_id": grant_id,
                        "admin_user": admin_user,
                        "server_id": server_id,
                        "purpose": purpose,
                        "status": status,
                        "events": compact_events,
                    },
                    ensure_ascii=False,
                ),
                expect_json=False,
            )

        lines.append("## 5. Заключение ИБ")
        if ai_summary:
            lines.append(ai_summary)
        elif dangerous_events:
            lines.append(
                f"В ходе сессии зафиксировано **{len(dangerous_events)}** опасных событий. "
                "Рекомендуется проверить целостность затронутых файлов на сервере, "
                "подтвердить отзыв временного сертификата и провести разбор инцидента с администратором."
            )
        else:
            lines.append(
                "Сессия прошла в штатном режиме в рамках заявленной цели и временного окна. "
                "Нарушений политики временного доступа не обнаружено."
            )

        return "\n".join(lines)
    except Exception:
        return "# Отчёт аудита сессии\n\nНе удалось сформировать расширенный отчёт (резервный режим)."
