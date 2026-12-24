"""Безопасный мост к модулю app.ai (ЧАТ-2) с автономным fallback для Б1/Б2."""
import re
from typing import Any

_DANGEROUS_PATTERNS: list[tuple[re.Pattern[str], str, str, str]] = [
    (
        re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f|\brm\s+-rf\s+/", re.IGNORECASE),
        "critical",
        "destructive_delete",
        "Деструктивное рекурсивное удаление файлов (rm -rf)",
    ),
    (
        re.compile(r"\bchmod\s+(?:0?777|a\+rwx|o\+w)\b|\bchmod\s+[u+]*s\b", re.IGNORECASE),
        "critical",
        "perm_weakening",
        "Опасное ослабление прав доступа (chmod 777 / SUID)",
    ),
    (
        re.compile(r"/etc/shadow|/etc/sudoers|/etc/passwd", re.IGNORECASE),
        "critical",
        "credential_access",
        "Доступ к критическим системным файлам учётных записей",
    ),
    (
        re.compile(r"\b(iptables\s+-F|ufw\s+disable|useradd|usermod|passwd\s+root)\b", re.IGNORECASE),
        "high",
        "security_tamper",
        "Попытка отключения сетевой защиты или изменения учётных записей",
    ),
    (
        re.compile(r"(>\s*/var/log/|history\s+-c|shred\s+|rm\s+.*log)", re.IGNORECASE),
        "critical",
        "log_tampering",
        "Попытка очистки журналов или сокрытия следов",
    ),
    (
        re.compile(r"(/dev/tcp/|nc\s+-e|bash\s+-i|curl\s+.*\|\s*(?:ba)?sh|wget\s+.*\|\s*(?:ba)?sh)", re.IGNORECASE),
        "critical",
        "reverse_shell",
        "Подозрение на reverse shell или загрузку неавторизованного скрипта",
    ),
]


def _fallback_evaluate_access_request(
    admin_user: str, server_id: str, purpose: str, ttl_seconds: int
) -> dict[str, Any]:
    score = 15
    reasons: list[str] = []
    p_lower = purpose.lower()

    if len(purpose.strip()) < 15:
        score += 35
        reasons.append("Слишком краткое описание цели доступа")
    else:
        reasons.append("Указана инженерная цель доступа")

    if any(tag in p_lower for tag in ("inc-", "jira", "chg-", "тикет", "инцидент")):
        reasons.append("Присутствует ссылка на тикет или инцидент")
    else:
        score += 15
        reasons.append("Не указан номер тикета/инцидента")

    if ttl_seconds <= 120:
        reasons.append(f"Короткое окно доступа ({ttl_seconds} сек)")
    elif ttl_seconds > 900:
        score += 25
        reasons.append(f"Длительный срок доступа ({ttl_seconds} сек)")

    if any(w in p_lower for w in ("root", "shadow", "удалить всё", "сброс")):
        score += 35
        reasons.append("Цель содержит высокорисковые операции")

    score = min(score, 100)
    if score >= 65:
        level, rec = "high", "deny"
    elif score >= 35:
        level, rec = "medium", "review"
    else:
        level, rec = "low", "approve"

    return {
        "risk_score": score,
        "risk_level": level,
        "reasons": reasons,
        "expected_scope": ["config_read", "service_check"],
        "recommendation": rec,
        "source": "mock",
    }


def _fallback_analyze_command_event(
    purpose: str,
    server_id: str,
    event_type: str,
    command_text: str,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    cmd = (command_text or "").strip()
    det = details or {}

    if event_type == "perm_change":
        new_mode = str(det.get("new_mode", ""))
        if new_mode.endswith("777") or new_mode.startswith("4"):
            return {
                "is_dangerous": True,
                "severity": "critical",
                "category": "perm_weakening",
                "matches_purpose": False,
                "reason": f"Опасное изменение прав файла {det.get('path', '')} на {new_mode}",
                "recommend_revoke": True,
                "source": "mock",
            }

    for pattern, severity, category, reason in _DANGEROUS_PATTERNS:
        if pattern.search(cmd):
            return {
                "is_dangerous": True,
                "severity": severity,
                "category": category,
                "matches_purpose": False,
                "reason": reason,
                "recommend_revoke": severity == "critical",
                "source": "mock",
            }

    if event_type == "priv_esc":
        return {
            "is_dangerous": False,
            "severity": "warning",
            "category": "priv_esc",
            "matches_purpose": True,
            "reason": "Зафиксировано повышение привилегий (требуется контроль)",
            "recommend_revoke": False,
            "source": "mock",
        }

    return {
        "is_dangerous": False,
        "severity": "info",
        "category": "normal",
        "matches_purpose": True,
        "reason": "Команда в рамках штатной эксплуатации",
        "recommend_revoke": False,
        "source": "mock",
    }


def _fallback_generate_session_report(
    grant: dict[str, Any], events: list[dict[str, Any]]
) -> str:
    dangerous = [e for e in events if e.get("is_dangerous")]
    cmds = [e for e in events if e.get("event_type") == "command"]
    lines = [
        f"# Отчёт аудита сессии `{grant.get('id')}`",
        "",
        f"- **Администратор:** `{grant.get('admin_user')}`",
        f"- **Сервер:** `{grant.get('server_id')}`",
        f"- **Одобрил:** `{grant.get('approved_by') or '—'}`",
        f"- **Статус:** `{grant.get('status')}`",
        f"- **Цель:** {grant.get('purpose')}",
        f"- **Всего событий:** {len(events)} (команд: {len(cmds)}, опасных: {len(dangerous)})",
        "",
        "## Хронология ключевых действий",
    ]
    for ev in events[:50]:
        flag = " 🚨" if ev.get("is_dangerous") else ""
        lines.append(
            f"- `{ev.get('ts')}` **[{ev.get('event_type')}]** `{ev.get('command_text') or ''}`{flag}"
        )
    if not events:
        lines.append("- Событий не зафиксировано.")
    return "\n".join(lines)


def evaluate_access_request(
    admin_user: str, server_id: str, purpose: str, ttl_seconds: int
) -> dict[str, Any]:
    try:
        from app.ai import evaluate_access_request as ai_eval

        return ai_eval(admin_user, server_id, purpose, ttl_seconds)
    except Exception:
        return _fallback_evaluate_access_request(
            admin_user, server_id, purpose, ttl_seconds
        )


def analyze_command_event(
    purpose: str,
    server_id: str,
    event_type: str,
    command_text: str,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    try:
        from app.ai import analyze_command_event as ai_analyze

        return ai_analyze(purpose, server_id, event_type, command_text, details)
    except Exception:
        return _fallback_analyze_command_event(
            purpose, server_id, event_type, command_text, details
        )


def generate_session_report(
    grant: dict[str, Any], events: list[dict[str, Any]]
) -> str:
    try:
        from app.ai import generate_session_report as ai_report

        return ai_report(grant, events)
    except Exception:
        return _fallback_generate_session_report(grant, events)
