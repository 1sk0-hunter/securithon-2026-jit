"""Модуль ИИ-анализа и детерминированных правил Linux-безопасности (Блок Б3).

Экспортирует ровно 3 функции по контракту API (раздел 4 Контракты API.md):
- evaluate_access_request(admin_user, server_id, purpose, ttl_seconds) -> dict
- analyze_command_event(purpose, server_id, event_type, command_text, details=None) -> dict
- generate_session_report(grant, events) -> str
"""

from .engine import (
    analyze_command_event,
    evaluate_access_request,
    generate_session_report,
)

__all__ = [
    "evaluate_access_request",
    "analyze_command_event",
    "generate_session_report",
]
