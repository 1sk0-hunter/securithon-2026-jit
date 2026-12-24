"""Опциональные Telegram-уведомления для офицера ИБ (не блокируют API)."""
import json
import threading
import urllib.request
from typing import Any

from app.config import TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID


def is_telegram_configured() -> bool:
    return bool(TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID)


def _send_sync(text: str) -> None:
    if not is_telegram_configured():
        return
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    payload = json.dumps(
        {
            "chat_id": TELEGRAM_CHAT_ID,
            "text": text,
            "disable_web_page_preview": True,
        },
        ensure_ascii=False,
    ).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=4.0):
            pass
    except Exception:
        # Уведомление не должно ломать основной поток безопасности
        pass


def notify_security_alert(
    *,
    title: str,
    admin_user: str,
    server_id: str,
    grant_id: str | None = None,
    command_text: str = "",
    severity: str = "high",
    reason: str = "",
    details: dict[str, Any] | None = None,
) -> None:
    """Асинхронно отправляет алерт ИБ в Telegram, если заданы TELEGRAM_BOT_TOKEN и TELEGRAM_CHAT_ID."""
    if not is_telegram_configured():
        return

    lines = [
        f"🚨 JIT-SECURITY [{severity.upper()}]: {title}",
        f"Сервер: {server_id} | Админ: {admin_user}",
    ]
    if grant_id:
        lines.append(f"Сессия: {grant_id}")
    if command_text:
        lines.append(f"Команда: {command_text[:200]}")
    if reason:
        lines.append(f"Причина: {reason}")
    if details and details.get("path"):
        lines.append(f"Файл: {details.get('path')}")

    text = "\n".join(lines)
    threading.Thread(target=_send_sync, args=(text,), daemon=True).start()
