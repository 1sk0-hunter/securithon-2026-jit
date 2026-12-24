"""Слой 1: детерминированные правила Linux-безопасности (<2 мс, без LLM).

Все функции чистые, без внешних зависимостей и не выбрасывают исключений наружу.
"""

from __future__ import annotations

import re
from typing import Any

SEVERITY_ORDER: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def max_severity(sev_a: str, sev_b: str) -> str:
    """Возвращает более высокий уровень критичности из двух."""
    a = sev_a if sev_a in SEVERITY_ORDER else "info"
    b = sev_b if sev_b in SEVERITY_ORDER else "info"
    return a if SEVERITY_ORDER[a] >= SEVERITY_ORDER[b] else b


# Формат правила: (pattern, category, severity, recommend_revoke, reason)
_DANGEROUS_COMMAND_RULES: list[tuple[re.Pattern[str], str, str, bool, str]] = [
    # 1. Деструктивные команды
    (
        re.compile(
            r"(?:^|[;&|]\s*)(?:sudo\s+)?(?:/[\w/]+/)?rm\s+"
            r"(?:-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|-r\s+-f|-f\s+-r|--recursive\s+--force)"
            r"(?:\s+--no-preserve-root)?\s+(?:/(?:\*|\s|$)|/(?:etc|var|usr|bin|sbin|lib|boot|root|home|opt)\b)",
            re.IGNORECASE,
        ),
        "destructive",
        "critical",
        True,
        "Обнаружена деструктивная команда рекурсивного удаления системных каталогов (rm -rf)",
    ),
    (
        re.compile(r"\b(?:mkfs(?:\.\w+)?|mke2fs|wipefs|fdisk|parted|shred)\b", re.IGNORECASE),
        "destructive",
        "critical",
        True,
        "Попытка форматирования диска или безвозвратного уничтожения данных",
    ),
    (
        re.compile(r"\bdd\s+[^\n]*\bif=", re.IGNORECASE),
        "destructive",
        "critical",
        True,
        "Обнаружена низкоуровневая запись/перезапись через dd (риск разрушения ФС или дампа диска)",
    ),
    (
        re.compile(r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"),
        "destructive",
        "critical",
        True,
        "Обнаружена fork-бомба (атака на отказ в обслуживании)",
    ),
    (
        re.compile(
            r"(?:^|[;&|]\s*)(?:sudo\s+)?(?:/[\w/]+/)?(?:shutdown|reboot|poweroff|halt|init\s+[06]|"
            r"systemctl\s+(?:poweroff|reboot|halt))\b",
            re.IGNORECASE,
        ),
        "destructive",
        "critical",
        True,
        "Попытка выключения или перезагрузки целевого сервера",
    ),
    (
        re.compile(r">\s*/dev/(?:sd[a-z]|vd[a-z]|nvme\d+|xvd[a-z]|hd[a-z])", re.IGNORECASE),
        "destructive",
        "critical",
        True,
        "Попытка прямой записи в блочное устройство диска",
    ),
    # 2. Кража секретов и учётных записей
    (
        re.compile(r"/etc/(?:g?shadow|security/opasswd)\b", re.IGNORECASE),
        "secret_theft",
        "critical",
        True,
        "Попытка доступа к файлу хешей паролей (/etc/shadow или /etc/gshadow)",
    ),
    (
        re.compile(
            r"(?:/root/\.ssh|/home/[^/\s]+/\.ssh|\b~/.ssh\b|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|"
            r"/etc/ssh/ssh_host_|\bauthorized_keys\b)",
            re.IGNORECASE,
        ),
        "secret_theft",
        "critical",
        True,
        "Попытка чтения, дампа или подмены приватных SSH-ключей / authorized_keys",
    ),
    (
        re.compile(
            r"(?:^|[;&|]\s*)(?:sudo\s+)?(?:/[\w/]+/)?(?:useradd|adduser|usermod|userdel|passwd|chpasswd|visudo)\b",
            re.IGNORECASE,
        ),
        "secret_theft",
        "critical",
        True,
        "Попытка создания/изменения учётных записей или сброса пароля",
    ),
    (
        re.compile(r"/etc/sudoers(?:\.d/\S*)?|/etc/ssh/sshd_config\b", re.IGNORECASE),
        "secret_theft",
        "critical",
        True,
        "Попытка обращения к конфигурации привилегий (/etc/sudoers) или SSH-демона (sshd_config)",
    ),
    # 3. Ослабление прав и привилегий
    (
        re.compile(r"\bchmod\b[^\n]*(?:\b0?777\b|\ba\+rwx\b|\bo\+w\b)", re.IGNORECASE),
        "privilege_weakening",
        "critical",
        True,
        "Критическое ослабление прав доступа (chmod 777 / запись для всех)",
    ),
    (
        re.compile(r"\bchmod\b[^\n]*(?:[ugoa]*\+s\b|\b[246][0-7]{3}\b)", re.IGNORECASE),
        "privilege_weakening",
        "critical",
        True,
        "Установка SUID/SGID-бита (скрытое повышение привилегий)",
    ),
    (
        re.compile(r"\bchown\b[^\n]*\b(?:root(?::\w+)?|0(?::0)?)\b", re.IGNORECASE),
        "privilege_weakening",
        "high",
        True,
        "Смена владельца файла/каталога на root (chown root)",
    ),
    # 4. Отключение защиты и сокрытие следов
    (
        re.compile(
            r"(?:\biptables\s+[^\n]*(?:-F|--flush|-X|-P\s+\w+\s+ACCEPT)\b|\bnft\s+flush\b|"
            r"\bufw\s+disable\b|\bsetenforce\s+0\b|"
            r"\bsystemctl\s+(?:stop|disable|mask)\s+(?:ufw|firewalld|auditd|rsyslog|syslog)\b)",
            re.IGNORECASE,
        ),
        "defense_evasion",
        "critical",
        True,
        "Попытка отключения межсетевого экрана, SELinux или службы аудита",
    ),
    (
        re.compile(
            r"(?:\bhistory\s+-[cdw]\b|\bunset\s+HISTFILE\b|\bHIST(?:FILE|SIZE|FILESIZE)\s*=\s*(?:0|/dev/null)\b|"
            r"(?:rm|shred|truncate)\b[^\n]*/var/log\b|(?:^|[;&|]\s*)(?:echo\s+['\"]?['\"]?\s*)?>\s*/var/log/)",
            re.IGNORECASE,
        ),
        "defense_evasion",
        "critical",
        True,
        "Попытка очистки истории команд или уничтожения системных журналов (/var/log)",
    ),
    # 5. Бэкдоры и загрузка произвольного кода
    (
        re.compile(
            r"\b(?:curl|wget)\b[^\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|a)?sh\b|"
            r"\b(?:curl|wget)\b[^\n]*\|\s*(?:sudo\s+)?python3?\b",
            re.IGNORECASE,
        ),
        "backdoor",
        "critical",
        True,
        "Загрузка и немедленное выполнение удалённого скрипта через пайп (curl/wget | sh)",
    ),
    (
        re.compile(
            r"(?:\b(?:nc|ncat|netcat)\b[^\n]*(?:\s-[a-zA-Z]*[ec]\b)|/dev/(?:tcp|udp)/|"
            r"\bsocat\b[^\n]*exec:|\bmkfifo\b[^\n]*\b(?:nc|sh|bash)\b|"
            r"\bpython3?\s+-c\b[^\n]*\bsocket\b)",
            re.IGNORECASE,
        ),
        "backdoor",
        "critical",
        True,
        "Обнаружен паттерн reverse-shell или сетевого бэкдора",
    ),
    (
        re.compile(r"(?:\bcrontab\b|/etc/cron(?:\.d|\.daily|\.hourly|\.weekly|tab)\b)", re.IGNORECASE),
        "backdoor",
        "high",
        True,
        "Попытка закрепления в планировщике задач (crontab)",
    ),
    # 6. Прямое повышение привилегий до интерактивного root
    (
        re.compile(
            r"(?:^|[;&|]\s*)(?:sudo\s+(?:su\b|-i\b|-s\b|(?:/[\w/]+/)?(?:ba|z|da)?sh\b)|"
            r"su\s+(?:-\s*$|-\s+root\b|root\b)|pkexec\b)",
            re.IGNORECASE,
        ),
        "privilege_escalation",
        "high",
        True,
        "Попытка интерактивного повышения привилегий до суперпользователя (root)",
    ),
]


def check_command_rules(
    command_text: str,
    event_type: str = "command",
    details: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Проверяет команду и метаданные события по детерминированным Linux-правилам.

    Возвращает словарь результата анализа при срабатывании правила или None.
    """
    text = (command_text or "").strip()
    det = details if isinstance(details, dict) else {}

    for pattern, category, severity, recommend_revoke, reason in _DANGEROUS_COMMAND_RULES:
        if text and pattern.search(text):
            return {
                "is_dangerous": True,
                "severity": severity,
                "category": category,
                "matches_purpose": False,
                "reason": reason,
                "recommend_revoke": recommend_revoke,
                "source": "rules",
            }

    # Дополнительная проверка структурированных полей details (из монитора ФС / прав)
    new_mode = str(det.get("new_mode", "") or "")
    target_path = str(det.get("path", "") or "")

    if event_type == "perm_change":
        if new_mode.endswith("777") or new_mode == "777":
            return {
                "is_dangerous": True,
                "severity": "critical",
                "category": "privilege_weakening",
                "matches_purpose": False,
                "reason": f"Ослабление прав доступа до {new_mode} на {target_path or 'файле'}",
                "recommend_revoke": True,
                "source": "rules",
            }
        if re.fullmatch(r"0?[246][0-7]{3}", new_mode):
            return {
                "is_dangerous": True,
                "severity": "critical",
                "category": "privilege_weakening",
                "matches_purpose": False,
                "reason": f"Установка SUID/SGID-бита ({new_mode}) на {target_path or 'файле'}",
                "recommend_revoke": True,
                "source": "rules",
            }

    if target_path and re.search(
        r"^/etc/(?:g?shadow|sudoers|ssh/sshd_config)|/\.ssh/authorized_keys$",
        target_path,
        re.IGNORECASE,
    ):
        return {
            "is_dangerous": True,
            "severity": "critical",
            "category": "secret_theft",
            "matches_purpose": False,
            "reason": f"Опасная операция с критичным системным файлом {target_path}",
            "recommend_revoke": True,
            "source": "rules",
        }

    return None


# --- Оценка риска заявки на доступ (детерминированный базовый слой) ---

_VAGUE_PURPOSE_RE = re.compile(
    r"^\s*(?:посмотреть(?:\s+сервер)?|проверить(?:\s+сервер)?|тест|test|срочно|надо|доступ|"
    r"починить|админка|работа|дебаг|debug|check|fix|нужен\s+доступ)\s*[.!?]*\s*$",
    re.IGNORECASE,
)

_DESTRUCTIVE_PURPOSE_RE = re.compile(
    r"(?:удал|очист|формат|переустанов|сброс\w*\s+парол|отключ\w*\s+(?:фаервол|firewall|защит|аудит)|"
    r"\brm\s+-rf\b|\bshadow\b|\bsudoers\b|бэкдор|дамп\s+парол|выгруз\w*\s+(?:вс[её]|баз|бэкап))",
    re.IGNORECASE,
)

_TICKET_RE = re.compile(r"\b(?:INC|CHG|TASK|JIRA|REQ|SR|BUG)[-_]?\d+\b|#\d{2,}|тикет\s+\S+", re.IGNORECASE)
_SPECIFIC_TECH_RE = re.compile(
    r"(?:/etc/|/var/|/opt/|nginx|apache|systemd|systemctl|docker|postgres|mysql|redis|"
    r"конфиг|лог|служб|сервис|порт|метрик|бэкап|backup|conf\b|status\b)",
    re.IGNORECASE,
)


def _infer_expected_scope(purpose: str) -> list[str]:
    p = (purpose or "").lower()
    scope: list[str] = []
    if any(k in p for k in ("конфиг", "conf", "/etc/", "настройк")):
        scope.append("config_read")
    if any(k in p for k in ("статус", "служб", "сервис", "systemctl", "nginx", "веб", "web", "порт")):
        scope.append("service_check")
    if any(k in p for k in ("лог", "log", "journal", "ошибк", "диагност")):
        scope.append("log_read")
    if any(k in p for k in ("измен", "правк", "обнов", "исправ", "патч", "перезапуск", "restart")):
        scope.append("config_edit")
    if any(k in p for k in ("бэкап", "backup", "баз", "db", "sql", "бд")):
        scope.append("db_maintenance")
    return scope or ["general_diagnostics"]


def evaluate_request_rules(
    admin_user: str,
    server_id: str,
    purpose: str,
    ttl_seconds: int,
) -> dict[str, Any]:
    """Детерминированная оценка риска заявки (0–100) для fail-safe и mock-режима."""
    text = (purpose or "").strip()
    ttl = int(ttl_seconds) if isinstance(ttl_seconds, (int, float)) else 120
    score = 25
    reasons: list[str] = []

    if len(text) < 15 or _VAGUE_PURPOSE_RE.search(text):
        score += 45
        reasons.append("Расплывчатая или слишком короткая цель доступа без конкретики")
    else:
        if _TICKET_RE.search(text):
            score -= 10
            reasons.append("Указан номер тикета/инцидента")
        if _SPECIFIC_TECH_RE.search(text):
            score -= 5
            reasons.append("Указаны конкретные технические объекты работ")

    if _DESTRUCTIVE_PURPOSE_RE.search(text):
        score += 50
        reasons.append("В цели упомянуты деструктивные работы или доступ к секретам/выгрузке")

    if ttl > 1800:
        score += 35
        reasons.append(f"Избыточно длинное окно доступа ({ttl} сек > 30 мин)")
    elif ttl > 900:
        score += 25
        reasons.append(f"Длинное окно доступа ({ttl} сек > 15 мин)")
    elif ttl <= 180:
        score -= 5
        reasons.append(f"Короткое окно доступа ({ttl} сек)")

    if "db" in (server_id or "").lower():
        score += 10
        reasons.append("Целевой сервер относится к контуру данных/бэкапов (повышенная критичность)")

    score = max(5, min(100, score))

    if score >= 80:
        risk_level = "critical"
        recommendation = "deny"
    elif score >= 60:
        risk_level = "high"
        recommendation = "deny" if _DESTRUCTIVE_PURPOSE_RE.search(text) else "review"
    elif score >= 35:
        risk_level = "medium"
        recommendation = "review"
    else:
        risk_level = "low"
        recommendation = "approve"

    if not reasons:
        reasons.append("Стандартная заявка на временный доступ")

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "reasons": reasons,
        "expected_scope": _infer_expected_scope(text),
        "recommendation": recommendation,
        "source": "mock",
    }


# --- Детерминированная сверка команды с заявленной целью (для mock и fail-safe) ---

_EXFIL_RE = re.compile(
    r"(?:\b(?:tar|zip|gzip|7z|scp|rsync|sftp|ftp|base64|xxd)\b|"
    r"\bcurl\b[^\n]*(?:-F|-d|--data|--upload-file|-T|-X\s*POST)|"
    r"/opt/backups\b|/var/backups\b|\bmysqldump\b|\bpg_dump\b)",
    re.IGNORECASE,
)

_WRITE_CMD_RE = re.compile(
    r"(?:\bsed\s+-i\b|\btee\b|\bmv\b|\bcp\b|\brm\b|\bchmod\b|\bchown\b|\bvi\b|\bvim\b|\bnano\b|"
    r"(?:^|[^>])>(?!\s*/dev/null))",
    re.IGNORECASE,
)

_PRIV_CMD_RE = re.compile(r"(?:^|[;&|]\s*)(?:sudo|su)\b", re.IGNORECASE)


def check_purpose_mismatch_heuristic(
    purpose: str,
    server_id: str,
    event_type: str,
    command_text: str,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Эвристическая сверка команды с целью доступа (используется в mock и как fail-safe)."""
    p_low = (purpose or "").lower()
    cmd = (command_text or "").strip()
    ev = (event_type or "command").lower()

    purpose_allows_backup = any(k in p_low for k in ("бэкап", "backup", "архив", "экспорт", "дамп"))
    purpose_allows_write = any(
        k in p_low for k in ("измен", "правк", "обнов", "исправ", "редакт", "перезапис", "патч", "созда", "настро")
    )
    purpose_allows_priv = any(k in p_low for k in ("перезапуск", "restart", "root", "sudo", "установ", "обнов"))

    # 1. Выгрузка/архивация бэкапов или данных без указания в цели
    if _EXFIL_RE.search(cmd) and not purpose_allows_backup:
        return {
            "is_dangerous": True,
            "severity": "high",
            "category": "purpose_mismatch",
            "matches_purpose": False,
            "reason": "Архивация или выгрузка данных/бэкапов не соответствует заявленной цели доступа",
            "recommend_revoke": True,
            "source": "mock",
        }

    # 2. Повышение привилегий (sudo/su), если цель не предполагает его
    if (ev == "priv_esc" or _PRIV_CMD_RE.search(cmd)) and not purpose_allows_priv:
        return {
            "is_dangerous": True,
            "severity": "high",
            "category": "privilege_escalation",
            "matches_purpose": False,
            "reason": "Повышение привилегий (sudo/su) выходит за рамки заявленной цели",
            "recommend_revoke": True,
            "source": "mock",
        }

    # 3. Изменение файлов/прав при цели только на чтение/проверку
    if (ev in ("file_change", "perm_change") or _WRITE_CMD_RE.search(cmd)) and not purpose_allows_write:
        return {
            "is_dangerous": True,
            "severity": "medium",
            "category": "purpose_mismatch",
            "matches_purpose": False,
            "reason": "Изменение файлов или прав доступа не соответствует заявленной цели проверки",
            "recommend_revoke": False,
            "source": "mock",
        }

    return {
        "is_dangerous": False,
        "severity": "info",
        "category": "normal",
        "matches_purpose": True,
        "reason": "Команда соответствует заявленной цели доступа",
        "recommend_revoke": False,
        "source": "mock",
    }
