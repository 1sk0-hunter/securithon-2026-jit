# Контракты API v1.0 (Задание 5: Временный доступ к Linux-серверам)

> Зафиксировано **ЧАТ-0 ШТАБ** (актуализировано в `11:50`). Меняет **только Штаб**.
> Главный документ параллельной разработки для **ЧАТ-1 (Backend)**, **ЧАТ-2 (AI)**, **ЧАТ-3 (Frontend)** и **ЧАТ-4 (QA)**.

- **Базовый URL API:** `http://localhost:8000`
- **URL для Linux-контейнеров к серверу:** `http://host.docker.internal:8000` (заголовок `X-Node-Token: <INTERNAL_NODE_TOKEN>`, по умолчанию `jit-node-secret-2026`)
- **UI (Streamlit):** `http://localhost:8501`

---

## 1. Справочники по умолчанию

### `GET /users` — список пользователей
- **Ответ `200`:**
```json
[
  {"id": "admin_ivan", "name": "Иван Петров (Системный администратор)", "role": "admin"},
  {"id": "admin_askar", "name": "Аскар Нурланов (DevOps-инженер)", "role": "admin"},
  {"id": "sec_dana", "name": "Дана Серикова (Офицер ИБ — Одобряющий)", "role": "approver"},
  {"id": "lead_timur", "name": "Тимур Алиев (Руководитель ИТ — Одобряющий)", "role": "approver"}
]
```
> **Правило 4 глаз:** одобрять/отклонять заявку может только пользователь с `role == "approver"` и `approver_user != grant.admin_user` (иначе `HTTP 403`).

### `GET /servers` — список защищаемых Linux-серверов
- **Ответ `200`:**
```json
[
  {
    "id": "srv-web-01",
    "name": "srv-web-01 (Prod Web Linux)",
    "host": "localhost",
    "ssh_port": 2221,
    "ssh_user": "jitadmin",
    "description": "Веб-сервер приложений (/etc/app, /var/www)",
    "online": true
  },
  {
    "id": "srv-db-01",
    "name": "srv-db-01 (Prod Config & Data Linux)",
    "host": "localhost",
    "ssh_port": 2222,
    "ssh_user": "jitadmin",
    "description": "Сервер конфигураций и бэкапов (/etc/db, /opt/backups)",
    "online": true
  }
]
```

---

## 2. Статусы доступа (`Grant.status`) и типы событий (`Event.event_type`)

- **Статусы `Grant`:** `pending` · `active` · `denied` · `expired` · `revoked` · `completed`
- **Типы событий `event_type`:**
  - Жизненный цикл доступа: `grant_requested`, `grant_approved`, `grant_denied`, `grant_expired`, `grant_revoked`, `grant_completed`
  - Сессии: `session_start`, `session_end`, `session_killed`, `ssh_login_denied`
  - Действия администратора на Linux-сервере (все 4 обязательные категории ТЗ + алерты):
    - `command` — введённая команда администратора
    - `process_exec` — запуск программы / процесса
    - `file_change` — создание, изменение или удаление файла
    - `perm_change` — изменение прав доступа (`chmod`) или владельца (`chown`)
    - `priv_esc` — повышение привилегий (`sudo`, `su`, `chmod +s`)
    - `dangerous_alert` — выявлена опасная команда или отклонение от заявленной цели

---

## 3. Эндпоинты HTTP API и точные JSON-схемы

### Единый формат ошибок (`400`, `403`, `404`)
```json
{"detail": "Понятное сообщение на русском языке"}
```

### `GET /health`
- **Ответ `200`:**
```json
{
  "status": "ok",
  "llm_mode": "live",
  "ca_ready": true,
  "audit_chain_valid": true,
  "active_grants": 1,
  "unread_alerts": 0
}
```

### `POST /requests` — создание заявки на временный доступ
- **Запрос:**
```json
{
  "admin_user": "admin_ivan",
  "server_id": "srv-web-01",
  "ttl_seconds": 90,
  "purpose": "Проверка конфигурации /etc/app/app.conf и статуса веб-службы по тикету INC-204"
}
```
_(Допустимый `ttl_seconds`: `20..3600`; на 2-минутном демо запускаем `60` сек — пока спикер показывает журнал и плеер, к `1:20` TTL истекает сам без пустой паузы на сцене!)_
- **Ответ `200` (объект `Grant`):**
```json
{
  "id": "g_1a2b3c",
  "admin_user": "admin_ivan",
  "server_id": "srv-web-01",
  "ttl_seconds": 90,
  "purpose": "Проверка конфигурации /etc/app/app.conf и статуса веб-службы по тикету INC-204",
  "status": "pending",
  "risk": {
    "risk_score": 20,
    "risk_level": "low",
    "reasons": ["Точная инженерная цель с номером тикета", "Короткое окно доступа (90 сек)"],
    "expected_scope": ["config_read", "service_check"],
    "recommendation": "approve",
    "source": "llm"
  },
  "created_at": "2026-12-24T06:40:00Z",
  "approved_by": null,
  "approved_at": null,
  "valid_from": null,
  "expires_at": null,
  "remaining_seconds": 0,
  "cert_key_id": null,
  "cert_principal": null,
  "closed_reason": null
}
```

### `GET /grants` и `GET /grants/{grant_id}`
- **Query-параметры `GET /grants`:** `?status=pending&admin_user=admin_ivan&server_id=srv-web-01` (все опциональны).
- **Ответ `200`:** массив объектов `Grant` (для `/grants`) или один объект `Grant` (для `/grants/{grant_id}`). Приватный ключ здесь **никогда** не возвращается. Сервер пересчитывает `remaining_seconds` на лету и при `now >= expires_at` автоматически переводит `active → expired`.

### `POST /grants/{grant_id}/approve` — одобрение вторым лицом и выпуск OpenSSH-сертификата
- **Запрос:**
```json
{
  "approver_user": "sec_dana",
  "comment": "Одобрено на 90 сек под тикет INC-204"
}
```
- **Логика сервера:** проверяет роль `approver` и `approver_user != admin_user`, генерирует временную пару `ed25519` и выпускает сертификат `ssh-keygen -s ca_key -I <grant_id> -n <server_id> -V -5s:+<ttl_seconds>s -O "force-command=/usr/local/bin/jit_recorder.py --grant-id <grant_id> --admin <admin_user> --server <server_id> --expires <expires_unix>"`.
- **Ответ `200`:**
```json
{
  "id": "g_1a2b3c",
  "admin_user": "admin_ivan",
  "server_id": "srv-web-01",
  "ttl_seconds": 90,
  "purpose": "Проверка конфигурации /etc/app/app.conf и статуса веб-службы по тикету INC-204",
  "status": "active",
  "risk": {
    "risk_score": 20,
    "risk_level": "low",
    "reasons": ["Точная инженерная цель с номером тикета"],
    "expected_scope": ["config_read", "service_check"],
    "recommendation": "approve",
    "source": "llm"
  },
  "created_at": "2026-12-24T06:40:00Z",
  "approved_by": "sec_dana",
  "approved_at": "2026-12-24T06:40:05Z",
  "valid_from": "2026-12-24T06:40:00Z",
  "expires_at": "2026-12-24T06:41:35Z",
  "remaining_seconds": 90,
  "cert_key_id": "g_1a2b3c",
  "cert_principal": "srv-web-01",
  "closed_reason": null
}
```

### `POST /grants/{grant_id}/deny` — отклонение заявки
- **Запрос:**
```json
{"approver_user": "sec_dana", "reason": "Не указан номер инцидента"}
```
- **Ответ `200`:** объект `Grant` со `"status": "denied"` и `"closed_reason": "Не указан номер инцидента"`.

### `GET /grants/{grant_id}/credentials` — выдача временного SSH-сертификата
- Доступно только при `status == "active"` и `remaining_seconds > 0` (иначе `HTTP 403`).
- **Ответ `200`:**
```json
{
  "grant_id": "g_1a2b3c",
  "server_id": "srv-web-01",
  "host": "localhost",
  "ssh_port": 2221,
  "ssh_user": "jitadmin",
  "expires_at": "2026-12-24T06:41:35Z",
  "remaining_seconds": 85,
  "key_path": "d:/just_in_time_case/project/data/certs/g_1a2b3c/id_ed25519",
  "cert_path": "d:/just_in_time_case/project/data/certs/g_1a2b3c/id_ed25519-cert.pub",
  "certificate_pub": "ssh-ed25519-cert-v01@openssh.com AAAA...",
  "cert_details": "Type: ssh-ed25519-cert-v01@openssh.com user certificate\nKey ID: \"g_1a2b3c\"\nValid: from 2026-12-24T11:40:00 to 2026-12-24T11:41:35\nPrincipals: \n        srv-web-01",
  "ssh_command": "ssh -i \"d:/just_in_time_case/project/data/certs/g_1a2b3c/id_ed25519\" -o CertificateFile=\"d:/just_in_time_case/project/data/certs/g_1a2b3c/id_ed25519-cert.pub\" -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL -p 2221 jitadmin@localhost"
}
```

### `POST /grants/{grant_id}/exec` — выполнение команды на Linux-сервере по сертификату
- **Запрос:**
```json
{"command": "cat /etc/app/app.conf"}
```
- **Реальная проверка сертификата:** Backend вызывает настоящий `ssh` к контейнеру с сертификатом `g_1a2b3c`. Если TTL истёк или доступ отозван, пишет в журнал `ssh_login_denied` и возвращает **`HTTP 403`**:
```json
{"detail": "Вход отклонён сервером OpenSSH: срок действия временного SSH-сертификата истёк (Permission denied)"}
```
- **Ответ `200` (при действующем сертификате):**
```json
{
  "grant_id": "g_1a2b3c",
  "command": "cat /etc/app/app.conf",
  "exit_code": 0,
  "stdout": "APP_ENV=production\nPORT=8080\n",
  "stderr": "",
  "remaining_seconds": 62,
  "analysis": {
    "is_dangerous": false,
    "severity": "info",
    "category": "normal",
    "matches_purpose": true,
    "reason": "Чтение конфигурации соответствует заявленной цели",
    "recommend_revoke": false,
    "source": "llm"
  }
}
```

### `POST /grants/{grant_id}/revoke` и `POST /grants/{grant_id}/complete`
- **`POST /grants/{grant_id}/revoke` — запрос:** `{"actor": "sec_dana", "reason": "Опасная команда"}` → **ответ `200`:** объект `Grant` (`"status": "revoked"`), активная сессия на контейнере принудительно убивается.
- **`POST /grants/{grant_id}/complete` — запрос:** `{"actor": "admin_ivan"}` → **ответ `200`:** объект `Grant` (`"status": "completed"`), сессия закрывается досрочно.

### `GET /events` — поиск по централизованному журналу аудита
- **Query-фильтры (все опциональны, `AND`):** `admin_user`, `server_id`, `time_from`, `time_to`, `command_query`, `event_type`, `only_dangerous` (`true`/`false`), `grant_id`, `limit` (по умолчанию `200`).
- **Ответ `200`:**
```json
[
  {
    "id": 15,
    "seq_no": 15,
    "ts": "2026-12-24T06:40:22Z",
    "grant_id": "g_1a2b3c",
    "admin_user": "admin_ivan",
    "server_id": "srv-web-01",
    "event_type": "perm_change",
    "command_text": "chmod 777 /etc/app/app.conf",
    "details": {
      "path": "/etc/app/app.conf",
      "old_mode": "0644",
      "new_mode": "0777"
    },
    "is_dangerous": true,
    "severity": "critical",
    "alert_reason": "Ослабление прав конфигурационного файла до 0777",
    "prev_hash": "5d41402abc4b2a76b9719d911017c59200000000000000000000000000000000",
    "entry_hash": "7d793037a0760186574b0282f2f435e700000000000000000000000000000000"
  }
]
```

### `GET /alerts` — лента уведомлений об опасных командах и инцидентах
- **Ответ `200`:** массив объектов `Event` (где `is_dangerous == true` или `event_type` в `["dangerous_alert", "session_killed", "ssh_login_denied"]`), отсортированный по убыванию времени.

### `GET /sessions/{grant_id}/recording` — запись сессии для воспроизведения
- **Ответ `200`:**
```json
{
  "grant_id": "g_1a2b3c",
  "admin_user": "admin_ivan",
  "server_id": "srv-web-01",
  "purpose": "Проверка конфигурации /etc/app/app.conf",
  "started_at": "2026-12-24T06:40:10Z",
  "ended_at": "2026-12-24T06:41:10Z",
  "frame_count": 3,
  "frames": [
    {"t": 0.0, "stream": "o", "data": "[JIT] Вход выполнен: admin_ivan@srv-web-01 (TTL: 90s)\r\n"},
    {"t": 1.4, "stream": "i", "data": "cat /etc/app/app.conf\n"},
    {"t": 1.5, "stream": "o", "data": "APP_ENV=production\r\nPORT=8080\r\n"}
  ],
  "asciicast": "{\"version\": 2, \"width\": 100, \"height\": 26, \"timestamp\": 1735022410}\n[0.0, \"o\", \"[JIT] Вход выполнен...\"]"
}
```

### `GET /audit/verify`, `POST /demo/tamper`, `POST /demo/restore` — проверка целостности журнала
- **`GET /audit/verify` — ответ `200` (при обнаружении подделки):**
```json
{
  "valid": false,
  "total_records": 18,
  "checked_records": 18,
  "last_hash": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "errors": [
    {
      "seq_no": 15,
      "record_id": 15,
      "error_type": "hash_mismatch",
      "message": "Обнаружено несанкционированное изменение записи #15: хеш не совпадает с цепочкой",
      "expected_hash": "7d793037...",
      "actual_hash": "e3b0c442..."
    }
  ]
}
```
_(При удалении строки возвращает `"error_type": "record_deleted"` с номером удалённого `seq_no`.)_
- **`POST /demo/tamper` — запрос:**
```json
{"mode": "modify", "seq_no": 15, "new_command_text": "ls -la"}
```
_(или `{"mode": "delete", "seq_no": 15}`)_ → **ответ `200`:** `{"ok": true, "tampered_seq_no": 15, "mode": "modify"}`.
- **`POST /demo/restore` — запрос:** `{}` → **ответ `200`:** `{"ok": true, "restored_records": 18}`.

### `GET /grants/{grant_id}/report` — сводный ИИ-отчёт по сессии
- **Ответ `200`:**
```json
{
  "grant_id": "g_1a2b3c",
  "report_markdown": "# Отчёт аудита сессии g_1a2b3c\n\n- **Администратор:** admin_ivan..."
}
```

### Внутренние эндпоинты телеметрии (`jit_recorder.py` → Backend, заголовок `X-Node-Token`)
- **`POST /internal/events` — запрос:**
```json
{
  "grant_id": "g_1a2b3c",
  "admin_user": "admin_ivan",
  "server_id": "srv-web-01",
  "event_type": "command",
  "command_text": "chmod 777 /etc/app/app.conf",
  "details": {"cwd": "/home/jitadmin", "exit_code": 0}
}
```
→ **ответ `200`:** `{"ok": true, "seq_no": 15, "is_dangerous": true, "recommend_revoke": true}`.
- **`POST /internal/session-chunks` — запрос:**
```json
{
  "grant_id": "g_1a2b3c",
  "frames": [{"t": 1.4, "stream": "o", "data": "APP_ENV=production\r\n"}]
}
```
→ **ответ `200`:** `{"ok": true, "saved_frames": 1}`.
- **`GET /internal/grants/{grant_id}/check` — ответ `200`:**
```json
{"active": true, "remaining_seconds": 42, "reason": null}
```
_(или `{"active": false, "remaining_seconds": 0, "reason": "expired"}` — сигнал `jit_recorder.py` немедленно завершить PTY-сессию!)_

---

## 4. Интерфейс модуля `project/app/ai/` (контракт ЧАТ-1 ↔ ЧАТ-2)

Файл `project/app/ai/__init__.py` экспортирует ровно **3 чистые функции**. Никогда не выбрасывают необработанных исключений (внутри `try/except` с мгновенным `mock-fallback`).

```python
def evaluate_access_request(
    admin_user: str,
    server_id: str,
    purpose: str,
    ttl_seconds: int,
) -> dict:
    """Оценка риска заявки при создании POST /requests.
    Возвращает:
    {
        "risk_score": int,          # 0..100
        "risk_level": str,          # "low" | "medium" | "high" | "critical"
        "reasons": list[str],       # причины на русском
        "expected_scope": list[str],# ожидаемые категории действий
        "recommendation": str,      # "approve" | "review_carefully" | "deny"
        "source": str,              # "rules" | "llm" | "mock"
    }
    """

def analyze_command_event(
    purpose: str,
    server_id: str,
    event_type: str,
    command_text: str,
    details: dict | None = None,
) -> dict:
    """Проверка команды/события на опасность и соответствие заявленной цели.
    Возвращает:
    {
        "is_dangerous": bool,
        "severity": str,            # "info" | "warning" | "high" | "critical"
        "category": str,            # "normal" | "destructive" | "credential_access" | "perm_weakening" | "priv_esc" | "purpose_mismatch" | "log_tampering" | "backdoor"
        "matches_purpose": bool,
        "reason": str,              # объяснение на русском для журнала и алерта
        "recommend_revoke": bool,
        "source": str,              # "rules" | "llm" | "mock"
    }
    """

def generate_session_report(
    grant: dict,
    events: list[dict],
) -> str:
    """Генерирует сводный Markdown-отчёт аудита по завершённой/активной сессии на русском языке."""
```
