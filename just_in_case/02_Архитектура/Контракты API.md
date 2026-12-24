# Контракты API v1.0 (Задание 5: Временный доступ к Linux-серверам)

> Зафиксировано **ЧАТ-0 ШТАБ** в `11:35`. Меняет только Штаб.
> По этому документу **ЧАТ-1 (Backend)**, **ЧАТ-2 (AI)**, **ЧАТ-3 (Frontend)** и **ЧАТ-4 (QA)** работают параллельно!

- **Базовый URL API:** `http://localhost:8000`
- **URL для Linux-контейнеров к серверу:** `http://host.docker.internal:8000` (заголовок `X-Node-Token: <INTERNAL_NODE_TOKEN>`)
- **UI (Streamlit):** `http://localhost:8501`

---

## 1. Справочники по умолчанию (сиды при старте)

### Пользователи (`GET /users`)
```json
[
  {"id": "admin_ivan", "name": "Иван Петров (Системный администратор)", "role": "admin"},
  {"id": "admin_askar", "name": "Аскар Нурланов (DevOps-инженер)", "role": "admin"},
  {"id": "sec_dana", "name": "Дана Серикова (Офицер ИБ — Одобряющий)", "role": "approver"},
  {"id": "lead_timur", "name": "Тимур Алиев (Руководитель ИТ — Одобряющий)", "role": "approver"}
]
```
> **Правило 4 глаз:** одобрять/отклонять заявку может только пользователь с `role == "approver"` и `approver_user != grant.admin_user` (иначе HTTP `403`).

### Целевые Linux-серверы (`GET /servers`)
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

- **Статусы `Grant`:**
  - `pending` — ожидает одобрения вторым лицом
  - `active` — одобрен, выдан временный SSH-сертификат, срок не истёк
  - `denied` — отклонён вторым лицом
  - `expired` — срок `expires_at` истёк (сертификат недействителен, активная сессия принудительно завершена)
  - `revoked` — принудительно отозван офицером ИБ (активная сессия убита)
  - `completed` — досрочно закрыт самим администратором

- **Типы событий журнала `event_type`:**
  - `grant_requested`, `grant_approved`, `grant_denied`, `grant_expired`, `grant_revoked`, `grant_completed`
  - `session_start`, `session_end`, `session_killed`, `ssh_login_denied`
  - `command` — введённая команда администратора
  - `process_exec` — запуск программы / бинарника
  - `file_change` — создание, изменение или удаление файла
  - `perm_change` — изменение прав доступа (`chmod`) или владельца (`chown`)
  - `priv_esc` — повышение привилегий (`sudo`, `su`, `chmod +s`)
  - `dangerous_alert` — выявлена опасная команда или нарушение цели

---

## 3. Эндпоинты HTTP API и точные JSON-схемы

### Формат ошибок (`400`, `403`, `404`)
```json
{"detail": "Понятное сообщение на русском языке"}
```

### `GET /health`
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

### `POST /requests` — запрос временного доступа администратором
- **Запрос:**
```json
{
  "admin_user": "admin_ivan",
  "server_id": "srv-web-01",
  "ttl_seconds": 90,
  "purpose": "Проверка конфигурации /etc/app/app.conf и статуса веб-службы по тикету INC-204"
}
```
_(Допустимый `ttl_seconds`: от `30` до `3600` сек; для демо на защите используем `60` или `120` сек.)_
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
- Параметры `GET /grants`: `?status=pending&admin_user=admin_ivan&server_id=srv-web-01` (все опциональны).
- Возвращает список объектов `Grant` (или один `Grant`). **Приватный ключ здесь НИКОГДА не возвращается.** Поле `remaining_seconds` пересчитывается сервером на лету (и если `status == "active"` при `now >= expires_at`, сервер сразу переводит грант в `expired`).

### `POST /grants/{grant_id}/approve` — одобрение вторым лицом и выпуск SSH-сертификата
- **Запрос:**
```json
{
  "approver_user": "sec_dana",
  "comment": "Одобрено на 90 сек под тикет INC-204"
}
```
- **Что делает сервер:** проверяет `approver_user != admin_user` и роль `approver`, генерирует пару `ed25519` и подписывает сертификат через `ssh-keygen -s ca_key -I <grant_id> -n <server_id> -V -5s:+<ttl_seconds>s -O "force-command=/usr/local/bin/jit_recorder.py --grant-id <grant_id> --admin <admin_user> --server <server_id> --expires <expires_unix>"`.
- **Ответ `200`:** обновлённый объект `Grant` со `status: "active"`, заполненными `valid_from`, `expires_at`, `remaining_seconds`, `cert_key_id`, `cert_principal`.

### `POST /grants/{grant_id}/deny` — отклонение заявки
- **Запрос:** `{"approver_user": "sec_dana", "reason": "Не указан номер инцидента"}` → возвращает `Grant` (`status: "denied"`).

### `GET /grants/{grant_id}/credentials` — получение временного SSH-сертификата для входа
- Доступно **только** при `status == "active"` и `remaining_seconds > 0` (иначе HTTP `403`).
- **Ответ `200`:**
```json
{
  "grant_id": "g_1a2b3c",
  "server_id": "srv-web-01",
  "host": "localhost",
  "ssh_port": 2221,
  "ssh_user": "jitadmin",
  "expires_at": "2026-12-24T06:41:30Z",
  "remaining_seconds": 85,
  "key_path": "d:/just_in_time_case/project/data/certs/g_1a2b3c/id_ed25519",
  "cert_path": "d:/just_in_time_case/project/data/certs/g_1a2b3c/id_ed25519-cert.pub",
  "certificate_pub": "ssh-ed25519-cert-v01@openssh.com AAAA...",
  "cert_details": "Type: ssh-ed25519-cert-v01@openssh.com user certificate\nKey ID: \"g_1a2b3c\"\nValid: from ... to ...\nPrincipals: srv-web-01",
  "ssh_command": "ssh -i \"d:/just_in_time_case/project/data/certs/g_1a2b3c/id_ed25519\" -o CertificateFile=\"d:/just_in_time_case/project/data/certs/g_1a2b3c/id_ed25519-cert.pub\" -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL -p 2221 jitadmin@localhost"
}
```

### `POST /grants/{grant_id}/exec` — выполнение команды на Linux-сервере по сертификату (для веб-консоли UI и автотестов)
- **Запрос:** `{"command": "cat /etc/app/app.conf"}`
- **Важно для демо истечения срока:** сервер реально подключается к целевому контейнеру по SSH с использованием выданного ключа и сертификата `g_1a2b3c`! Если срок сертификата истёк (или сертификат отвергнут `sshd`), сервер логирует в журнал `ssh_login_denied` с реальным ответом OpenSSH и возвращает **HTTP `403`** `{"detail": "Вход отклонён сервером OpenSSH: срок действия временного SSH-сертификата истёк (Permission denied)"}`!
- **Ответ `200` (при активном сертификате):**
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
- `revoke`: запрос `{"actor": "sec_dana", "reason": "Опасная активность"}` → переводит в `revoked`, мгновенно завершает активную SSH-сессию на Linux-сервере и удаляет/инвалидирует доступ.
- `complete`: запрос `{"actor": "admin_ivan"}` → досрочное завершение `completed` + закрытие активной сессии.

### `GET /events` — поиск по централизованному журналу аудита
- **Фильтры query string (все опциональны, комбинируются через `AND`):**
  - `admin_user` — фильтр по администратору (точное или частичное совпадение)
  - `server_id` — фильтр по серверу (`srv-web-01`, `srv-db-01`)
  - `time_from` — начало интервала ISO-8601 (или `YYYY-MM-DDTHH:MM:SS`)
  - `time_to` — конец интервала ISO-8601
  - `command_query` — подстрока в поле `command_text` или `details`
  - `event_type` — тип события (`command`, `process_exec`, `file_change`, `perm_change`, `priv_esc`, и т.д.)
  - `only_dangerous` — `true` / `false`
  - `grant_id` — фильтр по конкретной сессии/доступу
  - `limit` — по умолчанию `200`
- **Ответ `200`:** массив объектов `Event`:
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
    "prev_hash": "5d41402abc4b2a76b9719d911017c592...",
    "entry_hash": "7d793037a0760186574b0282f2f435e7..."
  }
]
```

### `GET /alerts` — список уведомлений об опасных командах и инцидентах
- Возвращает последние опасные события (`is_dangerous == true`, `session_killed`, `tamper_detected`) для блока уведомлений в панели администратора.

### `GET /sessions/{grant_id}/recording` — запись терминальной сессии для воспроизведения
```json
{
  "grant_id": "g_1a2b3c",
  "admin_user": "admin_ivan",
  "server_id": "srv-web-01",
  "purpose": "Проверка конфигурации /etc/app/app.conf",
  "started_at": "2026-12-24T06:40:10Z",
  "ended_at": "2026-12-24T06:41:10Z",
  "frame_count": 12,
  "frames": [
    {"t": 0.0, "stream": "o", "data": "[JIT] Вход выполнен: admin_ivan@srv-web-01 (TTL: 90s)\r\n"},
    {"t": 1.4, "stream": "i", "data": "cat /etc/app/app.conf\n"},
    {"t": 1.5, "stream": "o", "data": "APP_ENV=production\r\nPORT=8080\r\n"}
  ],
  "asciicast": "{\"version\": 2, \"width\": 100, \"height\": 26, \"timestamp\": 1735022410}\n[0.0, \"o\", \"...\"]"
}
```

### `GET /audit/verify`, `POST /demo/tamper`, `POST /demo/restore` — защита журнала цепочкой хешей
- **`GET /audit/verify`** пересчитывает с нуля цепочку SHA-256 по всем записям журнала:
```json
{
  "valid": false,
  "total_records": 18,
  "checked_records": 18,
  "last_hash": "9f86d08188...",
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
_(При удалении строки из SQLite возвращает `error_type: "record_deleted"` с указанием пропущенного `seq_no` и разрыва `prev_hash`!)_
- **`POST /demo/tamper`** (для живой демонстрации жюри изменения или удаления записи прямо в SQLite):
  - Запрос: `{"mode": "modify", "seq_no": 15, "new_command_text": "ls -la"}` или `{"mode": "delete", "seq_no": 15}`.
  - Перед изменением сохраняет снапшот в `project/data/audit_backup.json` и выполняет прямой `UPDATE` или `DELETE` в SQLite в обход хеш-функции.
- **`POST /demo/restore`** — восстанавливает исходные записи из `audit_backup.json` после показа жюри.

### `GET /grants/{grant_id}/report` — сводный Markdown-отчёт по сессии
- Ответ `200`: `{"grant_id": "g_1a2b3c", "report_markdown": "# Отчёт аудита сессии g_1a2b3c\n..."}`.

### Внутренние эндпоинты для Linux-узлов (`jit_recorder.py` → Backend)
Защищены заголовком `X-Node-Token` (значение `INTERNAL_NODE_TOKEN` из `.env`, по умолчанию `jit-node-secret-2026`):
- `POST /internal/events` — пакет или одиночное событие (`grant_id`, `admin_user`, `server_id`, `event_type`, `command_text`, `details`)
- `POST /internal/session-chunks` — чанки записи терминала (`grant_id`, `frames`: `[{"t": 1.2, "stream": "o", "data": "..."}]`)
- `GET /internal/grants/{grant_id}/check` — ответ `{"active": true, "remaining_seconds": 42}` или `{"active": false, "reason": "expired"}` (сторожевой поток `jit_recorder.py` опрашивает раз в 2 сек и при `active == false` мгновенно убивает шелл!).

---

## 4. Контракт между ЧАТ-1 (Backend) и ЧАТ-2 (`project/app/ai/`)

Модуль `project/app/ai/__init__.py` экспортирует 3 функции (чистый Python, никогда не бросают исключений наружу — внутри `try/except` с автоматическим `mock-fallback`):

1. `evaluate_access_request(admin_user: str, server_id: str, purpose: str, ttl_seconds: int) -> dict`
   - Возвращает `{"risk_score": int, "risk_level": str, "reasons": list[str], "expected_scope": list[str], "recommendation": str, "source": str}`.
2. `analyze_command_event(purpose: str, server_id: str, event_type: str, command_text: str, details: dict | None = None) -> dict`
   - Возвращает `{"is_dangerous": bool, "severity": str, "category": str, "matches_purpose": bool, "reason": str, "recommend_revoke": bool, "source": str}`.
3. `generate_session_report(grant: dict, events: list[dict]) -> str`
   - Возвращает готовый Markdown-текст отчёта на русском языке.
