# CyberKorme JIT — Временный доступ и контроль администраторов Linux

Система временного привилегированного SSH-доступа (**Zero Standing Privileges**) к Linux-серверам с одобрением вторым лицом (правило 4 глаз), выпуском краткоживущих **OpenSSH-сертификатов**, принудительным обрывом сессии по истечении TTL, записью и воспроизведением терминала (`asciicast v2`), детекцией опасных команд и централизованным журналом на криптоцепочке **SHA-256**.

Разработано с нуля для **Securithon CyberKorme 2026** (Задание 5: *«Временный доступ и контроль действий администраторов»*).

> **Презентация (5 слайдов, 4 мин):** [PDF-версия](presentation/CyberKorme_JIT_5_slides.pdf) · [Интерактивная HTML-версия](presentation/index.html)

![CyberKorme Desk — Обзор доступа](presentation/assets/screenshots/01_overview.png)

---

## Возможности

- **Ноль постоянных прав на Linux:** в целевых контейнерах (`srv-web-01`, `srv-db-01`) отключены пароли (`PasswordAuthentication no`), `authorized_keys` (`AuthorizedKeysFile none`) и `PermitRootLogin no`. Вход возможен только по краткоживущему сертификату нашего OpenSSH CA (`TrustedUserCAKeys`).
- **Правило 4 глаз и привязка к серверу:** самоодобрение заявки жёстко блокируется сервером (`HTTP 403`). Имя узла зашито в `AuthorizedPrincipals` (`-n server_id`) — сертификат от `srv-web-01` физически не пустит на `srv-db-01`.
- **Неотключаемый контроль всех 4 категорий ТЗ:** в сертификат через `-O force-command` вшивается `/usr/local/bin/jit_recorder.py` — перехват работает и через веб-консоль, и через обычный `ssh.exe`. Фиксируются введённые команды (`command`), запуск программ (`process_exec`), изменения файлов и прав (`file_change`, `perm_change`) и повышение привилегий (`priv_esc` — `sudo`/`su`).
- **Детекция опасных команд + контроль цели (бонус 1):** двухслойный fail-safe анализатор (`app/ai/rules.py` `< 1 мс` + Gemini API `gemini-3.1-flash-lite` с автоматическим `mock-fallback`). ИИ может только ужесточить вердикт, шлёт алерты в панель и опционально в Telegram.
- **Принудительный обрыв активной сессии (бонус 2):** сторожевой поток проверяет статус и TTL каждые 2 секунды; при истечении срока или отзыве (`Revoke`) активная сессия принудительно завершается (`SIGHUP`/`SIGKILL`), а повторный вход отклоняется `sshd` (`Permission denied`).
- **Журнал на цепочке SHA-256 и плеер сессий:** поиск по 4 полям (администратор, сервер, время, команда), покадровое воспроизведение терминала (`asciicast v2`), выгрузка `.md`-отчёта и проверка целостности `GET /audit/verify`, обнаруживающая и `UPDATE`, и `DELETE` любой записи (включая хвостовые, через `audit_meta`).

| SSH-консоль и алерты на опасные команды | Обнаружение подделки цепочки SHA-256 |
|---|---|
| ![SSH-консоль с алертами](presentation/assets/screenshots/03_ssh_console.png) | ![Детекция подделки SHA-256](presentation/assets/screenshots/05_sha256_tamper.png) |

---

## Архитектура

```mermaid
flowchart LR
    Admin["Админ (Web UI / ssh.exe)"] -->|"1. Запрос (сервер + TTL + цель)"| API["FastAPI + OpenSSH CA (:8000)"]
    Approver["Офицер ИБ (4 глаза)"] -->|"2. Одобрение (HTTP 403 при самоодобрении)"| API
    API -->|"3. ssh-keygen -s jit_ca"| Cert["OpenSSH-сертификат<br/>(-V -5s:+TTL, -n server_id, force-command)"]
    Admin -->|"4. Вход SSH"| Node1["srv-web-01 (:2221)"]
    Admin -->|"4. Вход SSH"| Node2["srv-db-01 (:2222)"]
    Node1 -->|"jit_recorder.py (X-Node-Token)"| API
    Node2 -->|"jit_recorder.py (X-Node-Token)"| API
    API --> DB["SQLite: audit_events + session_chunks<br/>(цепочка SHA-256 + audit_meta)"]
    API --> AI["app/ai: rules.py + Gemini API / mock-fallback"]
    Desk["CyberKorme Desk (/desk/)"] <--> API
```

---

## Быстрый старт (Windows PowerShell)

```powershell
# 1. Виртуальное окружение и зависимости
cd project
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt

# 2. Конфигурация и запуск целевых Linux-контейнеров (srv-web-01:2221, srv-db-01:2222)
Copy-Item .env.example .env -ErrorAction SilentlyContinue
docker compose up -d --build

# 3. Чистый сброс стенда и запуск Backend + панели CyberKorme Desk
.\.venv\Scripts\python.exe reset_demo.py
.\.venv\Scripts\python.exe -m uvicorn ui.desk_app:app --host 127.0.0.1 --port 8000
```

- **Основная панель (CyberKorme Desk):** `http://127.0.0.1:8000/desk/`
- **Swagger / OpenAPI:** `http://127.0.0.1:8000/docs`
- **Резервная панель (Streamlit, в отдельном окне):**
  ```powershell
  cd project ; .\.venv\Scripts\python.exe -m streamlit run ui/app.py --server.port 8501
  ```

---

## Переменные окружения (`project/.env`)

| Переменная | По умолчанию | Назначение |
|---|---|---|
| `API_PORT` | `8000` | Порт FastAPI-сервера |
| `INTERNAL_NODE_TOKEN` | задаётся в `.env` | Токен `X-Node-Token` для телеметрии с Linux-узлов |
| `LLM_MODE` | `mock` | `live` (запросы к `LLM_BASE_URL` с `mock-fallback`) или `mock` (офлайн) |
| `LLM_BASE_URL` | `https://generativelanguage.googleapis.com/v1beta/openai` | OpenAI-совместимый эндпоинт LLM |
| `LLM_MODEL` | `gemini-3.1-flash-lite` | Имя модели анализа рисков и команд |
| `GEMINI_API_KEY` / `LLM_API_KEY` | пусто | Ключ API (хранится только локально в `.env`, в Git не коммитится) |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | пусто | Опциональная отправка карточек тревог в Telegram |

---

## Тестирование

```powershell
cd project

# Юнит-тесты хеш-цепи SHA-256, правил опасных команд, fail-safe и статической безопасности (19/19 PASS)
.\.venv\Scripts\python.exe -m pytest tests\test_security_and_chain.py -v

# Сквозной E2E-прогон всех этапов защиты на живом OpenSSH и FastAPI (13/13 PASS)
.\.venv\Scripts\python.exe tests\e2e_smoke.py --api-url http://127.0.0.1:8000 --ttl 90
```

---

## Структура репозитория

```text
.
├── README.md
├── presentation/                   # 5-слайдовая презентация (PDF + офлайн HTML + скриншоты)
│   ├── CyberKorme_JIT_5_slides.pdf
│   ├── index.html
│   └── assets/
└── project/
    ├── app/
    │   ├── main.py                 # FastAPI REST API (заявки, 4 глаза, exec, аудит, tamper/restore)
    │   ├── ca.py                   # Центр сертификации OpenSSH (ssh-keygen)
    │   ├── db.py                   # SQLite-журнал, цепочка SHA-256, audit_meta, verify_audit_chain
    │   ├── ssh_client.py           # Клиент OpenSSH для выполнения команд по временному сертификату
    │   ├── notifier.py             # Опциональные уведомления в Telegram
    │   ├── ai_bridge.py            # Интеграция движка анализа с FastAPI
    │   ├── config.py               # Конфигурация и справочники пользователей/серверов
    │   └── ai/
    │       ├── rules.py            # Детерминированные правила опасных команд (<1 мс)
    │       └── engine.py           # Клиент Gemini / OpenAI-compatible API + mock-fallback
    ├── docker/                     # Alpine OpenSSH-контейнеры (srv-web-01, srv-db-01)
    │   ├── Dockerfile
    │   ├── sshd_config             # PasswordAuthentication no, AuthorizedKeysFile none, CA only
    │   ├── entrypoint.sh           # AuthorizedPrincipals = SERVER_ID
    │   └── jit_recorder.py         # Неотключаемый агент записи PTY/FS/sudo и сторож TTL-kill
    ├── ui/
    │   ├── desk_app.py             # FastAPI-обёртка панели CyberKorme Desk (/desk/, строгий CSP)
    │   ├── desk/                   # Основная панель (HTML/CSS/JS, локальные шрифты и SVG)
    │   ├── app.py                  # Резервная панель Streamlit (:8501)
    │   ├── theme.py                # Дизайн-система Streamlit
    │   └── mock_api.py             # Офлайн-мок для Streamlit
    ├── tests/
    │   ├── test_security_and_chain.py
    │   └── e2e_smoke.py
    ├── docker-compose.yml
    ├── reset_demo.py               # Полный сброс БД, сертификатов и тестовых файлов в контейнерах
    ├── requirements.txt
    └── .env.example
```

---

## Команда

- **Ислам** — Backend, OpenSSH CA, Docker-стенд, модуль анализа ИБ, автотесты.
- **Исламбек** — UI CyberKorme Desk, Streamlit-панель, защита и презентация.
