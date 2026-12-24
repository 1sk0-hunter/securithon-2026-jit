# CyberKorme JIT SSH Bastion (Задание 5)

Система временного привилегированного доступа к Linux-серверам (**Zero Standing Privileges**) с одобрением вторым лицом (правило 4 глаз), выпуском краткоживущих **OpenSSH-сертификатов**, записью/воспроизведением сессий, выявлением опасных команд и централизованным журналом с защитой **цепочкой хешей SHA-256**.

Разработано с нуля для хакатона **Securithon CyberKorme 2026** (Задание 5: «Временный доступ и контроль действий администраторов»).

---

## Архитектура

```mermaid
flowchart LR
    Admin["Админ (UI / PowerShell)"] -->|"1. Запрос (сервер + TTL + цель)"| API["FastAPI + OpenSSH CA (:8000)"]
    Approver["Офицер ИБ (4 глаза)"] -->|"2. Одобрение (approver != admin)"| API
    API -->|"3. ssh-keygen -s jit_ca"| Cert["Временный OpenSSH-сертификат<br/>(-V -5s:+TTL, -n server_id, force-command)"]
    Admin -->|"4. Вход ssh / веб-консоль"| Node1["srv-web-01 (:2221)"]
    Admin -->|"4. Вход ssh / веб-консоль"| Node2["srv-db-01 (:2222)"]
    Node1 -->|"jit_recorder.py (X-Node-Token)"| API
    Node2 -->|"jit_recorder.py (X-Node-Token)"| API
    API --> DB["SQLite: audit_events + session_chunks<br/>(цепочка SHA-256 + audit_meta)"]
    API --> AI["app/ai: rules.py (<1 мс) + Ollama / mock"]
    UI["Streamlit UI (:8501)"] <--> API
```

### Ключевые механизмы безопасности
- **Нет постоянного доступа:** в `docker/sshd_config` отключены пароли (`PasswordAuthentication no`), `authorized_keys` (`AuthorizedKeysFile none`) и `PermitRootLogin no`. Разрешён только сертификат доверенного CA (`TrustedUserCAKeys`).
- **Привязка к серверу:** `AuthorizedPrincipalsFile /etc/ssh/principals/%u` содержит строго ID конкретного узла (`srv-web-01` или `srv-db-01`). Сертификат от одного сервера отвергается на другом.
- **Принудительная запись и обрыв по TTL:** в сертификат через `-O force-command` вшивается `/usr/local/bin/jit_recorder.py`, который фиксирует команды, процессы, изменения файлов/`chmod` и `sudo`, стримит кадры `asciicast v2` и раз в 2 сек проверяет срок/отзыв для принудительного завершения активной сессии.
- **Цепочка хешей SHA-256:** каждая запись журнала содержит `seq_no`, `prev_hash` и `entry_hash = SHA-256(...)`; таблица `audit_meta` фиксирует хвост цепочки. `GET /audit/verify` обнаруживает и **изменение** полей, и **удаление** любых строк (включая последние).
- **Fail-safe ИИ (`project/app/ai/`):** сначала работают детерминированные правила Linux (`rules.py`), затем опциональная смысловая сверка с целью через OpenAI-совместимый API (`Ollama qwen2.5:3b`) с автоматическим `mock-fallback` (ИИ может только ужесточить вердикт, но не расширить права).

---

## Быстрый старт (Windows PowerShell, 3 команды)

```powershell
# 1. Виртуальное окружение и зависимости
cd project ; python -m venv .venv ; .\.venv\Scripts\activate ; pip install -r requirements.txt

# 2. Запуск Linux-контейнеров и FastAPI backend (в первом окне)
Copy-Item .env.example .env -ErrorAction SilentlyContinue ; docker compose up -d --build ; uvicorn app.main:app --host 0.0.0.0 --port 8000

# 3. Запуск панели управления Streamlit (во втором окне)
cd project ; .\.venv\Scripts\activate ; streamlit run ui/app.py
```

Открыть в браузере: `http://localhost:8501` · Swagger API: `http://localhost:8000/docs`.

> В сайдбаре UI есть тумблер **«Демо-офлайн режим (без сервера)»** — позволяет продемонстрировать все 4 вкладки (включая реальную проверку SHA-256 цепочки и подделку/восстановление) даже без запущенного backend.

---

## Переменные окружения (`project/.env`)

| Переменная | По умолчанию | Назначение |
|---|---|---|
| `API_PORT` | `8000` | Порт FastAPI-сервера |
| `INTERNAL_NODE_TOKEN` | задаётся в `.env` | Секрет заголовка `X-Node-Token` для телеметрии с Linux-узлов |
| `LLM_MODE` | `mock` | `live` (запросы к `LLM_BASE_URL` с `mock-fallback`) или `mock` (офлайн) |
| `LLM_BASE_URL` | `http://localhost:11434/v1` | OpenAI-совместимый эндпоинт (локальная Ollama или облако) |
| `LLM_MODEL` | `qwen2.5:3b` | Имя модели |
| `LLM_API_KEY` | пусто | Ключ API (для Ollama не требуется) |
| `API_URL` (для UI/тестов) | `http://localhost:8000` | Адрес backend для Streamlit UI и `e2e_smoke.py` |

---

## Автотесты и проверка безопасности

```powershell
# Юнит-тесты цепочки SHA-256, правил опасных команд, fail-safe и статических проверок кода
pytest project/tests/test_security_and_chain.py -v

# Сквозной сценарий защиты против работающего API и Linux-контейнеров
python project/tests/e2e_smoke.py --api-url http://localhost:8000 --ttl 30
```

---

## Структура `project/`

```text
project/
├── app/
│   ├── main.py          # FastAPI-сервер (см. Контракты API.md)
│   ├── config.py        # Настройки и справочники пользователей/серверов
│   ├── ca.py            # Центр сертификации OpenSSH (ssh-keygen)
│   ├── db.py            # SQLite-журнал, цепочка SHA-256, verify_audit_chain
│   └── ai/              # Б3: rules.py + engine.py (детектор угроз, отчёты)
├── docker/              # Alpine OpenSSH-контейнеры (srv-web-01, srv-db-01)
│   ├── Dockerfile
│   ├── sshd_config      # Запрет паролей, authorized_keys и root-логина
│   ├── entrypoint.sh    # Настройка AuthorizedPrincipals = SERVER_ID
│   └── jit_recorder.py  # Агент записи сессии и сторож TTL-kill
├── ui/
│   └── app.py           # Б4: Streamlit (4 вкладки под сценарий защиты)
├── tests/
│   ├── test_security_and_chain.py  # Б5: pytest (хеш-цепь, AI, 4 глаза, Red Team)
│   └── e2e_smoke.py                # Б5: сквозной прогон 7 шагов защиты
├── docker-compose.yml
├── requirements.txt
└── .env.example
```

## Статус компонентов и заметки по безопасности (Hardening)
- **Реализовано:** Б1 (каркас FastAPI, OpenSSH CA, SQLite SHA-256 журнал, Docker-стенд), Б3 (`app/ai/`), Б4 (`ui/app.py`), Б5 (автотесты + Red Team ревью), Б6 (слайды, сценарий, Q&A, README).
- **В работе (Б2):** полные эндпоинты управления грантами/телеметрией в `app/main.py` и PTY/FS/TTL-kill в `docker/jit_recorder.py`.
- **Замечания Red Team перед продом** (подробно в `just_in_case/05_Тесты/Red Team ревью.md`):
  1. Монтировать в контейнеры только публичный ключ `./data/ca/jit_ca.pub:/etc/ssh/ca/jit_ca.pub:ro`, а не весь каталог `./data/ca` (иначе `jit_ca` доступен из контейнера).
  2. Не хранить `INTERNAL_NODE_TOKEN` в world-readable `/etc/jit_node.env` (`0644`) и заменить дефолт на случайный секрет.
  3. Вынести якорь цепочки хешей (`last_hash` / `seq_no`) во внешнее WORM/SIEM-хранилище, ограничить CORS и `sudo`-права.
