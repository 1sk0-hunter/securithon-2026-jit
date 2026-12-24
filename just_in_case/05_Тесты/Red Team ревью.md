# Red Team ревью кода — Задание 5 (Блок Б5, ЧАТ-4 QA)

> Проведено по текущему состоянию `project/app/` и `project/docker/` (ревизия `bd6e02b`: Б1 WIP + Б3 готов).

## 1. Найденные проблемы (сгруппировано по серьёзности)

| # | Серьёзность | Где | Описание и сценарий атаки | Кому |
|---|---|---|---|---|
| **RT-1** | **КРИТ** | `project/docker-compose.yml` (L15, L32) + `project/app/ca.py` | В контейнеры `srv-web-01` и `srv-db-01` монтируется **вся папка** `./data/ca:/etc/ssh/ca:ro`, где рядом с `jit_ca.pub` лежит **приватный ключ УЦ `jit_ca`**. Админ с `sudo` внутри контейнера может выполнить `sudo cat /etc/ssh/ca/jit_ca`, вынести приватный ключ CA и подписывать себе бессрочные сертификаты на все серверы. | **БАГ ДЛЯ ЧАТ-1** |
| **RT-2** | **КРИТ** | `project/app/main.py` | Блок Б2 ещё не реализован: отсутствуют `/requests`, `/grants/*`, `/events`, `/alerts`, `/sessions/{id}/recording`, `/demo/tamper`, `/demo/restore`, `/grants/{id}/report`, `/internal/*`. | **ЧАТ-1 (Б2)** |
| **RT-3** | **КРИТ** | `project/docker/jit_recorder.py` | Скрипт — заглушка на 27 строк: нет PTY-перехвата/`asciicast`, логирования команд/процессов/файлов/`chmod`/`sudo` и фонового сторожа TTL-kill (`/internal/grants/{id}/check`). | **ЧАТ-1 (Б2)** |
| **RT-4** | **ВЫСОКАЯ** | `project/docker/entrypoint.sh` (L22) | `chmod 0644 /etc/jit_node.env` позволяет непривилегированному `jitadmin` прочитать `INTERNAL_NODE_TOKEN` и подделывать события в `/internal/events` или статус сессии. | **БАГ ДЛЯ ЧАТ-1** |
| **RT-5** | **ВЫСОКАЯ** | `project/app/db.py` (`audit_meta`) | Метка `audit_meta` для обнаружения удаления хвостовых записей лежит в той же SQLite-БД. Злоумышленник с доступом к файлу `.db` может пересчитать цепочку и обновить `audit_meta`. Для продакшена нужен внешний якорь (WORM / syslog / подписанный чекпоинт). | Архитектура (зафиксировать в Q&A) |
| **RT-6** | **СРЕДНЯЯ** | `project/app/config.py` (L30), `docker-compose.yml` | Зашит дефолтный `INTERNAL_NODE_TOKEN = "jit-node-secret-2026"`. Для прода обязательна генерация случайного секрета в `.env` без хардкод-дефолта. | **ЧАТ-1** |
| **RT-7** | **СРЕДНЯЯ** | `project/app/main.py` (L35–L41) | `CORSMiddleware(allow_origins=["*"], allow_credentials=True)` слишком широкий — в проде ограничить до origin UI (`http://localhost:8501`). | **ЧАТ-1** |
| **RT-8** | **СРЕДНЯЯ** | `project/app/ai/rules.py` | Regex-слой можно пытаться обойти обфускацией (`c''at /etc/shadow`, разбиением переменных окружения, `base64 -d | sh`). Частично компенсируется `base64` в `_EXFIL_RE` и слоем 2 (LLM), но в проде нужно логирование `execve` на уровне ядра (`auditd`/`eBPF`). | **ЧАТ-2** (пост-MVP) |
| **RT-9** | **НИЗКАЯ** | `project/app/ca.py` | После генерации `jit_ca` не выставляется `os.chmod(CA_PRIVATE_KEY, 0o600)` (критично при запуске на Linux-хосте). | **ЧАТ-1** |
| **RT-10** | **СРЕДНЯЯ** | `project/app/db.py` | `with get_connection(db_path) as conn:` коммитит транзакцию, но **не закрывает** SQLite-соединение — на Windows при тестах/ротации вызывает `WinError 32` (утечка дескрипторов). Исправление: `contextlib.closing(get_connection(db_path))` или генератор с `finally: conn.close()`. | **ЧАТ-1** |

## 2. Что уже сделано хорошо ✅
- **A1 (привязка к серверу):** `sshd_config` содержит `PermitRootLogin no`, `PasswordAuthentication no`, `AuthorizedKeysFile none`, `TrustedUserCAKeys /etc/ssh/ca/jit_ca.pub`, `AuthorizedPrincipalsFile /etc/ssh/principals/%u`; `entrypoint.sh` пишет строго `${SERVER_ID}`.
- **A2 (Command Injection):** ни в одном `.py`-файле `project/app/` и `project/docker/jit_recorder.py` нет `shell=True`; `ssh-keygen` вызывается списком аргументов.
- **A3 (секреты в БД/API):** в `app/db.py` нет колонок/упоминаний приватных ключей.
- **SQLi:** все запросы в `app/db.py` строго параметризованы (`?`).
- **A5 (fail-safe ИИ):** `app/ai/engine.py` гарантирует отсутствие необработанных исключений, таймаут 1–8 сек и fallback на правила/`mock`.

## 3. Короткие запросы к ЧАТ-1
- `БАГ ДЛЯ ЧАТ-1 [КРИТ RT-1]`: заменить в `project/docker-compose.yml` монтирование `./data/ca:/etc/ssh/ca:ro` на `./data/ca/jit_ca.pub:/etc/ssh/ca/jit_ca.pub:ro` (контейнеры НЕ должны видеть приватный ключ УЦ `jit_ca`!).
- `БАГ ДЛЯ ЧАТ-1 [ВЫСОКАЯ RT-4]`: убрать `INTERNAL_NODE_TOKEN` из world-readable `/etc/jit_node.env` (`chmod 0644`) — ограничить права на файл / запускать рекордер через wrapper с отдельным пользователем или `sudo` без доступа `jitadmin` к секрету.
- `ЗАПРОС К ЧАТ-1 [Б2 RT-2/RT-3]`: дописать эндпоинты Б2 в `main.py` и полный `jit_recorder.py`, после чего прогнать `python project/tests/e2e_smoke.py`.
