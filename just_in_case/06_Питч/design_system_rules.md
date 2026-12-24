# CyberKorme Design System Rules (Figma MCP Integration Guide)

> Документ сгенерирован по структуре реальной кодовой базы `project/ui/` (без изменения замороженного кода).
> **Два интерфейса в проекте:**
> 1. **Основная панель — CyberKorme Desk** (`project/ui/desk/`, обёртка `project/ui/desk_app.py`, маршрут `http://127.0.0.1:8000/desk/`).
> 2. **Резервная панель — Streamlit** (`project/ui/app.py`, дизайн-система `project/ui/theme.py`, порт `:8501`).

---

## 1. Token Definitions

### Основная панель: CyberKorme Desk (`project/ui/desk/desk.css`)
Токены заданы как нативные CSS Custom Properties в `:root` (тёмная тема по умолчанию) и `:root[data-theme=light]` (светлая тема). Системы трансформации токенов (Style Dictionary / Figma Tokens JSON) нет — CSS-переменные являются единственным источником правды.

```css
/* project/ui/desk/desk.css (строки 1–4) */
@font-face{font-family:CK;src:url('./fonts/Inter-400Regular.woff') format('woff');font-weight:400;font-display:swap}
@font-face{font-family:CK;src:url('./fonts/Inter-700Bold.woff') format('woff');font-weight:700;font-display:swap}

:root{
  color-scheme:dark;
  --bg:#101113;          /* Canvas */
  --side:#141517;        /* Sidebar */
  --surface:#17181b;     /* Card / Dialog / Drawer */
  --field:#1e1f22;       /* Input / Secondary Button */
  --hover:#222427;
  --selected:#282a2d;
  --border:#2d2f33;
  --separator:#292b2e;
  --grid:#35373c;
  --txt:#f1f2f4;         /* Primary Text */
  --second:#c0c3c9;      /* Secondary Text */
  --muted:#93979f;       /* Muted / Labels */
  --ref:#686d76;         /* Reference chart line */
  --accent:#b9ed77;      /* CyberKorme Lime */
  --accentText:#172008;  /* Text on lime primary button */
  --green:#a6d977;
  --yellow:#e2b76a;
  --red:#ef8583;
  --cool:#99bbf5;
  --shadow:0 12px 36px #0005;
  --width:234px;         /* Sidebar width */
  --gap:clamp(24px,3vw,54px);
  --mono:'SFMono-Regular',Consolas,'Liberation Mono',monospace
}
```

### Светлая тема (`:root[data-theme=light]`)
- `--bg: #f7f8f8`, `--side: #f0f1f1`, `--surface: #fff`, `--border: #d9dcde`
- `--txt: #171a1d`, `--second: #414750`, `--muted: #646a73`
- `--accent: #527e20` (высокий контраст на белом), `--accentText: #fff`
- `--green: #4f771f`, `--yellow: #95600a`, `--red: #b93833`, `--cool: #456bb3`

### Типографика и аватары
- **UI-шрифт:** локальный `CK` (`Inter` 400 / 700 в формате `.woff`, `project/ui/desk/fonts/`).
- **Mono-шрифт:** `var(--mono)` с `font-variant-numeric: tabular-nums` (для TTL, SHA-256, `server_id`, терминала).
- **Масштаб:** `h1: 1.78rem / 700 / -0.048em`, `h2: 1.06rem / 700`, `.totalnum: 2.21rem / 700`, `body: 1rem / 1.5`, `small: 0.8125rem`.
- **Палитра аватаров:** 8 пастельных тонов `.a0`–`.a7` через `color-mix(in srgb, var(--av) 17%, var(--surface))`.

### Резервный Streamlit UI (`project/ui/theme.py`)
Отдельная сланцевая палитра (для обратной совместимости, если используется `:8501`): `--jit-bg: #0B0F14`, `--jit-surface: #121821`, `--jit-accent: #4C9AFF`, `--jit-ok: #3FB950`, `--jit-warn: #E3B341`, `--jit-crit: #F85149`, шрифты `IBM Plex Sans` + `JetBrains Mono`.

---

## 2. Component Library

Сборка без Storybook и без фреймворковых компонентов — чистые HTML-фабрики в `project/ui/desk/desk.js`:

| Компонент | Функция / Класс | Файл |
|---|---|---|
| Навигация и топбар | `renderSide()`, `#side`, `#bar` | `project/ui/desk/desk.js` |
| Кнопки и ссылки | `btn(cmd, label, icon, cls, id)`, `action(...)`, `.btn`, `.primary`, `.destructive` | `desk.js` / `desk.css` |
| Карточка / Поверхность | `.surface` (`border-radius: 12px`, `1px solid var(--border)`) | `desk.css` |
| KPI-график SVG | `plot()` (48/42/60 интервалов + tooltip `.charttip` + ResizeObserver) | `desk.js` |
| Активные сессии + тик-бар | `liveCard()`, `.running`, `.ticks` | `desk.js` / `desk.css` |
| Таблица запросов | `requestTable(rows)`, `.records`, `.state.<status>` | `desk.js` |
| Модальное окно / Drawer | `show(title, html, mode, id)`, `<dialog id="layer">` (`.drawer`, `.wide`, `.modal`) | `desk.js` |
| SSH-терминал и плеер | `renderTerminal()`, `#output`, `#playback`, `play()` | `desk.js` |
| Проверка SHA-256 + Tamper | `verifyLog()`, `.chain` | `desk.js` |
| Toast-уведомления | `notify(message, error)`, `#feedback` | `desk.js` |

**Паттерн взаимодействия:** делегирование кликов через `data-cmd="<action>"` и `data-id="<id>"` на `document`.

---

## 3. Frameworks & Libraries

- **UI Framework (Desk):** Vanilla HTML5 + ES2020 JavaScript + CSS3 (ноль npm-зависимостей, ноль бандлеров).
- **Backend Wrapper:** FastAPI (`project/ui/desk_app.py`) раздаёт статику через `StaticFiles` и подменяет `./demo.js` на `./live.js` с CSP-заголовками (`default-src 'self'`).
- **Резервный UI:** Streamlit + Pandas + кастомный CSS (`project/ui/app.py`, `project/ui/theme.py`).
- **Сборка:** не требуется (прямая отдача исходников).

---

## 4. Asset Management

- **Расположение:** `project/ui/desk/` (`mark.svg`, `fonts/Inter-400Regular.woff`, `fonts/Inter-700Bold.woff`, `fonts/OFL.txt`).
- **Ссылки:** строго относительные (`./mark.svg`, `./fonts/...`) — панель работает в закрытом контуре без интернета и CDN.
- **CSP:** `default-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'`.
- **Защита презентации /Figma:** при экспорте из Figma хранить векторные логотипы в `.svg`, шрифты локально в `.woff`/`.woff2` (не подключать внешние CDN).

---

## 5. Icon System

- **Хранилище:** `project/ui/desk/icons.js` (объект `glyphs` с ~37 линейными SVG-иконками `24×24`, `stroke-width: 1.75`, `stroke-linecap: round`, `stroke-linejoin: round`).
- **Использование:**
  ```js
  ico('shield', 18) // -> <svg class="ico" width="18" height="18" ...>...</svg>
  ```
- **Именование:** строчные семантические ключи (`overview`, `requests`, `sessions`, `servers`, `terminal`, `audit`, `bell`, `alert`, `shield`, `key`, `timer`, `pending`, `active`, `approved`, `denied`, `revoked`, `expired`).
- **Правило:** не использовать эмодзи в качестве UI-иконок; цвет наследуется через `currentColor`.

---

## 6. Styling Approach

- **Методология:** семантический плоский CSS с CSS Custom Properties (без Tailwind/CSS Modules/BEM).
- **Темы:** `document.documentElement.dataset.theme` (`dark` по умолчанию / `light`), сохранение в `localStorage['ck-theme']`.
- **Адаптивность:** брейкпоинты `1240px`, `1200px`, `1090px`, `980px` (мобильный drawer `#side`), `850px`, `700px` (карточная сетка таблицы), `390px`, `370px`, плюс поддержка `@media (prefers-reduced-motion: reduce)`.
- **Фокус и доступность:** `:focus-visible` с `2px solid var(--accent)`, `aria-current="page"`, `aria-live="polite"` для toast-уведомлений.

---

## 7. Project Structure

```text
project/ui/
├── desk_app.py          # Точка входа FastAPI для /desk/ (CSP + подмена demo.js -> live.js)
├── desk/
│   ├── index.html       # Каркас оболочки (#side, #bar, #page, <dialog id="layer">)
│   ├── desk.css         # Токены :root / [data-theme=light], layout, компоненты
│   ├── desk.js          # Роутинг экранов, рендер, диалоги, SSH-консоль, плеер, SHA-256
│   ├── icons.js         # Реестр SVG-пиктограмм 24x24
│   ├── live.js          # HTTP-клиент к FastAPI REST API (window.bastion)
│   ├── demo.js          # Офлайн-симуляция для открытия index.html напрямую
│   ├── mark.svg         # Логотип CyberKorme (#bded79)
│   └── fonts/           # Локальные Inter 400/700 woff + OFL.txt
├── app.py               # Резервная панель Streamlit (:8501)
├── theme.py             # CSS/SVG дизайн-система Streamlit
└── mock_api.py          # Офлайн-мок для Streamlit
```

### Правила переноса макетов из Figma
1. Маппить цвета **только** на существующие переменные `:root` (`--bg`, `--surface`, `--border`, `--accent`, `--txt`, `--muted`), не хардкодить новые hex.
2. Для всех чисел, таймеров, `server_id` и хешей SHA-256 применять `font-family: var(--mono)` и `tabular-nums`.
3. Сохранять CSP-совместимость (`style-src` без внешних CDN, `script-src 'self'`, локальные `.woff` и `.svg`).
4. При добавлении нового экрана добавлять ключ в `areas`, глиф в `icons.js` и маршрут в `render()` (`desk.js`).
