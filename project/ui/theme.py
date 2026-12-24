"""Дизайн-система CyberKorme JIT SSH Bastion (тема, SVG, компоненты).

Палитра: глубокий сланцевый графит (#0B0F14), приподнятые панели (#121821),
холодная сталь OpenSSH (#4C9AFF) и строгие сигнальные цвета только для статусов ИБ.
Шрифты: IBM Plex Sans (кириллица) + JetBrains Mono (tabular-nums для хешей/TTL).
"""

from __future__ import annotations

import html
from typing import Any

# Единый SVG-логотип щита и сертификата (без эмодзи)
SHIELD_LOGO_SVG = (
    '<svg width="34" height="34" viewBox="0 0 36 36" fill="none" '
    'xmlns="http://www.w3.org/2000/svg" aria-hidden="true">'
    '<path d="M18 3L5 8.2V17.4C5 25.1 10.6 31.8 18 33.8C25.4 31.8 31 25.1 31 17.4V8.2L18 3Z" '
    'fill="#121C29" stroke="#4C9AFF" stroke-width="1.8"/>'
    '<path d="M18 8.5L10.5 11.6V17.3C10.5 22.1 13.7 26.2 18 27.6C22.3 26.2 25.5 22.1 25.5 17.3V11.6L18 8.5Z" '
    'fill="#0D141D" stroke="#243448" stroke-width="1"/>'
    '<circle cx="18" cy="16.2" r="2.6" stroke="#3FB950" stroke-width="1.7"/>'
    '<path d="M18 18.8V22.8M18 21.1H20.4" stroke="#3FB950" stroke-width="1.7" stroke-linecap="round"/>'
    '</svg>'
)

CSS_STYLES = """<style>
@import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap');
:root {
  color-scheme: dark;
  --jit-bg: #0B0F14;
  --jit-surface: #121821;
  --jit-surface-2: #171F2B;
  --jit-inset: #090D12;
  --jit-border: #222F40;
  --jit-border-strong: #31445C;
  --jit-text: #E6EDF3;
  --jit-muted: #8FA0B5;
  --jit-accent: #4C9AFF;
  --jit-accent-dim: rgba(76, 154, 255, 0.14);
  --jit-ok: #3FB950;
  --jit-ok-bg: rgba(63, 185, 80, 0.13);
  --jit-ok-border: rgba(63, 185, 80, 0.48);
  --jit-warn: #E3B341;
  --jit-warn-bg: rgba(227, 179, 65, 0.13);
  --jit-warn-border: rgba(227, 179, 65, 0.48);
  --jit-crit: #F85149;
  --jit-crit-bg: rgba(248, 81, 73, 0.15);
  --jit-crit-border: rgba(248, 81, 73, 0.58);
  --jit-sans: "IBM Plex Sans", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  --jit-mono: "JetBrains Mono", "Cascadia Code", "Consolas", monospace;
}
html, body, [data-testid="stAppViewContainer"], [data-testid="stMain"] {
  background-color: var(--jit-bg) !important;
  color: var(--jit-text) !important;
  font-family: var(--jit-sans) !important;
}
[data-testid="stHeader"] {
  background: rgba(11, 15, 20, 0.92) !important;
  backdrop-filter: blur(10px);
  border-bottom: 1px solid var(--jit-border);
  color: var(--jit-text) !important;
}
[data-testid="stHeader"] button, [data-testid="stToolbar"] button, [data-testid="stToolbar"] span {
  color: var(--jit-muted) !important;
}
[data-testid="stMainBlockContainer"] {
  max-width: 1460px;
  padding-top: 3.6rem !important;
  padding-bottom: 3rem !important;
}
[data-testid="stSidebar"] {
  background-color: #0E131B !important;
  border-right: 1px solid var(--jit-border) !important;
}
[data-testid="stSidebar"] *, [data-testid="stSidebarCollapsedControl"] button {
  color: var(--jit-text) !important;
}
h1, h2, h3, h4 {
  font-family: var(--jit-sans) !important;
  color: var(--jit-text) !important;
  letter-spacing: -0.015em;
  text-wrap: balance;
}
p, label, span, li, [data-testid="stWidgetLabel"] p, [data-testid="stCaptionContainer"] p {
  font-family: var(--jit-sans);
  color: var(--jit-text);
}
[data-testid="stCaptionContainer"] p {
  color: var(--jit-muted) !important;
}
code, pre, .jit-mono {
  font-family: var(--jit-mono) !important;
  font-variant-numeric: tabular-nums;
}
[data-testid="stMarkdownContainer"] code {
  background: var(--jit-inset) !important;
  color: #9CC7FF !important;
  border: 1px solid var(--jit-border);
  border-radius: 4px;
  padding: 1px 5px;
}
[data-testid="stCodeBlock"], [data-testid="stCodeBlock"] pre {
  background: var(--jit-inset) !important;
  border: 1px solid var(--jit-border-strong) !important;
  border-radius: 6px !important;
  color: #D8E6F2 !important;
}
[data-testid="stTextInput"] input,
[data-testid="stTextArea"] textarea,
[data-testid="stNumberInput"] input {
  background-color: var(--jit-inset) !important;
  color: var(--jit-text) !important;
  border: 1px solid var(--jit-border-strong) !important;
  border-radius: 6px !important;
  caret-color: var(--jit-accent) !important;
}
[data-testid="stTextInput"] input::placeholder,
[data-testid="stTextArea"] textarea::placeholder {
  color: #6B7C93 !important;
}
[data-testid="stTextInput"] input:focus-visible,
[data-testid="stTextArea"] textarea:focus-visible,
[data-testid="stNumberInput"] input:focus-visible {
  border-color: var(--jit-accent) !important;
  box-shadow: 0 0 0 2px var(--jit-accent-dim) !important;
  outline: none !important;
}
[data-testid="stNumberInput"] button {
  background-color: var(--jit-surface-2) !important;
  color: var(--jit-text) !important;
  border-color: var(--jit-border-strong) !important;
}
[data-testid="stSelectbox"] > div > div,
[data-baseweb="select"] > div {
  background-color: var(--jit-inset) !important;
  color: var(--jit-text) !important;
  border-color: var(--jit-border-strong) !important;
  border-radius: 6px !important;
}
[data-baseweb="select"] span, [data-baseweb="select"] svg {
  color: var(--jit-text) !important;
  fill: var(--jit-muted) !important;
}
[data-baseweb="popover"], [data-baseweb="popover"] > div, [data-baseweb="menu"], [role="listbox"] {
  background-color: var(--jit-surface-2) !important;
  color: var(--jit-text) !important;
  border-color: var(--jit-border-strong) !important;
}
[role="option"] {
  color: var(--jit-text) !important;
  background-color: transparent !important;
}
[role="option"]:hover, [role="option"][aria-selected="true"] {
  background-color: var(--jit-accent-dim) !important;
  color: #FFFFFF !important;
}
[data-testid="stRadio"] label span, [data-testid="stCheckbox"] label span {
  color: var(--jit-text) !important;
}
[data-testid="stVerticalBlockBorderWrapper"] {
  background-color: var(--jit-surface) !important;
  border: 1px solid var(--jit-border) !important;
  border-radius: 6px !important;
  padding: 14px 16px !important;
}
[data-testid="stButton"] button,
[data-testid="stDownloadButton"] button {
  background-color: var(--jit-surface-2) !important;
  color: var(--jit-text) !important;
  border: 1px solid var(--jit-border-strong) !important;
  border-radius: 6px !important;
  font-weight: 500 !important;
  font-size: 0.84rem !important;
  min-height: 2.35rem;
  padding: 0.4rem 0.7rem !important;
  transition: background-color 140ms ease, border-color 140ms ease, color 140ms ease;
}
[data-testid="stButton"] button p,
[data-testid="stDownloadButton"] button p {
  color: inherit !important;
  font-size: 0.84rem !important;
  font-weight: inherit !important;
}
[data-testid="stButton"] button:hover,
[data-testid="stDownloadButton"] button:hover {
  background-color: #202C3D !important;
  border-color: var(--jit-accent) !important;
  color: #FFFFFF !important;
}
[data-testid="stButton"] button:focus-visible,
[data-testid="stDownloadButton"] button:focus-visible {
  outline: 2px solid var(--jit-accent) !important;
  outline-offset: 2px;
}
[data-testid="stButton"] button[kind="primary"] {
  background-color: #1F6FEB !important;
  border-color: #4C9AFF !important;
  color: #FFFFFF !important;
  font-weight: 600 !important;
}
[data-testid="stButton"] button[kind="primary"]:hover {
  background-color: #2C7DF7 !important;
  border-color: #79B8FF !important;
}
[data-testid="stTabs"] [data-baseweb="tab-list"] {
  gap: 6px;
  border-bottom: 1px solid var(--jit-border);
  background: transparent;
  padding-bottom: 0;
  margin-bottom: 1rem;
}
[data-testid="stTabs"] button[role="tab"] {
  background: transparent !important;
  color: var(--jit-muted) !important;
  border: 1px solid transparent !important;
  border-bottom: 2px solid transparent !important;
  border-radius: 6px 6px 0 0 !important;
  padding: 10px 16px !important;
  font-weight: 500 !important;
  font-size: 0.91rem !important;
  transition: color 140ms ease, background-color 140ms ease, border-color 140ms ease;
}
[data-testid="stTabs"] button[role="tab"] p {
  color: inherit !important;
}
[data-testid="stTabs"] button[role="tab"]:hover {
  color: var(--jit-text) !important;
  background: rgba(255, 255, 255, 0.04) !important;
}
[data-testid="stTabs"] button[role="tab"][aria-selected="true"] {
  color: #FFFFFF !important;
  background: var(--jit-surface) !important;
  border-color: var(--jit-border) !important;
  border-bottom: 2px solid var(--jit-accent) !important;
  font-weight: 600 !important;
}
[data-testid="stTabs"] [data-baseweb="tab-highlight"] {
  display: none !important;
}
[data-testid="stExpander"] {
  background: var(--jit-surface) !important;
  border: 1px solid var(--jit-border) !important;
  border-radius: 6px !important;
}
[data-testid="stExpander"] details, [data-testid="stExpander"] summary {
  background: var(--jit-surface) !important;
  color: var(--jit-text) !important;
}
[data-testid="stExpander"] summary p, [data-testid="stExpander"] summary svg {
  color: var(--jit-text) !important;
  fill: var(--jit-text) !important;
}
[data-testid="stAlert"] {
  background: var(--jit-surface-2) !important;
  color: var(--jit-text) !important;
  border-radius: 6px !important;
  border: 1px solid var(--jit-border-strong) !important;
}
[data-testid="stAlert"] p {
  color: var(--jit-text) !important;
}
[data-testid="stJson"] {
  background: var(--jit-inset) !important;
  border: 1px solid var(--jit-border) !important;
  border-radius: 6px;
  padding: 10px;
}
hr {
  border-color: var(--jit-border) !important;
  margin: 1.25rem 0 !important;
}
.jit-hero {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  padding: 18px 20px;
  background: var(--jit-surface);
  border: 1px solid var(--jit-border);
  border-top: 2px solid var(--jit-accent);
  border-radius: 6px;
  margin-bottom: 14px;
}
.jit-hero-brand {
  display: flex;
  align-items: center;
  gap: 14px;
  min-width: 240px;
}
.jit-hero-title {
  font-size: 1.32rem;
  font-weight: 700;
  color: #F0F6FC;
  line-height: 1.2;
  letter-spacing: -0.02em;
}
.jit-hero-sub {
  font-size: 0.85rem;
  color: var(--jit-muted);
  margin-top: 2px;
}
.jit-pill-row {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
}
.jit-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 5px 10px;
  border-radius: 4px;
  font-family: var(--jit-mono);
  font-size: 0.76rem;
  font-weight: 500;
  border: 1px solid var(--jit-border-strong);
  background: var(--jit-inset);
  color: var(--jit-text);
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}
.jit-pill-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  display: inline-block;
  flex-shrink: 0;
}
.jit-pill-ok { border-color: var(--jit-ok-border); background: var(--jit-ok-bg); color: #A6F0B3; }
.jit-pill-warn { border-color: var(--jit-warn-border); background: var(--jit-warn-bg); color: #F5D782; }
.jit-pill-crit { border-color: var(--jit-crit-border); background: var(--jit-crit-bg); color: #FFB4AF; }
.jit-pill-info { border-color: rgba(76, 154, 255, 0.45); background: var(--jit-accent-dim); color: #B6D4FF; }
.jit-stepper {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 8px;
  margin-bottom: 16px;
}
.jit-step {
  padding: 9px 11px;
  background: var(--jit-surface);
  border: 1px solid var(--jit-border);
  border-radius: 6px;
  min-width: 0;
}
.jit-step-num {
  font-family: var(--jit-mono);
  font-size: 0.72rem;
  color: var(--jit-muted);
  font-variant-numeric: tabular-nums;
}
.jit-step-label {
  font-size: 0.82rem;
  font-weight: 600;
  color: var(--jit-muted);
  margin-top: 2px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.jit-step-done { border-color: var(--jit-ok-border); background: var(--jit-ok-bg); }
.jit-step-done .jit-step-num { color: var(--jit-ok); }
.jit-step-done .jit-step-label { color: #D2F8DA; }
.jit-step-active { border-color: var(--jit-accent); background: var(--jit-accent-dim); }
.jit-step-active .jit-step-num { color: var(--jit-accent); }
.jit-step-active .jit-step-label { color: #FFFFFF; }
.jit-step-alert { border-color: var(--jit-crit-border); background: var(--jit-crit-bg); }
.jit-step-alert .jit-step-num { color: var(--jit-crit); }
.jit-step-alert .jit-step-label { color: #FFD7D5; }
.jit-section-head {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  justify-content: space-between;
  gap: 8px;
  padding-bottom: 8px;
  margin: 4px 0 12px 0;
  border-bottom: 1px solid var(--jit-border);
}
.jit-section-title { font-size: 1.03rem; font-weight: 600; color: #F0F6FC; }
.jit-section-note { font-size: 0.8rem; color: var(--jit-muted); }
.jit-badge {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 4px;
  font-family: var(--jit-mono);
  font-size: 0.72rem;
  font-weight: 600;
  border: 1px solid var(--jit-border-strong);
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}
.jit-b-ok { background: var(--jit-ok-bg); border-color: var(--jit-ok-border); color: #A6F0B3; }
.jit-b-warn { background: var(--jit-warn-bg); border-color: var(--jit-warn-border); color: #F5D782; }
.jit-b-crit { background: var(--jit-crit-bg); border-color: var(--jit-crit-border); color: #FFB4AF; }
.jit-b-info { background: var(--jit-accent-dim); border-color: rgba(76, 154, 255, 0.45); color: #B6D4FF; }
.jit-b-muted { background: rgba(143, 160, 181, 0.1); border-color: var(--jit-border-strong); color: #B7C4D4; }
.jit-meter-wrap { margin-top: 8px; margin-bottom: 4px; }
.jit-meter-meta {
  display: flex;
  justify-content: space-between;
  font-size: 0.78rem;
  color: var(--jit-muted);
  margin-bottom: 4px;
  font-variant-numeric: tabular-nums;
}
.jit-meter-track {
  width: 100%;
  height: 7px;
  border-radius: 3px;
  background: var(--jit-inset);
  border: 1px solid var(--jit-border);
  overflow: hidden;
}
.jit-meter-fill { height: 100%; border-radius: 2px; transition: width 220ms ease; }
.jit-term-frame {
  border: 1px solid var(--jit-border-strong);
  border-radius: 6px;
  overflow: hidden;
  background: var(--jit-inset);
  margin-top: 8px;
  margin-bottom: 10px;
}
.jit-term-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 7px 12px;
  background: #141B24;
  border-bottom: 1px solid var(--jit-border);
  font-family: var(--jit-mono);
  font-size: 0.76rem;
  color: var(--jit-muted);
}
.jit-term-dots { display: inline-flex; align-items: center; gap: 6px; }
.jit-term-dot { width: 9px; height: 9px; border-radius: 50%; background: #303D4E; }
.jit-term-body {
  padding: 14px 16px;
  font-family: var(--jit-mono);
  font-size: 0.85rem;
  line-height: 1.5;
  color: #D8E6F2;
  white-space: pre-wrap;
  word-break: break-word;
  min-height: 120px;
  max-height: 410px;
  overflow-y: auto;
  font-variant-numeric: tabular-nums;
}
.jit-term-line-in { color: #79B8FF; font-weight: 500; }
.jit-term-line-err { color: #FF8E88; }
.jit-term-line-sys { color: #E3B341; }
.jit-term-line-ts { color: #64748B; margin-right: 6px; }
.jit-banner-ok {
  background: var(--jit-ok-bg);
  color: #C9F7D1;
  border: 1px solid var(--jit-ok-border);
  border-left: 4px solid var(--jit-ok);
  border-radius: 6px;
  padding: 13px 16px;
  font-size: 0.95rem;
  margin-bottom: 12px;
}
.jit-banner-bad {
  background: var(--jit-crit-bg);
  color: #FFD7D5;
  border: 1px solid var(--jit-crit-border);
  border-left: 4px solid var(--jit-crit);
  border-radius: 6px;
  padding: 13px 16px;
  font-size: 0.94rem;
  margin-bottom: 12px;
}
.jit-chain-scroll {
  display: flex;
  align-items: stretch;
  gap: 0;
  overflow-x: auto;
  padding: 12px 4px 14px 4px;
  margin-bottom: 10px;
}
.jit-block {
  min-width: 132px;
  max-width: 150px;
  padding: 9px 10px;
  background: var(--jit-inset);
  border: 1px solid var(--jit-ok-border);
  border-top: 2px solid var(--jit-ok);
  border-radius: 6px;
  flex-shrink: 0;
  font-family: var(--jit-mono);
}
.jit-block-bad {
  border-color: var(--jit-crit-border);
  border-top: 2px solid var(--jit-crit);
  background: rgba(248, 81, 73, 0.14);
}
.jit-block-missing {
  min-width: 136px;
  border: 1px dashed var(--jit-crit);
  background: rgba(248, 81, 73, 0.08);
  display: flex;
  flex-direction: column;
  justify-content: center;
  text-align: center;
}
.jit-block-top {
  display: flex;
  justify-content: space-between;
  align-items: center;
  font-size: 0.74rem;
  color: var(--jit-muted);
  margin-bottom: 4px;
  font-variant-numeric: tabular-nums;
}
.jit-block-type {
  font-size: 0.74rem;
  color: var(--jit-text);
  font-weight: 600;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  margin-bottom: 5px;
}
.jit-block-hash { font-size: 0.67rem; color: #8FA0B5; line-height: 1.35; }
.jit-link {
  display: flex;
  align-items: center;
  justify-content: center;
  width: 26px;
  flex-shrink: 0;
  font-family: var(--jit-mono);
  font-size: 0.85rem;
  color: var(--jit-ok);
  user-select: none;
}
.jit-link-bad { color: var(--jit-crit); font-weight: 700; }
.jit-alert-item {
  padding: 11px 14px;
  background: var(--jit-inset);
  border: 1px solid var(--jit-border);
  border-left: 3px solid var(--jit-crit);
  border-radius: 6px;
  margin-bottom: 8px;
}
.jit-alert-item-high { border-left-color: var(--jit-warn); }
.jit-alert-head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  margin-bottom: 4px;
}
.jit-alert-meta {
  font-family: var(--jit-mono);
  font-size: 0.74rem;
  color: var(--jit-muted);
  font-variant-numeric: tabular-nums;
}
.jit-alert-reason { font-size: 0.88rem; color: var(--jit-text); }
.jit-alert-cmd {
  margin-top: 6px;
  padding: 5px 8px;
  background: #111822;
  border: 1px solid var(--jit-border);
  border-radius: 4px;
  font-family: var(--jit-mono);
  font-size: 0.78rem;
  color: #FFB4AF;
  word-break: break-word;
}
.jit-srv-card {
  padding: 10px 12px;
  background: var(--jit-inset);
  border: 1px solid var(--jit-border);
  border-radius: 6px;
  margin-bottom: 8px;
}
.jit-srv-title {
  display: flex;
  justify-content: space-between;
  align-items: center;
  font-size: 0.86rem;
  font-weight: 600;
  color: var(--jit-text);
}
.jit-srv-meta { font-family: var(--jit-mono); font-size: 0.73rem; color: var(--jit-muted); margin-top: 3px; }
.jit-stat-strip {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;
  margin: 10px 0 12px 0;
}
.jit-stat {
  padding: 10px 12px;
  background: var(--jit-inset);
  border: 1px solid var(--jit-border);
  border-radius: 6px;
}
.jit-stat-val {
  font-family: var(--jit-mono);
  font-size: 1.2rem;
  font-weight: 600;
  color: var(--jit-text);
  font-variant-numeric: tabular-nums;
  line-height: 1.2;
}
.jit-stat-lbl { font-size: 0.75rem; color: var(--jit-muted); margin-top: 2px; }
.jit-empty {
  padding: 20px 16px;
  text-align: center;
  background: var(--jit-inset);
  border: 1px dashed var(--jit-border-strong);
  border-radius: 6px;
  color: var(--jit-muted);
  font-size: 0.88rem;
}
@media (max-width: 900px) {
  .jit-stepper { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .jit-stat-strip { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { transition: none !important; animation: none !important; }
}
</style>"""


def _esc(val: Any) -> str:
    return html.escape(str(val if val is not None else ""))


def _short(val: Any, n: int = 8) -> str:
    s = str(val or "")
    return f"{s[:n]}…" if len(s) > n else s


def render_hero_header(
    *,
    offline: bool,
    health: dict[str, Any] | None,
    api_url: str,
) -> str:
    pills: list[str] = []
    if offline:
        pills.append(
            '<span class="jit-pill jit-pill-warn">'
            '<span class="jit-pill-dot" style="background:#E3B341"></span>Офлайн-симуляция</span>'
        )
    elif health:
        pills.append(
            '<span class="jit-pill jit-pill-ok">'
            '<span class="jit-pill-dot" style="background:#3FB950"></span>API подключён</span>'
        )
    else:
        pills.append(
            f'<span class="jit-pill jit-pill-crit" title="{_esc(api_url)}">'
            '<span class="jit-pill-dot" style="background:#F85149"></span>API недоступен</span>'
        )

    if health:
        ca_ok = bool(health.get("ca_ready"))
        chain_ok = bool(health.get("audit_chain_valid"))
        active_cnt = int(health.get("active_grants", 0) or 0)
        alert_cnt = int(health.get("unread_alerts", 0) or 0)
        llm_mode = str(health.get("llm_mode", "mock"))
        pills.append(
            f'<span class="jit-pill {"jit-pill-ok" if ca_ok else "jit-pill-crit"}">'
            f'CA: {"OK" if ca_ok else "ERR"}</span>'
        )
        pills.append(
            f'<span class="jit-pill {"jit-pill-ok" if chain_ok else "jit-pill-crit"}">'
            f'SHA-256: {"цела" if chain_ok else "НАРУШЕНА"}</span>'
        )
        pills.append(
            f'<span class="jit-pill jit-pill-info">LLM: {_esc(llm_mode)}</span>'
        )
        pills.append(
            f'<span class="jit-pill {"jit-pill-info" if active_cnt else ""}">'
            f'Активно: {active_cnt}</span>'
        )
        pills.append(
            f'<span class="jit-pill {"jit-pill-crit" if alert_cnt else ""}">'
            f'Алерты: {alert_cnt}</span>'
        )

    return (
        '<div class="jit-hero">'
        '<div class="jit-hero-brand">'
        f'{SHIELD_LOGO_SVG}'
        '<div>'
        '<div class="jit-hero-title" translate="no">CyberKorme JIT SSH</div>'
        '<div class="jit-hero-sub">Временный доступ к Linux-серверам без постоянных ключей · OpenSSH CA и контроль целостности SHA-256</div>'
        '</div>'
        '</div>'
        f'<div class="jit-pill-row">{"".join(pills)}</div>'
        '</div>'
    )


def render_lifecycle_stepper(
    *,
    grants: list[dict[str, Any]],
    chain_valid: bool,
) -> str:
    has_pending = any(g.get("status") == "pending" for g in grants)
    has_active = any(g.get("status") == "active" for g in grants)
    has_closed = any(g.get("status") in ("expired", "revoked", "completed") for g in grants)
    has_any = bool(grants)

    if not chain_valid:
        states = ["done", "done", "done", "done", "alert"]
    elif has_closed and not has_active and not has_pending:
        states = ["done", "done", "done", "done", "active"]
    elif has_active:
        states = ["done", "done", "active", "", ""]
    elif has_pending:
        states = ["done", "active", "", "", ""]
    elif has_any:
        states = ["done", "", "", "", ""]
    else:
        states = ["active", "", "", "", ""]

    steps = [
        ("01", "Запрос доступа"),
        ("02", "Одобрение (4 глаза)"),
        ("03", "Временный SSH-вход"),
        ("04", "Истечение / Обрыв"),
        ("05", "Аудит SHA-256" if chain_valid else "Подделка найдена"),
    ]
    cells = []
    for (num, label), st_cls in zip(steps, states):
        cls = f"jit-step jit-step-{st_cls}" if st_cls else "jit-step"
        cells.append(
            f'<div class="{cls}">'
            f'<div class="jit-step-num">{num}</div>'
            f'<div class="jit-step-label">{_esc(label)}</div>'
            '</div>'
        )
    return f'<div class="jit-stepper">{"".join(cells)}</div>'


def render_section_head(title: str, note: str = "") -> str:
    note_html = f'<span class="jit-section-note">{_esc(note)}</span>' if note else ""
    return (
        '<div class="jit-section-head">'
        f'<span class="jit-section-title">{_esc(title)}</span>'
        f'{note_html}'
        '</div>'
    )


def render_status_badge(status: str, remaining_seconds: int = 0) -> str:
    s = (status or "").lower()
    if s == "pending":
        return '<span class="jit-badge jit-b-warn">Ожидает одобрения</span>'
    if s == "active":
        return f'<span class="jit-badge jit-b-ok">Активен · {max(0, int(remaining_seconds))} с</span>'
    if s == "expired":
        return '<span class="jit-badge jit-b-muted">Истёк</span>'
    if s == "revoked":
        return '<span class="jit-badge jit-b-crit">Отозван</span>'
    if s == "denied":
        return '<span class="jit-badge jit-b-crit">Отклонён</span>'
    if s == "completed":
        return '<span class="jit-badge jit-b-info">Завершён</span>'
    return f'<span class="jit-badge jit-b-muted">{_esc(status)}</span>'


def render_severity_badge(severity: str) -> str:
    s = (severity or "info").lower()
    if s == "critical":
        return '<span class="jit-badge jit-b-crit">CRITICAL</span>'
    if s == "high":
        return '<span class="jit-badge jit-b-crit">HIGH</span>'
    if s in ("medium", "warning"):
        return f'<span class="jit-badge jit-b-warn">{_esc(s.upper())}</span>'
    if s == "low":
        return '<span class="jit-badge jit-b-info">LOW</span>'
    return '<span class="jit-badge jit-b-muted">INFO</span>'


def render_progress_meter(label: str, value_text: str, ratio: float, color: str) -> str:
    pct = max(0, min(100, int(round(ratio * 100))))
    return (
        '<div class="jit-meter-wrap">'
        f'<div class="jit-meter-meta"><span>{_esc(label)}</span>'
        f'<span class="jit-mono">{_esc(value_text)}</span></div>'
        '<div class="jit-meter-track">'
        f'<div class="jit-meter-fill" style="width:{pct}%;background:{color}"></div>'
        '</div></div>'
    )


def render_risk_meter(risk: dict[str, Any]) -> str:
    score = max(0, min(100, int(risk.get("risk_score", 0) or 0)))
    level = str(risk.get("risk_level", "low")).lower()
    if score >= 80 or level == "critical":
        color = "#F85149"
    elif score >= 60 or level == "high":
        color = "#F0883E"
    elif score >= 35 or level == "medium":
        color = "#E3B341"
    else:
        color = "#3FB950"
    src = str(risk.get("source", "mock"))
    return render_progress_meter(
        f"Оценка риска ({level}, {src})",
        f"{score} / 100",
        score / 100.0,
        color,
    )


def render_ttl_meter(remaining_seconds: int, ttl_seconds: int) -> str:
    ttl = max(1, int(ttl_seconds or 60))
    rem = max(0, int(remaining_seconds or 0))
    ratio = rem / ttl
    color = "#3FB950" if ratio > 0.4 else ("#E3B341" if ratio > 0.15 else "#F85149")
    mm, ss = divmod(rem, 60)
    return render_progress_meter(
        "Остаток срока действия сертификата",
        f"{mm:02d}:{ss:02d} ({rem} с)",
        ratio,
        color,
    )


def render_terminal_window(title: str, lines_html: list[str], badge: str = "") -> str:
    badge_html = f'<span class="jit-badge jit-b-info">{_esc(badge)}</span>' if badge else ""
    body = "\n".join(lines_html) if lines_html else '<span class="jit-term-line-sys">Ожидание команды…</span>'
    return (
        '<div class="jit-term-frame">'
        '<div class="jit-term-bar">'
        '<span class="jit-term-dots">'
        '<span class="jit-term-dot"></span>'
        '<span class="jit-term-dot"></span>'
        '<span class="jit-term-dot"></span>'
        f'<span style="margin-left:6px">{_esc(title)}</span>'
        '</span>'
        f'{badge_html}'
        '</div>'
        f'<div class="jit-term-body">{body}</div>'
        '</div>'
    )


def render_frames_terminal(title: str, frames: list[dict[str, Any]], upto: int) -> str:
    rendered: list[str] = []
    for f in frames[:upto]:
        t = float(f.get("t", 0.0))
        stream = str(f.get("stream", "o"))
        data = str(f.get("data", "")).replace("\r\n", "\n").rstrip("\n")
        for sub_idx, line in enumerate(data.split("\n") or [""]):
            ts_tag = f'<span class="jit-term-line-ts">[{t:5.1f}s]</span>' if sub_idx == 0 else '<span class="jit-term-line-ts">        </span>'
            esc_line = _esc(line)
            if stream == "i":
                rendered.append(f'{ts_tag}<span class="jit-term-line-in">$ {esc_line}</span>')
            elif "[ALERT" in line or "[JIT]" in line:
                rendered.append(f'{ts_tag}<span class="jit-term-line-sys">{esc_line}</span>')
            elif "denied" in line.lower() or "error" in line.lower():
                rendered.append(f'{ts_tag}<span class="jit-term-line-err">{esc_line}</span>')
            else:
                rendered.append(f'{ts_tag}{esc_line}')
    return render_terminal_window(title, rendered, badge=f"{min(upto, len(frames))}/{len(frames)} кадров")


def render_hash_chain_ribbon(
    events_asc: list[dict[str, Any]],
    verify_result: dict[str, Any],
    max_blocks: int = 8,
) -> str:
    """Главный визуальный элемент: лента связанных блоков SHA-256 с подсветкой разрыва."""
    if not events_asc:
        return '<div class="jit-empty">Журнал пока пуст. После создания первой заявки здесь появится цепочка блоков SHA-256.</div>'

    errors = verify_result.get("errors") or []
    bad_seqs: dict[int, str] = {}
    deleted_seqs: set[int] = set()
    for err in errors:
        seq = int(err.get("seq_no", -1))
        etype = str(err.get("error_type", ""))
        if etype == "record_deleted":
            deleted_seqs.add(seq)
        else:
            bad_seqs[seq] = etype

    # Если есть подделка — центрируем окно вокруг первого нарушенного блока, чтобы разрыв ✖ был виден сразу
    if len(events_asc) > max_blocks and (bad_seqs or deleted_seqs):
        focus_seq = min(list(bad_seqs.keys()) + list(deleted_seqs))
        focus_idx = next(
            (i for i, e in enumerate(events_asc) if int(e.get("seq_no", 0)) >= focus_seq),
            len(events_asc) - 1,
        )
        start = max(0, min(focus_idx - max_blocks // 2, len(events_asc) - max_blocks))
        tail = events_asc[start : start + max_blocks]
        hidden = start
    else:
        tail = events_asc[-max_blocks:]
        hidden = max(0, len(events_asc) - max_blocks)
    parts: list[str] = []
    if hidden > 0:
        parts.append(
            f'<div class="jit-block" style="min-width:86px;max-width:96px;justify-content:center;display:flex;flex-direction:column;text-align:center;border-color:var(--jit-border-strong);border-top-color:var(--jit-muted)">'
            f'<div class="jit-block-type">+{hidden} ранних</div>'
            '<div class="jit-block-hash">цепочка OK</div></div>'
            '<div class="jit-link">→</div>'
        )

    prev_seq: int | None = None
    for idx, ev in enumerate(tail):
        seq = int(ev.get("seq_no", 0))
        if prev_seq is not None and seq > prev_seq + 1:
            missing_lbl = f"#{prev_seq + 1}" if seq == prev_seq + 2 else f"#{prev_seq + 1}..#{seq - 1}"
            parts.append('<div class="jit-link jit-link-bad">✖</div>')
            parts.append(
                '<div class="jit-block jit-block-missing">'
                f'<div style="color:#F85149;font-size:0.76rem;font-weight:700">УДАЛЕНО {missing_lbl}</div>'
                '<div style="color:#FFB4AF;font-size:0.67rem;margin-top:3px">разрыв prev_hash</div>'
                '</div>'
            )
            parts.append('<div class="jit-link jit-link-bad">✖</div>')
        elif idx > 0:
            is_link_bad = (seq in bad_seqs and bad_seqs[seq] == "prev_hash_mismatch") or (prev_seq in bad_seqs)
            parts.append(
                f'<div class="jit-link {"jit-link-bad" if is_link_bad else ""}">'
                f'{"✖" if is_link_bad else "→"}</div>'
            )

        is_bad = seq in bad_seqs
        cls = "jit-block jit-block-bad" if is_bad else "jit-block"
        status_txt = "ПОДДЕЛКА" if is_bad else ("ALERT" if ev.get("is_dangerous") else "OK")
        status_col = "#F85149" if is_bad else ("#E3B341" if ev.get("is_dangerous") else "#3FB950")
        ev_type = _esc(ev.get("event_type", "event"))
        prev_h = _esc(_short(ev.get("prev_hash"), 8))
        curr_h = _esc(_short(ev.get("entry_hash"), 8))
        parts.append(
            f'<div class="{cls}">'
            f'<div class="jit-block-top"><span>#{seq}</span>'
            f'<span style="color:{status_col};font-weight:700">{status_txt}</span></div>'
            f'<div class="jit-block-type" title="{ev_type}">{ev_type}</div>'
            f'<div class="jit-block-hash">prev: {prev_h}<br>hash: {curr_h}</div>'
            '</div>'
        )
        prev_seq = seq

    # Если удалена хвостовая запись (поймана audit_meta)
    for dseq in sorted(deleted_seqs):
        if prev_seq is not None and dseq > prev_seq:
            parts.append('<div class="jit-link jit-link-bad">✖</div>')
            parts.append(
                '<div class="jit-block jit-block-missing">'
                f'<div style="color:#F85149;font-size:0.76rem;font-weight:700">УДАЛЁН ХВОСТ #{dseq}</div>'
                '<div style="color:#FFB4AF;font-size:0.67rem;margin-top:3px">поймано audit_meta</div>'
                '</div>'
            )

    return f'<div class="jit-chain-scroll">{"".join(parts)}</div>'


def render_stat_strip(items: list[tuple[str, str, str | None]]) -> str:
    cells = []
    for value, label, color in items:
        style = f' style="color:{color}"' if color else ""
        cells.append(
            '<div class="jit-stat">'
            f'<div class="jit-stat-val"{style}>{_esc(value)}</div>'
            f'<div class="jit-stat-lbl">{_esc(label)}</div>'
            '</div>'
        )
    return f'<div class="jit-stat-strip">{"".join(cells)}</div>'


def render_alert_card(ev: dict[str, Any]) -> str:
    sev = str(ev.get("severity", "high")).lower()
    extra_cls = "" if sev == "critical" else " jit-alert-item-high"
    cmd = str(ev.get("command_text") or "").strip()
    cmd_html = f'<div class="jit-alert-cmd">$ {_esc(cmd)}</div>' if cmd else ""
    return (
        f'<div class="jit-alert-item{extra_cls}">'
        '<div class="jit-alert-head">'
        f'<span>{render_severity_badge(sev)} <span class="jit-mono" style="font-size:0.76rem;color:#E6EDF3;margin-left:6px">{_esc(ev.get("event_type", ""))}</span></span>'
        f'<span class="jit-alert-meta">#{_esc(ev.get("seq_no"))} · {_esc(ev.get("ts"))} · {_esc(ev.get("admin_user"))} @ {_esc(ev.get("server_id"))}</span>'
        '</div>'
        f'<div class="jit-alert-reason">{_esc(ev.get("alert_reason") or "Зафиксировано опасное действие")}</div>'
        f'{cmd_html}'
        '</div>'
    )


def render_server_card(srv: dict[str, Any]) -> str:
    online = bool(srv.get("online"))
    dot_col = "#3FB950" if online else "#64748B"
    state_lbl = "online" if online else "offline"
    return (
        '<div class="jit-srv-card">'
        '<div class="jit-srv-title">'
        f'<span translate="no">{_esc(srv.get("id"))}</span>'
        f'<span class="jit-mono" style="font-size:0.72rem;color:{dot_col}">● {state_lbl}</span>'
        '</div>'
        f'<div class="jit-srv-meta">{_esc(srv.get("ssh_user", "jitadmin"))}@{_esc(srv.get("host", "localhost"))}:{_esc(srv.get("ssh_port", 22))} · {_esc(srv.get("description", ""))}</div>'
        '</div>'
    )
