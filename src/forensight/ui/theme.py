"""Retro-futuristic instrument CSS and visual system for FORENSIGHT."""

from __future__ import annotations

import streamlit as st

PALETTE: dict[str, str] = {
    "bg_primary": "#050B18",
    "surface": "#102344",
    "surface_elevated": "#142B52",
    "accent_crimson": "#E83B50",
    "status_emerald": "#16A477",
    "text_body": "#A9B9D4",
    "text_heading": "#E8EEF8",
    "border_subtle": "#203B6B",
}

WORKBENCH_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Chakra+Petch:wght@500;600;700&family=IBM+Plex+Mono:wght@400;500;600&family=Inter:wght@400;500;600&display=swap');

:root {
  --fs-bg: #050B18;
  --fs-surface: #102344;
  --fs-surface-hi: #142B52;
  --fs-crimson: #E83B50;
  --fs-emerald: #16A477;
  --fs-body: #A9B9D4;
  --fs-heading: #E8EEF8;
  --fs-border: #203B6B;
  --fs-amber: #E5A93B;
}

html, body, [data-testid="stAppViewContainer"] {
  background-color: var(--fs-bg);
  background-image:
    linear-gradient(rgba(32, 59, 107, 0.14) 1px, transparent 1px),
    linear-gradient(90deg, rgba(32, 59, 107, 0.14) 1px, transparent 1px);
  background-size: 32px 32px;
  color: var(--fs-body);
  font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
}

[data-testid="stHeader"] {
  background: rgba(5, 11, 24, 0.92);
  border-bottom: 1px solid var(--fs-border);
}

[data-testid="stSidebar"] {
  background-color: #081226;
  border-right: 1px solid var(--fs-border);
}

h1, h2, h3, h4, .fs-display {
  font-family: 'Chakra Petch', 'Segoe UI', sans-serif !important;
  color: var(--fs-heading) !important;
  letter-spacing: 0.03em;
}

code, pre, .fs-mono, [data-testid="stCode"] code {
  font-family: 'IBM Plex Mono', Consolas, monospace !important;
}

.fs-panel {
  background: linear-gradient(180deg, rgba(16, 35, 68, 0.92) 0%, rgba(10, 23, 48, 0.96) 100%);
  border: 1px solid var(--fs-border);
  border-left: 3px solid var(--fs-crimson);
  border-radius: 2px;
  padding: 1rem 1.15rem;
  margin-bottom: 0.9rem;
  box-shadow: 0 0 18px rgba(5, 11, 24, 0.55);
}

.fs-panel-emerald {
  border-left-color: var(--fs-emerald);
}

.fs-topbar {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 0.75rem;
  padding: 0.85rem 1.1rem;
  margin-bottom: 1rem;
  background: var(--fs-surface);
  border: 1px solid var(--fs-border);
  border-top: 2px solid var(--fs-crimson);
  border-radius: 2px;
}

.fs-brand-title {
  font-family: 'Chakra Petch', sans-serif;
  font-size: 1.35rem;
  font-weight: 700;
  color: var(--fs-heading);
  letter-spacing: 0.12em;
  margin: 0;
}

.fs-brand-sub {
  font-family: 'IBM Plex Mono', monospace;
  font-size: 0.76rem;
  color: var(--fs-body);
  margin: 0.15rem 0 0 0;
}

.fs-badge {
  display: inline-block;
  font-family: 'IBM Plex Mono', monospace;
  font-size: 0.74rem;
  font-weight: 600;
  padding: 0.16rem 0.5rem;
  border-radius: 2px;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  border: 1px solid transparent;
}

.fs-badge-verified, .fs-badge-emerald {
  background: rgba(22, 164, 119, 0.16);
  color: #5CE1B5;
  border-color: var(--fs-emerald);
}

.fs-badge-modified, .fs-badge-missing, .fs-badge-failed, .fs-badge-high, .fs-badge-crimson {
  background: rgba(232, 59, 80, 0.18);
  color: #FF8C9A;
  border-color: var(--fs-crimson);
}

.fs-badge-registered, .fs-badge-examined, .fs-badge-info {
  background: rgba(169, 185, 212, 0.14);
  color: var(--fs-heading);
  border-color: #3C5D96;
}

.fs-badge-medium {
  background: rgba(229, 169, 59, 0.16);
  color: #F6CB77;
  border-color: var(--fs-amber);
}

.fs-kv-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 0.65rem;
  margin: 0.5rem 0 0.85rem 0;
}

.fs-kv-cell {
  background: rgba(5, 11, 24, 0.62);
  border: 1px solid var(--fs-border);
  border-radius: 2px;
  padding: 0.55rem 0.75rem;
}

.fs-kv-label {
  font-family: 'Chakra Petch', sans-serif;
  font-size: 0.72rem;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  color: var(--fs-body);
}

.fs-kv-val {
  font-family: 'IBM Plex Mono', monospace;
  font-size: 0.88rem;
  color: var(--fs-heading);
  word-break: break-word;
  margin-top: 0.2rem;
}

.stButton > button, .stDownloadButton > button {
  background-color: var(--fs-surface-hi);
  color: var(--fs-heading);
  border: 1px solid var(--fs-border);
  border-radius: 2px;
  font-family: 'Chakra Petch', sans-serif;
  font-weight: 600;
  letter-spacing: 0.04em;
  transition: border-color 140ms ease, box-shadow 140ms ease, background-color 140ms ease;
}

.stButton > button[kind="primary"] {
  background-color: var(--fs-crimson);
  color: #FFFFFF;
  border-color: #FF6B7C;
  box-shadow: 0 0 12px rgba(232, 59, 80, 0.28);
}

.stButton > button:hover, .stDownloadButton > button:hover {
  border-color: var(--fs-crimson);
  box-shadow: 0 0 10px rgba(232, 59, 80, 0.22);
}

button:focus-visible, input:focus-visible, textarea:focus-visible, select:focus-visible {
  outline: 2px solid var(--fs-crimson) !important;
  outline-offset: 2px !important;
}

[data-testid="stDataFrame"] table, table {
  border-collapse: collapse;
  width: 100%;
  font-size: 0.86rem;
}

[data-testid="stMetric"] {
  background: var(--fs-surface);
  border: 1px solid var(--fs-border);
  border-radius: 2px;
  padding: 0.65rem 0.85rem;
}

[data-testid="stMetricLabel"] {
  color: var(--fs-body) !important;
  font-family: 'Chakra Petch', sans-serif;
}

[data-testid="stMetricValue"] {
  color: var(--fs-heading) !important;
  font-family: 'IBM Plex Mono', monospace;
}

[data-testid="stTabs"] button[role="tab"] {
  font-family: 'Chakra Petch', sans-serif;
  color: var(--fs-body);
  border-radius: 2px 2px 0 0;
}

[data-testid="stTabs"] button[aria-selected="true"] {
  color: var(--fs-heading) !important;
  border-bottom: 2px solid var(--fs-crimson) !important;
}

@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after {
    transition: none !important;
    animation: none !important;
  }
}
</style>
"""


def inject_theme() -> None:
    """Inject the FORENSIGHT custom CSS into the current Streamlit page."""
    st.markdown(WORKBENCH_CSS, unsafe_allow_html=True)
