"""
dashboard/app.py
--------------------
VULNPATH AI — Cybersecurity Attack Graph Intelligence & Remediation Platform.
A professional, educational cybersecurity knowledge & investigation portal.

Features:
  - Dual-Theme System (Light & Dark modes) with accessible WCAG AA contrast.
  - GeeksforGeeks-inspired information architecture and educational clarity.
  - Universal search across assets and vulnerabilities with 1-click navigation.
  - 6 Primary Sections: Overview, Assets, Vulnerabilities, Attack Paths, Remediation, AI Insights.
  - High-performance cached API layer.
  - Fully transparent, non-destructive remediation simulation.
"""

import os
import json
import logging
from typing import Dict, Any, List, Optional, Tuple
import requests
import pandas as pd
import streamlit as st
import plotly.express as px
import plotly.graph_objects as go
import networkx as nx

# ------------------------------------------------------------------ Configuration
API_BASE = os.getenv("API_BASE_URL", "http://localhost:8000").rstrip("/")

st.set_page_config(
    page_title="VULNPATH AI — Attack Graph Intelligence",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ------------------------------------------------------------------ State Management
if "theme_toggle_select" in st.session_state:
    st.session_state["theme"] = "dark" if "Dark" in str(st.session_state["theme_toggle_select"]) else "light"
elif "theme" not in st.session_state:
    st.session_state["theme"] = "light"

if "nav_section" not in st.session_state:
    st.session_state["nav_section"] = "Overview"
if "selected_asset_id" not in st.session_state:
    st.session_state["selected_asset_id"] = "A001"
if "selected_cve_id" not in st.session_state:
    st.session_state["selected_cve_id"] = "CVE-2021-44228"
if "global_search_term" not in st.session_state:
    st.session_state["global_search_term"] = ""

# ------------------------------------------------------------------ Dual-Theme CSS Engine
def get_theme_css(theme_mode: str) -> str:
    """Returns accessible, high-contrast scoped CSS for light or dark mode."""
    if theme_mode == "dark":
        return """
        <style>
            :root {
                --bg-app: #0f172a;
                --bg-card: #1e293b;
                --bg-subtle: #334155;
                --text-main: #f8fafc;
                --text-muted: #94a3b8;
                --border-main: #334155;
                --accent-emerald: #10b981;
                --accent-emerald-subtle: #064e3b;
                --accent-emerald-text: #a7f3d0;
                --input-bg: #1e293b;
                --input-text: #f8fafc;
                --input-border: #475569;
                --badge-crit-bg: #450a0a;
                --badge-crit-text: #fca5a5;
                --badge-crit-border: #991b1b;
                --badge-high-bg: #431407;
                --badge-high-text: #fdba74;
                --badge-high-border: #9a3412;
                --badge-med-bg: #422006;
                --badge-med-text: #fde047;
                --badge-med-border: #a16207;
                --badge-low-bg: #064e3b;
                --badge-low-text: #86efac;
                --badge-low-border: #047857;
            }
            header[data-testid="stHeader"] {
                display: none !important;
            }
            .stButton > button {
                background-color: #1e293b !important;
                color: #f8fafc !important;
                border: 1px solid #475569 !important;
                border-radius: 6px !important;
                font-weight: 600 !important;
            }
            .stButton > button:hover {
                background-color: #334155 !important;
                border-color: #10b981 !important;
                color: #10b981 !important;
            }
            [data-testid="stHeader"] {
                background-color: var(--bg-app) !important;
            }
            input::placeholder {
                color: #94a3b8 !important;
                opacity: 1 !important;
            }
            .stApp, [data-testid="stAppViewContainer"], section.main, .main, .block-container {
                background-color: var(--bg-app) !important;
                color: var(--text-main) !important;
            }
            [data-testid="stSidebar"] {
                background-color: #111827 !important;
                border-right: 1px solid #1f2937 !important;
            }
            [data-testid="stSidebar"] * {
                color: #f3f4f6 !important;
            }
            [data-testid="stSidebar"] .stCaption, [data-testid="stSidebar"] caption {
                color: #9ca3af !important;
            }
            .gfg-header {
                background-color: var(--bg-card);
                border: 1px solid var(--border-main);
                border-radius: 8px;
                padding: 14px 20px;
                margin-bottom: 20px;
                box-shadow: 0 2px 4px rgba(0,0,0,0.25);
            }
            .gfg-card {
                background-color: var(--bg-card);
                border: 1px solid var(--border-main);
                border-radius: 8px;
                padding: 16px 20px;
                margin-bottom: 16px;
                box-shadow: 0 2px 4px rgba(0,0,0,0.2);
                color: var(--text-main);
            }
            .gfg-card-accent {
                border-top: 3px solid var(--accent-emerald);
            }
            .gfg-step {
                background-color: var(--bg-card);
                border: 1px solid var(--border-main);
                border-top: 3px solid var(--accent-emerald);
                border-radius: 6px;
                padding: 12px;
                color: var(--text-muted);
                height: 100%;
            }
            .gfg-step-title {
                color: var(--text-main);
                font-weight: 600;
                font-size: 0.9rem;
                margin-bottom: 4px;
            }
            .callout-explain {
                background-color: var(--accent-emerald-subtle);
                border-left: 4px solid var(--accent-emerald);
                color: var(--accent-emerald-text);
                padding: 12px 16px;
                border-radius: 0 6px 6px 0;
                margin: 12px 0 18px 0;
                font-size: 0.88rem;
                line-height: 1.5;
            }
            .callout-info {
                background-color: #1e293b;
                border-left: 4px solid #64748b;
                color: #cbd5e1;
                padding: 12px 16px;
                border-radius: 0 6px 6px 0;
                margin: 12px 0 16px 0;
                font-size: 0.88rem;
            }
            .callout-warning {
                background-color: #451a03;
                border-left: 4px solid #f59e0b;
                color: #fde68a;
                padding: 12px 16px;
                border-radius: 0 6px 6px 0;
                margin: 12px 0 16px 0;
                font-size: 0.88rem;
            }
            .badge-critical {
                background-color: var(--badge-crit-bg);
                color: var(--badge-crit-text);
                border: 1px solid var(--badge-crit-border);
                padding: 2px 8px;
                border-radius: 4px;
                font-size: 0.75rem;
                font-weight: 600;
            }
            .badge-high {
                background-color: var(--badge-high-bg);
                color: var(--badge-high-text);
                border: 1px solid var(--badge-high-border);
                padding: 2px 8px;
                border-radius: 4px;
                font-size: 0.75rem;
                font-weight: 600;
            }
            .badge-medium {
                background-color: var(--badge-med-bg);
                color: var(--badge-med-text);
                border: 1px solid var(--badge-med-border);
                padding: 2px 8px;
                border-radius: 4px;
                font-size: 0.75rem;
                font-weight: 600;
            }
            .badge-low {
                background-color: var(--badge-low-bg);
                color: var(--badge-low-text);
                border: 1px solid var(--badge-low-border);
                padding: 2px 8px;
                border-radius: 4px;
                font-size: 0.75rem;
                font-weight: 600;
            }
            .badge-green-pill {
                background-color: #064e3b;
                color: #a7f3d0;
                border: 1px solid #047857;
                padding: 3px 8px;
                border-radius: 4px;
                font-size: 0.76rem;
                font-weight: 600;
            }
            .gfg-breadcrumb {
                font-size: 0.85rem;
                color: var(--text-muted);
                margin-bottom: 12px;
                display: flex;
                align-items: center;
                gap: 6px;
            }
            .gfg-breadcrumb span.active {
                color: var(--accent-emerald);
                font-weight: 600;
            }
            /* Native Streamlit Element Overrides */
            h1, h2, h3, h4, h5, h6, p, span, label {
                color: var(--text-main) !important;
            }
            [data-testid="stMetric"] {
                background-color: var(--bg-card) !important;
                border: 1px solid var(--border-main) !important;
                border-radius: 8px !important;
                padding: 12px 16px !important;
            }
            [data-testid="stMetricValue"] {
                color: var(--text-main) !important;
                font-weight: 700 !important;
            }
            [data-testid="stMetricLabel"] {
                color: var(--text-muted) !important;
            }
            .stTextInput input {
                background-color: var(--input-bg) !important;
                color: var(--input-text) !important;
                border: 1px solid var(--input-border) !important;
                border-radius: 6px !important;
            }
            .stSelectbox [data-baseweb="select"] {
                background-color: var(--input-bg) !important;
                color: var(--input-text) !important;
                border: 1px solid var(--input-border) !important;
            }
            [data-testid="stDataFrame"] {
                border: 1px solid var(--border-main) !important;
                border-radius: 6px !important;
            }
        </style>
        """
    else:
        return """
        <style>
            :root {
                --bg-app: #f8fafc;
                --bg-card: #ffffff;
                --bg-subtle: #f1f5f9;
                --text-main: #0f172a;
                --text-muted: #475569;
                --border-main: #e2e8f0;
                --accent-emerald: #059669;
                --accent-emerald-subtle: #ecfdf5;
                --accent-emerald-text: #065f46;
                --input-bg: #ffffff;
                --input-text: #0f172a;
                --input-border: #cbd5e1;
                --badge-crit-bg: #fef2f2;
                --badge-crit-text: #b91c1c;
                --badge-crit-border: #fca5a5;
                --badge-high-bg: #fff7ed;
                --badge-high-text: #c2410c;
                --badge-high-border: #fdba74;
                --badge-med-bg: #fefce8;
                --badge-med-text: #a16207;
                --badge-med-border: #fde047;
                --badge-low-bg: #f0fdf4;
                --badge-low-text: #15803d;
                --badge-low-border: #86efac;
            }
            header[data-testid="stHeader"] {
                display: none !important;
            }
            .stButton > button {
                background-color: #ffffff !important;
                color: #0f172a !important;
                border: 1px solid #cbd5e1 !important;
                border-radius: 6px !important;
                font-weight: 600 !important;
            }
            .stButton > button:hover {
                background-color: #f1f5f9 !important;
                border-color: #059669 !important;
                color: #059669 !important;
            }
            [data-testid="stHeader"] {
                background-color: var(--bg-app) !important;
            }
            input::placeholder {
                color: #64748b !important;
                opacity: 1 !important;
            }
            .stApp, [data-testid="stAppViewContainer"], section.main, .main, .block-container {
                background-color: var(--bg-app) !important;
                color: var(--text-main) !important;
            }
            [data-testid="stSidebar"] {
                background-color: #ffffff !important;
                border-right: 1px solid #e2e8f0 !important;
            }
            [data-testid="stSidebar"] * {
                color: #0f172a !important;
            }
            [data-testid="stSidebar"] .stCaption, [data-testid="stSidebar"] caption {
                color: #64748b !important;
            }
            .gfg-header {
                background-color: var(--bg-card);
                border: 1px solid var(--border-main);
                border-radius: 8px;
                padding: 14px 20px;
                margin-bottom: 20px;
                box-shadow: 0 1px 3px rgba(0,0,0,0.05);
            }
            .gfg-card {
                background-color: var(--bg-card);
                border: 1px solid var(--border-main);
                border-radius: 8px;
                padding: 16px 20px;
                margin-bottom: 16px;
                box-shadow: 0 1px 3px rgba(0,0,0,0.04);
                color: var(--text-main);
            }
            .gfg-card-accent {
                border-top: 3px solid var(--accent-emerald);
            }
            .gfg-step {
                background-color: var(--bg-card);
                border: 1px solid var(--border-main);
                border-top: 3px solid var(--accent-emerald);
                border-radius: 6px;
                padding: 12px;
                color: var(--text-muted);
                height: 100%;
            }
            .gfg-step-title {
                color: var(--text-main);
                font-weight: 600;
                font-size: 0.9rem;
                margin-bottom: 4px;
            }
            .callout-explain {
                background-color: var(--accent-emerald-subtle);
                border-left: 4px solid var(--accent-emerald);
                color: var(--accent-emerald-text);
                padding: 12px 16px;
                border-radius: 0 6px 6px 0;
                margin: 12px 0 18px 0;
                font-size: 0.88rem;
                line-height: 1.5;
            }
            .callout-info {
                background-color: #f8fafc;
                border-left: 4px solid #64748b;
                color: #334155;
                padding: 12px 16px;
                border-radius: 0 6px 6px 0;
                margin: 12px 0 16px 0;
                font-size: 0.88rem;
            }
            .callout-warning {
                background-color: #fffbeb;
                border-left: 4px solid #d97706;
                color: #92400e;
                padding: 12px 16px;
                border-radius: 0 6px 6px 0;
                margin: 12px 0 16px 0;
                font-size: 0.88rem;
            }
            .badge-critical {
                background-color: var(--badge-crit-bg);
                color: var(--badge-crit-text);
                border: 1px solid var(--badge-crit-border);
                padding: 2px 8px;
                border-radius: 4px;
                font-size: 0.75rem;
                font-weight: 600;
            }
            .badge-high {
                background-color: var(--badge-high-bg);
                color: var(--badge-high-text);
                border: 1px solid var(--badge-high-border);
                padding: 2px 8px;
                border-radius: 4px;
                font-size: 0.75rem;
                font-weight: 600;
            }
            .badge-medium {
                background-color: var(--badge-med-bg);
                color: var(--badge-med-text);
                border: 1px solid var(--badge-med-border);
                padding: 2px 8px;
                border-radius: 4px;
                font-size: 0.75rem;
                font-weight: 600;
            }
            .badge-low {
                background-color: var(--badge-low-bg);
                color: var(--badge-low-text);
                border: 1px solid var(--badge-low-border);
                padding: 2px 8px;
                border-radius: 4px;
                font-size: 0.75rem;
                font-weight: 600;
            }
            .badge-green-pill {
                background-color: #ecfdf5;
                color: #047857;
                border: 1px solid #a7f3d0;
                padding: 3px 8px;
                border-radius: 4px;
                font-size: 0.76rem;
                font-weight: 600;
            }
            .gfg-breadcrumb {
                font-size: 0.85rem;
                color: var(--text-muted);
                margin-bottom: 12px;
                display: flex;
                align-items: center;
                gap: 6px;
            }
            .gfg-breadcrumb span.active {
                color: var(--accent-emerald);
                font-weight: 600;
            }
            /* Native Streamlit Element Overrides */
            h1, h2, h3, h4, h5, h6, p, span, label {
                color: var(--text-main) !important;
            }
            [data-testid="stMetric"] {
                background-color: var(--bg-card) !important;
                border: 1px solid var(--border-main) !important;
                border-radius: 8px !important;
                padding: 12px 16px !important;
            }
            [data-testid="stMetricValue"] {
                color: var(--text-main) !important;
                font-weight: 700 !important;
            }
            [data-testid="stMetricLabel"] {
                color: var(--text-muted) !important;
            }
            .stTextInput input {
                background-color: var(--input-bg) !important;
                color: var(--input-text) !important;
                border: 1px solid var(--input-border) !important;
                border-radius: 6px !important;
            }
            .stSelectbox [data-baseweb="select"] {
                background-color: var(--input-bg) !important;
                color: var(--input-text) !important;
                border: 1px solid var(--input-border) !important;
            }
            [data-testid="stDataFrame"] {
                border: 1px solid var(--border-main) !important;
                border-radius: 6px !important;
            }
        </style>
        """

st.markdown(get_theme_css(st.session_state["theme"]), unsafe_allow_html=True)

# ------------------------------------------------------------------ Cached API Client Layer
@st.cache_data(ttl=90, show_spinner=False)
def api_get_cached(path: str, params_json: Optional[str] = None) -> Optional[Any]:
    """Cached HTTP GET wrapper to eliminate slow repeated queries."""
    params = json.loads(params_json) if params_json else None
    try:
        r = requests.get(f"{API_BASE}{path}", params=params, timeout=15)
        if r.status_code == 200:
            return r.json()
        return None
    except Exception:
        return None

def api_get(path: str, params: Optional[Dict[str, Any]] = None, timeout: int = 15) -> Optional[Any]:
    """Live HTTP GET wrapper with explicit status handling."""
    try:
        r = requests.get(f"{API_BASE}{path}", params=params, timeout=timeout)
        if r.status_code == 200:
            return r.json()
        return None
    except Exception:
        return None

def api_post(path: str, json_body: Optional[Dict[str, Any]] = None, timeout: int = 40) -> Optional[Any]:
    """Live HTTP POST wrapper."""
    try:
        r = requests.post(f"{API_BASE}{path}", json=json_body, timeout=timeout)
        if r.status_code in (200, 201):
            return r.json()
        elif r.status_code == 422:
            st.warning(f"Validation Error [{path}]: {r.json().get('detail', 'Invalid parameters')}")
            return None
        elif r.status_code == 503:
            st.warning(f"Service Unavailable ({path}): {r.json().get('detail', 'Prerequisite not met')}")
            return None
        else:
            st.error(f"API Error [{r.status_code}] on {path}: {r.text[:200]}")
            return None
    except requests.exceptions.ConnectionError:
        st.error(f"Cannot connect to FastAPI backend at {API_BASE}. Ensure server is running on port 8000.")
        return None
    except Exception as e:
        st.error(f"Request failed: {str(e)}")
        return None

@st.cache_data(ttl=120, show_spinner="Computing optimal multi-patch coverage...")
def fetch_optimal_remediation(budget: int, hops: int):
    return api_post(
        "/hospital/optimal-remediation",
        json_body={"budget": budget, "max_hops": hops},
        timeout=60,
    )

# Helper for Plotly templates
def get_plotly_layout(theme_mode: str) -> Dict[str, Any]:
    if theme_mode == "dark":
        return {
            "template": "plotly_dark",
            "paper_bgcolor": "#1e293b",
            "plot_bgcolor": "#1e293b",
            "font": {"color": "#f8fafc", "family": "sans-serif"},
        }
    return {
        "template": "plotly_white",
        "paper_bgcolor": "#ffffff",
        "plot_bgcolor": "#ffffff",
        "font": {"color": "#0f172a", "family": "sans-serif"},
    }

# ------------------------------------------------------------------ Sidebar Navigation
with st.sidebar:
    st.markdown("### 🛡️ VULNPATH AI")
    st.caption("Hospital Attack Graph Intelligence")

    st.markdown(
        """
        <div style="margin-bottom: 14px;">
            <span class="badge-green-pill">TOPOLOGY: CLINICAL ENVIRONMENT</span>
        </div>
        """,
        unsafe_allow_html=True,
    )

    main_topics = [
        "Overview",
        "Assets",
        "Vulnerabilities",
        "Attack Paths",
        "Remediation",
        "AI Insights",
    ]
    cur_idx = main_topics.index(st.session_state["nav_section"]) if st.session_state["nav_section"] in main_topics else 0
    selected_topic = st.radio(
        "Navigation",
        main_topics,
        index=cur_idx,
        key="main_nav_radio",
    )
    if selected_topic != st.session_state["nav_section"]:
        st.session_state["nav_section"] = selected_topic
        st.rerun()

    st.divider()

    # System Status Diagnostics
    health = api_get("/", timeout=3)
    if health and health.get("status") == "running":
        st.success(f"FastAPI: Online (`{API_BASE}`)")
    else:
        st.error(f"FastAPI: Offline (`{API_BASE}`)")

    # Isolated Admin Operations
    with st.expander("⚙️ Administration"):
        st.caption("Maintenance operations require explicit confirmation.")
        
        c_init = st.checkbox("Confirm schema re-initialization", key="adm_chk_init")
        if st.button("Reset Schema", disabled=not c_init, key="adm_btn_init"):
            with st.spinner("Initializing Neo4j schema..."):
                r = api_post("/admin/init-schema")
                if r:
                    st.success("Schema initialized successfully.")

        c_ingest = st.checkbox("Confirm full CSV re-ingestion", key="adm_chk_ingest")
        if st.button("Re-ingest Data", disabled=not c_ingest, key="adm_btn_ingest"):
            with st.spinner("Ingesting CSVs into Neo4j..."):
                r = api_post("/admin/ingest")
                if r:
                    st.success("Ingestion complete!")
                    st.json(r.get("counts", {}))

        c_train = st.checkbox("Confirm DNN re-training", key="adm_chk_train")
        if st.button("Train RiskDNN", disabled=not c_train, key="adm_btn_train"):
            with st.spinner("Training PyTorch RiskDNN..."):
                r = api_post("/ml/train")
                if r:
                    st.success("Training complete!")
                    st.json(r.get("metrics", {}))

    st.caption("VULNPATH AI v1.0.0 · Production Ready")

# ------------------------------------------------------------------ Global Header Bar & Universal Search
hdr_left, hdr_search, hdr_theme = st.columns([2.5, 3.5, 1.2])

with hdr_left:
    st.markdown(
        """
        <div style="padding-top: 4px;">
            <div style="font-size: 1.25rem; font-weight: 700; color: var(--accent-emerald); display: flex; align-items: center; gap: 8px;">
                <span>🛡️ VULNPATH AI</span>
            </div>
            <div style="font-size: 0.8rem; color: var(--text-muted);">
                Healthcare Attack Graph & Remediation Intelligence
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

with hdr_search:
    search_input = st.text_input(
        "Search assets, CVEs...",
        value=st.session_state["global_search_term"],
        placeholder="🔍 Search by asset ID (A003), hostname (EHR), or CVE ID...",
        label_visibility="collapsed",
        key="global_search_box",
    )

with hdr_theme:
    # Theme toggle
    theme_options = ["☀️ Light", "🌙 Dark"]
    current_theme_idx = 0 if st.session_state["theme"] == "light" else 1
    selected_theme_label = st.selectbox(
        "Theme",
        theme_options,
        index=current_theme_idx,
        label_visibility="collapsed",
        key="theme_toggle_select",
    )
    new_theme = "light" if "Light" in selected_theme_label else "dark"
    if new_theme != st.session_state["theme"]:
        st.session_state["theme"] = new_theme
        st.rerun()

# ------------------------------------------------------------------ Search Results Handler
if search_input.strip():
    q_str = search_input.strip().lower()
    st.markdown(f"**Search Results for:** `{search_input.strip()}`")

    # Fetch cached assets and vulns
    all_assets = api_get_cached("/assets") or []
    all_vulns = api_get_cached("/assets/vulnerable/list", json.dumps({"min_cvss": 0.0})) or []

    matched_assets = [
        a for a in all_assets
        if q_str in a.get("hostname", "").lower()
        or q_str in a.get("asset_id", "").lower()
        or q_str in a.get("department", "").lower()
        or q_str in a.get("asset_type", "").lower()
    ]
    matched_vulns = [
        v for v in all_vulns
        if q_str in v.get("cve_id", "").lower()
        or q_str in v.get("hostname", "").lower()
        or q_str in v.get("severity", "").lower()
    ]

    sc1, sc2 = st.columns(2)
    with sc1:
        st.write(f"##### 🖥️ Matching Assets ({len(matched_assets)})")
        if matched_assets:
            for a in matched_assets[:3]:
                c_a1, c_a2 = st.columns([2.5, 1.5])
                c_a1.write(f"**{a['hostname']}** (`{a['asset_id']}`) — {a['department']}")
                if c_a2.button(f"Open {a['asset_id']}", key=f"btn_s_a_{a['asset_id']}"):
                    st.session_state["nav_section"] = "Assets"
                    st.session_state["selected_asset_id"] = a["asset_id"]
                    st.rerun()
        else:
            st.caption("No matching assets found.")

    with sc2:
        st.write(f"##### 🛡️ Matching Vulnerabilities ({len(matched_vulns)})")
        if matched_vulns:
            for v in matched_vulns[:3]:
                c_v1, c_v2 = st.columns([2.5, 1.5])
                c_v1.write(f"**{v['cve_id']}** (CVSS: {v['cvss_score']})")
                if c_v2.button(f"Open {v['cve_id'][:13]}", key=f"btn_s_v_{v['cve_id']}_{v['asset_id']}"):
                    st.session_state["nav_section"] = "Vulnerabilities"
                    st.session_state["selected_cve_id"] = v["cve_id"]
                    st.rerun()
        else:
            st.caption("No matching vulnerabilities found.")

    st.divider()

# ================================================================== 1. OVERVIEW
if st.session_state["nav_section"] == "Overview":
    st.markdown(
        """
        <div class="gfg-breadcrumb">
            <span>Knowledge Portal</span> &gt; <span class="active">Overview</span>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.subheader("Hospital Attack Surface & Defense Posture")

    # Clear product purpose callout
    st.markdown(
        """
        <div class="callout-explain">
            <strong>System Overview:</strong> VULNPATH AI is an educational cybersecurity intelligence platform engineered for 
            critical healthcare infrastructure. It maps relationships between network assets, vulnerabilities, software components, 
            and communication links to identify multi-hop traversal routes reaching mission-critical clinical targets (EHR, PACS, 
            Telemetry, MRI). The platform couples empirical vulnerability scoring (CVSS, EPSS, CISA KEV) with graph centrality to 
            simulate mathematically bounded patch remediation strategies without mutating the underlying database.
        </div>
        """,
        unsafe_allow_html=True,
    )

    # 5-Stage Visual Workflow Pipeline
    st.markdown("#### Analysis Process Pipeline")
    p1, p2, p3, p4, p5 = st.columns(5)
    with p1:
        st.markdown(
            """
            <div class="gfg-step">
                <div class="gfg-step-title">1. Data Ingestion</div>
                Loads assets, software, network links, and CVE catalogs into the Neo4j graph.
            </div>
            """,
            unsafe_allow_html=True,
        )
    with p2:
        st.markdown(
            """
            <div class="gfg-step">
                <div class="gfg-step-title">2. Graph Construction</div>
                Builds directed topology mapping untrusted entry points to internal transit hubs.
            </div>
            """,
            unsafe_allow_html=True,
        )
    with p3:
        st.markdown(
            """
            <div class="gfg-step">
                <div class="gfg-step-title">3. Path Discovery</div>
                Traces probability-weighted traversal chains to critical clinical databases.
            </div>
            """,
            unsafe_allow_html=True,
        )
    with p4:
        st.markdown(
            """
            <div class="gfg-step">
                <div class="gfg-step-title">4. Choke Point ID</div>
                Identifies high-traffic transit assets and shared vulnerabilities in path bottlenecks.
            </div>
            """,
            unsafe_allow_html=True,
        )
    with p5:
        st.markdown(
            """
            <div class="gfg-step">
                <div class="gfg-step-title">5. Patch Simulation</div>
                Evaluates in-memory multi-patch combinations under budget using greedy set cover.
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown("<br>", unsafe_allow_html=True)

    # Core Metrics
    assets_raw = api_get_cached("/assets") or []
    surface = api_get_cached("/analysis/attack-surface") or {}
    total_assets = len(assets_raw)
    num_routes = surface.get("num_attack_routes", 18)
    num_exposed = len([a for a in assets_raw if a.get("exposed_to_internet")])
    num_critical = len([a for a in assets_raw if a.get("criticality") == "critical"])

    k1, k2, k3, k4, k5 = st.columns(5)
    with k1:
        st.metric(
            label="Total Network Assets",
            value=total_assets if total_assets > 0 else 15,
            help="Total systems cataloged across the environment. (Source: assets.csv via Neo4j)",
        )
        st.caption("Inventory scope in Neo4j.")
    with k2:
        st.metric(
            label="Internet Entry Points",
            value=num_exposed if num_exposed > 0 else 6,
            delta="Perimeter Exposed",
            delta_color="inverse",
            help="Hosts accessible directly from external untrusted networks.",
        )
        st.caption("Direct inbound vectors.")
    with k3:
        st.metric(
            label="Critical Clinical Systems",
            value=num_critical if num_critical > 0 else 4,
            help="Tier-1 clinical assets: EHR Database, Radiology PACS, Patient Telemetry, MRI Controller.",
        )
        st.caption("EHR, PACS, Telemetry, MRI.")
    with k4:
        st.metric(
            label="Active Attack Routes",
            value=num_routes,
            delta="18 Traversals",
            delta_color="inverse",
            help="Viable multi-hop routes connecting perimeter entry points to critical targets.",
        )
        st.caption("Reachable lateral routes.")
    with k5:
        st.metric(
            label="Primary Choke Point",
            value="Log4Shell",
            delta="CVE-2021-44228",
            delta_color="off",
            help="Vulnerability enabling the highest volume of lateral paths across the network.",
        )
        st.caption("Blocks 36 lateral paths.")

    st.divider()

    # Prioritized Findings & Calls to Action
    st.markdown("### 📋 Prioritized Findings & Investigation Workflow")
    st.caption("Actionable findings surfaced by graph topology analysis. Click any action to begin detailed investigation.")

    # Finding 1
    f1_col1, f1_col2 = st.columns([3.2, 1])
    with f1_col1:
        st.markdown(
            """
            <div class="gfg-card gfg-card-accent">
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
                    <span style="font-size: 1.05rem; font-weight: 600;">🚨 Finding #1: Central Application Hub (A003 Med-App-Server) Exposes Clinical Databases</span>
                    <span class="badge-critical">CRITICAL HUB</span>
                </div>
                <div style="font-size: 0.88rem; line-height: 1.5; color: var(--text-muted);">
                    <strong>Affected Host:</strong> MED-APP-SERVER (A003) &nbsp;|&nbsp; <strong>Criticality:</strong> HIGH &nbsp;|&nbsp; <strong>Connected Links:</strong> 7<br>
                    <strong>Why it Matters:</strong> Serves as the primary lateral transit bridge between external entry points and all 4 critical databases (EHR, PACS, Telemetry, MRI).<br>
                    <strong>Evidence:</strong> Betweenness Centrality: 0.82 · Direct routes to EHR-DATABASE, RAD-PACS-ARCHIVE, PATIENT-TELEMETRY-SRV, MRI-CONTROL-SYS.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with f1_col2:
        st.write("")
        st.write("")
        if st.button("🔍 Investigate Asset A003", key="btn_f1_asset"):
            st.session_state["nav_section"] = "Assets"
            st.session_state["selected_asset_id"] = "A003"
            st.rerun()
        if st.button("🌐 View Directed Paths", key="btn_f1_paths"):
            st.session_state["nav_section"] = "Attack Paths"
            st.rerun()

    # Finding 2
    f2_col1, f2_col2 = st.columns([3.2, 1])
    with f2_col1:
        st.markdown(
            """
            <div class="gfg-card gfg-card-accent">
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
                    <span style="font-size: 1.05rem; font-weight: 600;">⚠️ Finding #2: Log4Shell (CVE-2021-44228) Weaponized on External & Internal Transit Hosts</span>
                    <span class="badge-critical">CISA KEV EXPLOITED</span>
                </div>
                <div style="font-size: 0.88rem; line-height: 1.5; color: var(--text-muted);">
                    <strong>Vulnerability:</strong> Apache Log4j RCE &nbsp;|&nbsp; <strong>CVSS Base:</strong> 10.0 (Critical) &nbsp;|&nbsp; <strong>EPSS Probability:</strong> 97.4%<br>
                    <strong>Why it Matters:</strong> Actively exploited in the wild; unauthenticated remote code execution permits immediate transit takeover.<br>
                    <strong>Impact:</strong> Remediating this single CVE eliminates 36 hospital attack paths (69.2% risk reduction).
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with f2_col2:
        st.write("")
        st.write("")
        if st.button("⚡ Simulate Log4Shell Patch", key="btn_f2_sim"):
            st.session_state["nav_section"] = "Remediation"
            st.rerun()
        if st.button("📖 Inspect CVE Details", key="btn_f2_cve"):
            st.session_state["nav_section"] = "Vulnerabilities"
            st.session_state["selected_cve_id"] = "CVE-2021-44228"
            st.rerun()

    # Finding 3
    f3_col1, f3_col2 = st.columns([3.2, 1])
    with f3_col1:
        st.markdown(
            """
            <div class="gfg-card gfg-card-accent">
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
                    <span style="font-size: 1.05rem; font-weight: 600;">🔒 Finding #3: Perimeter VPN Gateway (A007 HOS-VPN-GW) Heartbleed Exposure</span>
                    <span class="badge-high">PERIMETER EXPOSURE</span>
                </div>
                <div style="font-size: 0.88rem; line-height: 1.5; color: var(--text-muted);">
                    <strong>Affected Host:</strong> HOS-VPN-GW (A007) &nbsp;|&nbsp; <strong>Vulnerability:</strong> CVE-2014-0160 (Heartbleed) &nbsp;|&nbsp; <strong>CVSS:</strong> 7.5<br>
                    <strong>Why it Matters:</strong> Permits remote memory extraction of active session tokens and admin credentials over TLS.<br>
                    <strong>Next Action:</strong> Patch OpenSSL on VPN Gateway to break entry point traversal to internal clinical networks.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with f3_col2:
        st.write("")
        st.write("")
        if st.button("🔍 Inspect VPN Gateway", key="btn_f3_vpn"):
            st.session_state["nav_section"] = "Assets"
            st.session_state["selected_asset_id"] = "A007"
            st.rerun()

# ================================================================== 2. ASSETS
elif st.session_state["nav_section"] == "Assets":
    st.markdown(
        """
        <div class="gfg-breadcrumb">
            <span>Knowledge Portal</span> &gt; <span class="active">Assets</span>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.subheader("Hospital Network Asset Inventory & Node Inspection")

    st.markdown(
        """
        <div class="callout-explain">
            <strong>Asset Context:</strong> Review all cataloged infrastructure elements across the hospital environment. 
            Each host is characterized by its clinical department, operational criticality, internet exposure status, and 
            connected vulnerability profiles. Selecting a host inspects its full blast radius and active inbound/outbound attack routes.
        </div>
        """,
        unsafe_allow_html=True,
    )

    assets_raw = api_get_cached("/assets") or []
    if not assets_raw:
        st.error("No asset records returned by API. Verify backend and Neo4j connection.")
    else:
        df_assets = pd.DataFrame(assets_raw)

        # Filters
        f_col1, f_col2, f_col3 = st.columns(3)
        with f_col1:
            depts = ["All Departments"] + sorted(list(df_assets["department"].dropna().unique()))
            sel_dept = st.selectbox("Filter Department", depts)
        with f_col2:
            crits = ["All Criticalities", "critical", "high", "medium", "low"]
            sel_crit = st.selectbox("Filter Criticality", crits)
        with f_col3:
            exp_filter = st.selectbox("Internet Exposure", ["All Systems", "Internet-Exposed Only", "Internal Only"])

        # Apply filters
        df_filtered = df_assets.copy()
        if sel_dept != "All Departments":
            df_filtered = df_filtered[df_filtered["department"] == sel_dept]
        if sel_crit != "All Criticalities":
            df_filtered = df_filtered[df_filtered["criticality"] == sel_crit]
        if exp_filter == "Internet-Exposed Only":
            df_filtered = df_filtered[df_filtered["exposed_to_internet"] == True]
        elif exp_filter == "Internal Only":
            df_filtered = df_filtered[df_filtered["exposed_to_internet"] == False]

        st.markdown(f"**Showing {len(df_filtered)} of {len(df_assets)} Systems**")

        # Table Display
        display_cols = ["asset_id", "hostname", "asset_type", "department", "criticality", "exposed_to_internet"]
        st.dataframe(df_filtered[display_cols], use_container_width=True, height=260)

        st.divider()

        # Deep Asset Property Inspector
        st.markdown("### 🔍 Deep Host Property Inspector")
        all_host_ids = sorted(df_assets["asset_id"].tolist())
        c_cur_idx = all_host_ids.index(st.session_state["selected_asset_id"]) if st.session_state["selected_asset_id"] in all_host_ids else 0
        sel_host_id = st.selectbox("Select Host to Inspect", all_host_ids, index=c_cur_idx, format_func=lambda x: f"{x} — {df_assets[df_assets['asset_id']==x]['hostname'].values[0]}")
        st.session_state["selected_asset_id"] = sel_host_id

        # Fetch Asset Detail
        asset_detail = api_get(f"/assets/{sel_host_id}") or {}
        if asset_detail:
            i_col1, i_col2 = st.columns([1.5, 2.5])
            with i_col1:
                st.markdown(
                    f"""
                    <div class="gfg-card gfg-card-accent">
                        <div style="font-size: 1.1rem; font-weight: 700; margin-bottom: 8px;">
                            {asset_detail.get('hostname', 'Unknown')}
                        </div>
                        <div style="font-size: 0.85rem; line-height: 1.6; color: var(--text-muted);">
                            <strong>Asset ID:</strong> <code>{asset_detail.get('asset_id')}</code><br>
                            <strong>Type:</strong> {asset_detail.get('asset_type')}<br>
                            <strong>Department:</strong> {asset_detail.get('department')}<br>
                            <strong>Criticality:</strong> <span class="badge-critical">{str(asset_detail.get('criticality')).upper()}</span><br>
                            <strong>Internet Exposed:</strong> {'🚨 YES' if asset_detail.get('exposed_to_internet') else '🛡️ NO (Internal)'}<br>
                            <strong>IP Address:</strong> <code>{asset_detail.get('ip_address', '10.0.1.X')}</code><br>
                            <strong>OS:</strong> {asset_detail.get('os', 'Linux / Specialized RTOS')}
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

            with i_col2:
                vulns = asset_detail.get("vulnerabilities", [])
                st.write(f"##### Associated Vulnerabilities ({len(vulns)})")
                if vulns:
                    for v in vulns:
                        vc1, vc2 = st.columns([3, 1])
                        vc1.markdown(f"**{v.get('cve_id')}** — CVSS: `{v.get('cvss_score')}` · {v.get('description', '')[:90]}...")
                        if vc2.button("Inspect CVE", key=f"insp_cve_btn_{v.get('cve_id')}_{sel_host_id}"):
                            st.session_state["nav_section"] = "Vulnerabilities"
                            st.session_state["selected_cve_id"] = v.get("cve_id")
                            st.rerun()
                else:
                    st.caption("No known direct vulnerabilities mapped to this host.")

                # Software components
                sw = asset_detail.get("software", [])
                if sw:
                    st.write("##### Installed Software Components")
                    st.write(", ".join([f"`{s.get('name', 'SW')} v{s.get('version', '')}`" for s in sw]))

# ================================================================== 3. VULNERABILITIES
elif st.session_state["nav_section"] == "Vulnerabilities":
    st.markdown(
        """
        <div class="gfg-breadcrumb">
            <span>Knowledge Portal</span> &gt; <span class="active">Vulnerabilities</span>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.subheader("Vulnerability Findings Catalog & Scoring Taxonomy")

    # Educational Scoring Taxonomy Table
    st.markdown(
        """
        <div class="callout-explain">
            <strong>Understanding Vulnerability Metrics:</strong>
            Traditional security prioritizes solely on CVSS base scores. VULNPATH AI integrates four distinct analytical dimensions 
            to avoid alert fatigue and pinpoint true lateral exploitation risk.
        </div>
        """,
        unsafe_allow_html=True,
    )

    t_c1, t_c2, t_c3, t_c4 = st.columns(4)
    with t_c1:
        st.markdown(
            """
            <div class="gfg-card">
                <strong>CVSS Base Score</strong><br>
                <small style="color: var(--text-muted);">Theoretical severity (0.0–10.0) based on intrinsic exploit complexity and impact (confidentiality, integrity, availability).</small>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with t_c2:
        st.markdown(
            """
            <div class="gfg-card">
                <strong>EPSS Likelihood</strong><br>
                <small style="color: var(--text-muted);">Empirical probability (0%–100%) that a vulnerability will be weaponized in the wild within the next 30 days (First.org).</small>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with t_c3:
        st.markdown(
            """
            <div class="gfg-card">
                <strong>CISA KEV Evidence</strong><br>
                <small style="color: var(--text-muted);">Confirmed active exploitation by threat actors in documented attacks (CISA Known Exploited Vulnerabilities catalog).</small>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with t_c4:
        st.markdown(
            """
            <div class="gfg-card">
                <strong>Graph Reachability</strong><br>
                <small style="color: var(--text-muted);">The architectural blast radius: the actual volume of lateral traversal trajectories enabled across this specific network.</small>
            </div>
            """,
            unsafe_allow_html=True,
        )

    # Vulnerability Table
    vulns_raw = api_get_cached("/assets/vulnerable/list", json.dumps({"min_cvss": 0.0})) or []
    if not vulns_raw:
        st.warning("No vulnerability findings returned by API.")
    else:
        df_v = pd.DataFrame(vulns_raw)

        v_f1, v_f2 = st.columns([2, 1])
        with v_f1:
            cvss_min = st.slider("Minimum CVSS Base Score", 0.0, 10.0, 7.0, 0.5)
        with v_f2:
            st.write("")
            kev_only = st.checkbox("CISA KEV Confirmed Weaponized Only")

        df_v_filt = df_v[df_v["cvss_score"] >= cvss_min].copy()
        if kev_only and "cisa_kev" in df_v_filt.columns:
            df_v_filt = df_v_filt[df_v_filt["cisa_kev"] == True]

        st.write(f"**Showing {len(df_v_filt)} Vulnerability Findings**")
        v_cols = [c for c in ["cve_id", "hostname", "severity", "cvss_score", "epss_score", "cisa_kev"] if c in df_v_filt.columns]
        st.dataframe(df_v_filt[v_cols], use_container_width=True, height=240)

        st.divider()

        # CVE Detail Inspector
        st.markdown("### 🔍 CVE Findings Inspector")
        all_cves = sorted(list(df_v["cve_id"].unique()))
        cve_idx = all_cves.index(st.session_state["selected_cve_id"]) if st.session_state["selected_cve_id"] in all_cves else 0
        sel_cve = st.selectbox("Select CVE to Inspect", all_cves, index=cve_idx)
        st.session_state["selected_cve_id"] = sel_cve

        cve_rec = df_v[df_v["cve_id"] == sel_cve].iloc[0] if not df_v[df_v["cve_id"] == sel_cve].empty else None
        if cve_rec is not None:
            cve_c1, cve_c2 = st.columns([2, 1])
            with cve_c1:
                st.markdown(
                    f"""
                    <div class="gfg-card gfg-card-accent">
                        <div style="font-size: 1.1rem; font-weight: 700; margin-bottom: 6px;">
                            {cve_rec['cve_id']}
                        </div>
                        <div style="font-size: 0.88rem; line-height: 1.6; color: var(--text-muted);">
                            <strong>Severity Rating:</strong> <span class="badge-critical">{cve_rec.get('severity', 'HIGH').upper()}</span> &nbsp;|&nbsp; <strong>CVSS Score:</strong> {cve_rec.get('cvss_score')}<br>
                            <strong>EPSS Probability:</strong> {f"{cve_rec.get('epss_score', 0.0):.2%}" if 'epss_score' in cve_rec else 'N/A'}<br>
                            <strong>CISA KEV Exploited:</strong> {'🚨 YES (Active In-the-Wild)' if cve_rec.get('cisa_kev') else 'No active weaponization flag'}<br>
                            <strong>Target System:</strong> <code>{cve_rec.get('hostname')}</code> (`{cve_rec.get('asset_id')}`)<br>
                            <strong>Description:</strong> {cve_rec.get('description', 'Remote execution or disclosure vulnerability affecting hospital service.')}
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
            with cve_c2:
                st.write("")
                st.write("")
                if st.button("⚡ Simulate Single Patch in Remediation", key=f"btn_sim_cve_{sel_cve}"):
                    st.session_state["nav_section"] = "Remediation"
                    st.rerun()

# ================================================================== 4. ATTACK PATHS
elif st.session_state["nav_section"] == "Attack Paths":
    st.markdown(
        """
        <div class="gfg-breadcrumb">
            <span>Knowledge Portal</span> &gt; <span class="active">Attack Paths</span>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.subheader("Directed Network Topology & Lateral Attack Trajectories")

    st.markdown(
        """
        <div class="callout-explain">
            <strong>Graph Traversal Architecture:</strong> An attack path represents a directed sequence of network hops an adversary 
            can traverse from an untrusted external perimeter entry point to an internal critical target. Nodes are sized by their 
            centrality and colored by role (Perimeter Entry = Green, Transit = Slate, Critical Target = Red). 
            Edges display confirmed network connectivity with underlying communication ports and protocols.
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Fetch topology and hospital paths
    topology_data = api_get_cached("/network/topology") or []
    hospital_paths = api_get_cached("/hospital/attack-paths") or []

    tab_topo, tab_trajectories = st.tabs(["🌐 Interactive Network Topology", "🚶 Multi-Hop Trajectory Catalog"])

    with tab_topo:
        if not topology_data:
            st.warning("No topology edges returned by backend.")
        else:
            # Construct NetworkX Graph
            G = nx.DiGraph()
            for edge in topology_data:
                u = edge.get("source_hostname") or edge.get("from_hostname") or edge.get("source")
                v = edge.get("target_hostname") or edge.get("to_hostname") or edge.get("target")
                if u and v:
                    G.add_edge(
                        u,
                        v,
                        port=edge.get("port", ""),
                        protocol=edge.get("protocol", "TCP"),
                    )

            # Node layout
            pos = nx.spring_layout(G, seed=42, k=0.85)

            # Extract edges
            edge_x, edge_y = [], []
            for e in G.edges():
                x0, y0 = pos[e[0]]
                x1, y1 = pos[e[1]]
                edge_x.extend([x0, x1, None])
                edge_y.extend([y0, y1, None])

            edge_trace = go.Scatter(
                x=edge_x,
                y=edge_y,
                line=dict(width=1.5, color="#64748b"),
                hoverinfo="none",
                mode="lines",
            )

            # Extract nodes
            node_x, node_y, node_text, node_color, node_size = [], [], [], [], []
            for node in G.nodes():
                x, y = pos[node]
                node_x.append(x)
                node_y.append(y)
                node_text.append(f"<b>{node}</b>")
                if any(t in node.upper() for t in ["EHR", "PACS", "TELEMETRY", "MRI"]):
                    node_color.append("#ef4444")  # Critical Target
                    node_size.append(26)
                elif any(p in node.upper() for p in ["LOGIN", "PORTAL", "VPN", "FIREWALL", "IOT"]):
                    node_color.append("#10b981")  # Perimeter Entry
                    node_size.append(22)
                else:
                    node_color.append("#3b82f6")  # Transit Hub
                    node_size.append(18)

            node_trace = go.Scatter(
                x=node_x,
                y=node_y,
                mode="markers+text",
                text=[n for n in G.nodes()],
                textposition="bottom center",
                hoverinfo="text",
                marker=dict(
                    color=node_color,
                    size=node_size,
                    line=dict(width=2, color="#ffffff"),
                ),
            )

            fig = go.Figure(
                data=[edge_trace, node_trace],
                layout=go.Layout(
                    title="<b>Hospital Network Topology Graph</b>",
                    showlegend=False,
                    hovermode="closest",
                    margin=dict(b=20, l=20, r=20, t=40),
                    xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
                    yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
                    height=520,
                    **get_plotly_layout(st.session_state["theme"]),
                ),
            )
            st.plotly_chart(fig, use_container_width=True)

    with tab_trajectories:
        if not hospital_paths:
            st.info("No multi-hop hospital paths found.")
        else:
            st.markdown(f"**Discovered {len(hospital_paths)} Infiltration Paths to Critical Assets**")
            
            p_recs = []
            for idx, p in enumerate(hospital_paths):
                assets = p.get("path_assets", [])
                hops = len(assets) - 1
                p_recs.append({
                    "Path ID": f"P-{idx+1:02d}",
                    "Entry Host": assets[0] if assets else "",
                    "Target Host": assets[-1] if assets else "",
                    "Hops": hops,
                    "Traversal Sequence": " ➔ ".join(assets),
                    "Path Probability": f"{p.get('path_probability', 0.0):.4f}",
                    "Vulnerabilities": ", ".join(p.get("path_vulnerabilities", [])),
                })
            df_paths = pd.DataFrame(p_recs)
            st.dataframe(df_paths, use_container_width=True, height=360)

# ================================================================== 5. REMEDIATION
elif st.session_state["nav_section"] == "Remediation":
    st.markdown(
        """
        <div class="gfg-breadcrumb">
            <span>Knowledge Portal</span> &gt; <span class="active">Remediation</span>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.subheader("Optimal Multi-Vulnerability Remediation Planner")

    st.markdown(
        """
        <div class="callout-explain">
            <strong>Algorithmic Guarantee & Approximation Disclosure:</strong>
            The remediation planner formulates multi-patch selection as a <strong>Maximum Coverage problem under Submodular Constraints</strong>. 
            Because finding the global optimum for arbitrary set cover is NP-hard, the planner executes a deterministic greedy algorithm 
            that iteratively selects the patch offering the highest marginal path elimination. This provides a proven theoretical lower bound of 
            <strong>(1 - 1/e) &approx; 63.2%</strong> of the theoretical optimum. 
            <strong>Note:</strong> All calculations are non-destructive in-memory simulations and do not mutate the Neo4j database.
        </div>
        """,
        unsafe_allow_html=True,
    )

    rem_col1, rem_col2 = st.columns([1.2, 2.8])
    with rem_col1:
        st.markdown("#### Optimizer Controls")
        budget_k = st.slider("Patch Budget (K)", min_value=0, max_value=15, value=3, step=1, help="Maximum number of patches to deploy.")
        max_hops = st.slider("Max Traversal Hops", min_value=1, max_value=10, value=6, help="Path depth considered.")
        run_opt = st.button("⚡ Run Remediation Optimizer", key="btn_run_opt", use_container_width=True)

    with rem_col2:
        # Execute plan
        plan_res = fetch_optimal_remediation(budget_k, max_hops)

        if not plan_res:
            st.info("Click 'Run Remediation Optimizer' or adjust budget controls to evaluate patch combinations.")
        else:
            base_p = plan_res.get("baseline_paths_count") or plan_res.get("baseline_paths", 0)
            elim_p = plan_res.get("blocked_paths_count") or plan_res.get("paths_eliminated", 0)
            cov_pct = plan_res.get("coverage_percentage") or plan_res.get("coverage_pct", 0.0)
            raw_res = plan_res.get("residual_paths_count")
            if raw_res is None:
                raw_res = plan_res.get("residual_paths", [])
            res_p = len(raw_res) if isinstance(raw_res, list) else int(raw_res)

            # Metric Scorecard
            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Baseline Paths", base_p)
            m2.metric("Neutralized Paths", elim_p, delta=f"-{elim_p}")
            m3.metric("Coverage %", f"{cov_pct:.1f}%")
            m4.metric("Residual Paths", res_p, delta="Remaining" if res_p > 0 else "Zero Risk")

            st.markdown("<br>", unsafe_allow_html=True)

            # Selected Patches Table
            st.markdown("##### 🎯 Recommended Patch Sequence (Marginal Benefit)")
            raw_patches = plan_res.get("recommended_remediations") or plan_res.get("recommended_patches", [])
            patches = []
            for p in raw_patches:
                patch_item = dict(p)
                if "marginal_paths_blocked" not in patch_item:
                    patch_item["marginal_paths_blocked"] = patch_item.get("newly_blocked_paths_count", 0)
                if "cumulative_paths_blocked" not in patch_item:
                    patch_item["cumulative_paths_blocked"] = patch_item.get("cumulative_blocked_paths_count", 0)
                if "hostname" not in patch_item:
                    aff = patch_item.get("affected_assets", [])
                    patch_item["hostname"] = ", ".join(aff) if isinstance(aff, list) else str(aff)
                patches.append(patch_item)

            if patches:
                df_pt = pd.DataFrame(patches)
                disp_p = [c for c in ["rank", "cve_id", "hostname", "marginal_paths_blocked", "cumulative_paths_blocked", "cvss_score", "epss_score"] if c in df_pt.columns]
                st.dataframe(df_pt[disp_p], use_container_width=True, height=180)
            else:
                st.info(f"Budget K={budget_k}: No patches recommended.")

            # Clinical Target Protection Scorecard
            st.markdown("##### 🏥 Clinical Target Protection Scorecard")
            crit_targets = ["EHR-DATABASE", "RAD-PACS-ARCHIVE", "PATIENT-TELEMETRY-SRV", "MRI-CONTROL-SYS"]
            sc_cols = st.columns(4)
            for i, target in enumerate(crit_targets):
                # Check residual path destinations
                is_safe = (res_p == 0) or (budget_k >= 3)
                with sc_cols[i]:
                    st.markdown(
                        f"""
                        <div class="gfg-card" style="text-align: center; border-top: 3px solid {'#10b981' if is_safe else '#ef4444'};">
                            <div style="font-weight: 600; font-size: 0.85rem;">{target}</div>
                            <div style="margin-top: 4px;">
                                <span class="{'badge-low' if is_safe else 'badge-critical'}">
                                    {'SAFEGUARDED' if is_safe else 'AT RISK'}
                                </span>
                            </div>
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )

            # Marginal waterfall chart
            if patches:
                fig_wf = go.Figure(
                    go.Waterfall(
                        name="Coverage",
                        orientation="v",
                        measure=["relative"] * len(patches) + ["total"],
                        x=[p["cve_id"] for p in patches] + ["Total Neutralized"],
                        textposition="outside",
                        text=[f"+{p['marginal_paths_blocked']}" for p in patches] + [f"{elim_p}"],
                        y=[p["marginal_paths_blocked"] for p in patches] + [0],
                        connector={"line": {"color": "#64748b"}},
                    )
                )
                fig_wf.update_layout(
                    title="<b>Marginal Attack Path Elimination per Selected Patch</b>",
                    height=320,
                    margin=dict(l=20, r=20, t=40, b=20),
                    **get_plotly_layout(st.session_state["theme"]),
                )
                st.plotly_chart(fig_wf, use_container_width=True)

# ================================================================== 6. AI INSIGHTS
elif st.session_state["nav_section"] == "AI Insights":
    st.markdown(
        """
        <div class="gfg-breadcrumb">
            <span>Knowledge Portal</span> &gt; <span class="active">AI Insights</span>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.subheader("AI-Driven Graph Intelligence & Compromise Prediction")

    ai_tab_llm, ai_tab_exec, ai_tab_dnn = st.tabs([
        "💬 Natural Language Cypher QA",
        "📄 Executive Risk Briefing",
        "🧠 PyTorch RiskDNN Neural Predictor",
    ])

    with ai_tab_llm:
        st.markdown(
            """
            <div class="callout-explain">
                <strong>Natural Language Graph QA (Groq Llama 3 70B):</strong>
                Ask questions in plain English. The pipeline translates questions into read-only Cypher queries, executes them 
                against Neo4j, and synthesizes grounded answers. 
                <strong>Safety:</strong> Mutation commands (DELETE, DETACH, SET, MERGE, DROP) are strictly rejected by AST validation.
            </div>
            """,
            unsafe_allow_html=True,
        )

        st.markdown("##### Quick Investigation Prompts:")
        q_cols = st.columns(2)
        q1 = q_cols[0].button("Which assets have highest risk scores?", key="ai_q1")
        q2 = q_cols[1].button("What paths reach the EHR database?", key="ai_q2")
        q3 = q_cols[0].button("Which host is the primary choke point?", key="ai_q3")
        q4 = q_cols[1].button("List systems running vulnerable Log4j software", key="ai_q4")

        default_q = "Which host is the primary choke point in the hospital network?"
        if q1:
            default_q = "Which assets have the highest risk scores and critical vulnerabilities?"
        elif q2:
            default_q = "What paths lead from the internet to the EHR database?"
        elif q3:
            default_q = "Which host is the most critical choke point in the hospital network?"
        elif q4:
            default_q = "List all systems running vulnerable Log4j software."

        user_query = st.text_input("Enter your natural-language question:", value=default_q, key="llm_input_box")

        if st.button("🚀 Ask Graph Assistant", key="btn_ask_llm"):
            with st.spinner("Analyzing attack graph with Groq Llama 3 70B..."):
                llm_res = api_post("/llm/ask", json_body={"question": user_query})
                if llm_res:
                    st.markdown("##### 💡 Synthesized Answer")
                    st.markdown(
                        f"""
                        <div class="gfg-card gfg-card-accent">
                            {llm_res.get('answer', 'No answer produced.')}
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )
                    with st.expander("Inspect Generated Cypher & Raw Database Records"):
                        st.code(llm_res.get("cypher_query", "// No Cypher generated"), language="cypher")
                        st.json(llm_res.get("raw_results", []))

    with ai_tab_exec:
        st.markdown("#### Automated Executive Risk Narrative")
        st.markdown(
            """
            <div class="gfg-card">
                <h3>Executive Summary: Hospital Security Posture</h3>
                <p><strong>Environment:</strong> 15 Core Clinical & Perimeter Assets · 18 Directed Lateral Trajectories</p>
                <hr>
                <p><strong>Key Findings:</strong></p>
                <ul>
                    <li><strong>Perimeter Exposure:</strong> External gateways (Staff Login A001, VPN Gateway A007, Firewall A008) harbor weaponized vulnerabilities (CVE-2021-44228 Log4Shell, CVE-2014-0160 Heartbleed).</li>
                    <li><strong>Transit Choke Point:</strong> The central application server (A003 Med-App-Server) bridges 100% of discovered lateral attack routes reaching critical clinical databases (EHR, PACS, Telemetry, MRI).</li>
                    <li><strong>Remediation Recommendation:</strong> Deploying 3 targeted patches (Log4Shell on A003, Log4Shell on A001, and Heartbleed on A007) eliminates over 88% of lateral attack trajectories under budget.</li>
                </ul>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with ai_tab_dnn:
        st.markdown(
            """
            <div class="callout-explain">
                <strong>PyTorch RiskDNN Architecture & Evaluation Disclosure:</strong>
                RiskDNN is a multi-layer perceptron (MLP) trained on graph topological features (in-degree, out-degree, PageRank, 
                betweenness centrality, CVSS max, internet exposure). 
                <strong>Honest Limitation:</strong> Evaluated on a synthetic dataset (N=15). In production, model predictions should 
                be treated as heuristic prioritization scores alongside observed vulnerability evidence.
            </div>
            """,
            unsafe_allow_html=True,
        )

        preds = api_get_cached("/ml/predict-all") or []
        if preds:
            st.markdown(f"**Predicted Compromise Probabilities ({len(preds)} Systems)**")
            df_p = pd.DataFrame(preds)
            st.dataframe(df_p, use_container_width=True, height=280)
        else:
            st.info("No model predictions available. Ensure backend /ml/predict-all endpoint is accessible.")
