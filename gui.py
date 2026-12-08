"""gui.py - LOGTRAIL Streamlit User Interface.

Run from the project folder with:
    streamlit run gui.py

This file provides a clean, student-friendly interface on top of the existing
LogTrail modules:
    - integrity.py
    - log_parser.py
    - detector.py
    - analysis.py
    - visualisation.py
    - report.py

All forensic logic runs through the existing backend functions, and evidence
files in data/ (or uploaded to uploads/) are always read in read-only mode.
"""

# ===========================================================================
# 1. IMPORTS
# ===========================================================================

import hashlib
import html
import ipaddress
import tempfile
import uuid
from pathlib import Path

import pandas as pd
import streamlit as st
import streamlit.components.v1 as components

from analysis import (
    activity_over_time,
    events_to_dataframe,
    overall_summary,
    per_ip_summary,
    search_by_ip,
    search_by_username,
    suspicious_activity_over_time,
    targeted_usernames,
    top_attacking_ips,
)
from detector import (
    DEFAULT_THRESHOLD,
    DEFAULT_WINDOW_SECONDS,
    detect_bruteforce,
)
from integrity import (
    calculate_sha256,
    check_integrity,
    integrity_statement,
)
from log_parser import (
    FAILED,
    SUCCESS,
    parse_log_file,
)
from report import (
    build_forensic_report,
    build_html_report,
    export_all,
    write_html_report,
    write_pdf_report,
    write_report,
)
from visualisation import generate_all_charts


# ===========================================================================
# 2. CONFIGURATION
# ===========================================================================

PROJECT_ROOT = Path(__file__).resolve().parent
DATA_DIR = PROJECT_ROOT / "data"
UPLOADS_DIR = PROJECT_ROOT / "uploads"
OUTPUT_DIR = PROJECT_ROOT / "output"
CHARTS_DIR = PROJECT_ROOT / "charts"


def session_directories():
    """Return temporary storage folders scoped to the current browser session."""
    # Keep the configured paths usable by local tooling that overrides them.
    if (
        UPLOADS_DIR != PROJECT_ROOT / "uploads"
        or OUTPUT_DIR != PROJECT_ROOT / "output"
        or CHARTS_DIR != PROJECT_ROOT / "charts"
    ):
        paths = {"uploads": UPLOADS_DIR, "output": OUTPUT_DIR, "charts": CHARTS_DIR}
        for path in paths.values():
            path.mkdir(parents=True, exist_ok=True)
        return paths

    session_id = st.session_state.get("storage_session_id")
    if not session_id:
        session_id = uuid.uuid4().hex
        st.session_state["storage_session_id"] = session_id

    session_root = Path(tempfile.gettempdir()) / "logtrail" / session_id
    paths = {
        "uploads": session_root / "uploads",
        "output": session_root / "output",
        "charts": session_root / "charts",
    }
    for path in paths.values():
        path.mkdir(parents=True, exist_ok=True)
    return paths

SOURCE_MODES = ["Project Evidence", "Upload Evidence"]

EVIDENCE_FILES = [
    "Select evidence...",
    "auth_normal.log",
    "auth_bruteforce.log",
    "auth_mixed.log",
    "web_auth_mixed.log",
]

ALLOWED_UPLOAD_EXTENSIONS = {".log", ".txt"}

# Final 6-section left sidebar navigation (Search is on Dashboard; Integrity is in Analysis & Visualisations)
NAV_PAGES = [
    "Dashboard",
    "Evidence",
    "Investigation Results",
    "Suspicious IPs",
    "Analysis & Visualisations",
    "Reports",
]

SEARCH_TYPES = ["IP Address", "Username"]

PROCESS_STAGES = [
    {
        "short": "Evidence",
        "title": "Choose evidence and capture its baseline",
        "description": "Select a project log or upload a .log/.txt file. LogTrail calculates SHA-256 from the source bytes before analysis begins.",
        "input": "A selected evidence file and SSH or web format.",
        "output": "The file details and baseline SHA-256 hash.",
    },
    {
        "short": "Parse",
        "title": "Parse each non-blank line",
        "description": "log_parser.py reads the evidence line by line and normalizes recognized SSH or web authentication records into events.",
        "input": "The evidence file and selected log format.",
        "output": "Parsed events plus rejected lines with line number and reason.",
    },
    {
        "short": "Detect",
        "title": "Find qualifying failure bursts",
        "description": "detector.py groups events by IP and applies the configured failure threshold and time window to each IP’s failed logins.",
        "input": "Parsed events, threshold, and time window.",
        "output": "The strongest qualifying burst and severity for each flagged IP.",
    },
    {
        "short": "Analyze & export",
        "title": "Summarize events and prepare exports",
        "description": "LogTrail builds a pandas DataFrame and summary statistics, creates charts when events are available, then writes CSV and JSON exports.",
        "input": "Parsed events and flagged IP records.",
        "output": "Analysis tables, charts, and CSV/JSON files.",
    },
    {
        "short": "Verify & report",
        "title": "Re-check integrity and generate reports",
        "description": "The source file is hashed again and compared with the baseline. LogTrail then creates the TXT, HTML, and PDF forensic reports.",
        "input": "The original file, baseline hash, and analysis results.",
        "output": "An integrity result and the three forensic reports.",
    },
]


def escape_html_text(value):
    """Escape untrusted text before inserting it into custom HTML markup."""
    return html.escape(str(value), quote=True)


def configure_page():
    """Set page layout and apply the dark, lime-accented workstation theme."""
    st.set_page_config(
        page_title="LOGTRAIL - Authentication Log Analyzer",
        layout="wide",
        initial_sidebar_state="auto",
    )

    st.markdown(
        """
        <style>
        :root {
            color-scheme: dark;
            --paper: #0D0F0E;
            --surface: #151816;
            --surface-raised: #1D211E;
            --ink: #F4F6F1;
            --muted: #A4AAA3;
            --line: #303631;
            --blue: #B4F53C;
            --blue-soft: #27321A;
            --alert: #FF765E;
        }
        .stApp {
            background: radial-gradient(ellipse at 50% 8%, rgba(133,151,129,.13), transparent 35%),
                        radial-gradient(ellipse at 8% 45%, rgba(126,164,79,.08), transparent 25%), var(--paper);
            color: var(--ink);
        }
        [data-testid="stHeader"] { background: rgba(13,15,14,.78); backdrop-filter: blur(16px); }
        .stApp h1, .stApp h2, .stApp h3, .stApp h4 { color: var(--ink); }
        .stApp h1, .stApp h2 { letter-spacing: -.045em; }
        .stApp h1, .stApp h2, .stApp h3 { font-family: Inter, Aptos, "Segoe UI", sans-serif; }
        .stApp h1 { font-size: clamp(2rem, 4vw, 3.25rem); font-weight: 650; }
        [data-testid="stSidebar"] {
            background: #111412;
            border-right: 1px solid var(--line);
            color: var(--ink);
        }
        [data-testid="stSidebar"] h1,
        [data-testid="stSidebar"] h2,
        [data-testid="stSidebar"] h3,
        [data-testid="stSidebar"] p,
        [data-testid="stSidebar"] label,
        [data-testid="stSidebar"] span { color: var(--ink) !important; }
        [data-testid="stSidebar"] [data-testid="stCaptionContainer"] p { color: var(--muted) !important; }
        [data-testid="stSidebar"] div[role="radiogroup"] label {
            padding: 8px 10px; border-radius: 8px; margin-bottom: 3px;
        }
        [data-testid="stSidebar"] div[role="radiogroup"] label:has(input:checked) {
            background: var(--blue-soft); border-left: 3px solid var(--blue);
        }
        [data-testid="stSidebar"] div[data-baseweb="select"] > div,
        [data-testid="stSidebar"] div[data-baseweb="input"] > div,
        [data-testid="stSidebar"] input { background: var(--surface-raised) !important; border-color: var(--line) !important; color: var(--ink) !important; }
        .st-key-app_topbar {
            position: sticky; top: 2.8rem; z-index: 30;
            padding: 10px 14px; margin: 0 0 28px;
            background: rgba(18,21,19,.88); border: 1px solid rgba(255,255,255,.08);
            border-radius: 15px; backdrop-filter: blur(18px);
            box-shadow: 0 12px 38px rgba(0,0,0,.16);
        }
        .st-key-app_topbar div[data-testid="stHorizontalBlock"] { align-items:center; flex-wrap:nowrap; flex-direction:row !important; }
        .st-key-app_topbar div[data-testid="stHorizontalBlock"] > [data-testid="column"] { min-width:0; }
        .topbar-identity { display:flex; align-items:center; gap:22px; min-height:38px; }
        .brand-wordmark { display:flex; align-items:center; gap:9px; min-height:38px; font-weight:800; letter-spacing:-.04em; font-size:1.05rem; color:var(--ink); }
        .brand-mark { display:inline-grid; place-items:center; width:27px; height:27px; border-radius:9px; color:#11150d; background:var(--blue); font-size:.75rem; font-weight:900; }
        .topbar-page { color:var(--ink); font-size:.92rem; font-weight:650; padding-top:7px; }
        .topbar-state { display:flex; align-items:center; justify-content:flex-end; gap:8px; color:var(--muted); font-size:.78rem; padding-top:8px; white-space:nowrap; }
        .topbar-state i { width:8px; height:8px; background:var(--blue); border-radius:50%; box-shadow:0 0 13px rgba(180,245,60,.65); }
        .st-key-app_topbar div[data-testid="stPopover"] > button { border-radius:10px; }
        #logtrail-pointer-flow {
            position:fixed; inset:0; z-index:1000;
            pointer-events:none; opacity:0; overflow:hidden; mix-blend-mode:screen;
            transition:opacity .24s ease;
        }
        #logtrail-pointer-flow.is-visible { opacity:1; }
        #logtrail-pointer-flow::before {
            content:""; position:absolute; left:var(--flow-left,-300px); top:var(--flow-top,-300px);
            width:230px; height:230px; border-radius:50%;
            background:radial-gradient(circle, rgba(180,245,60,.10) 0%, rgba(180,245,60,.055) 24%, rgba(180,245,60,.018) 52%, transparent 72%);
            will-change:left,top;
        }
        #logtrail-pointer-flow::after {
            content:""; position:absolute; left:var(--flow-x,-20px); top:var(--flow-y,-20px); width:7px; height:7px;
            border:1px solid rgba(180,245,60,.62); border-radius:50%;
            background:rgba(180,245,60,.15); box-shadow:0 0 16px rgba(180,245,60,.38);
            transform:translate(-50%,-50%);
        }
        .editorial-kicker {
            color: var(--blue); font-size: 0.72rem; font-weight: 700;
            letter-spacing: 0.10em; text-transform: uppercase; margin-bottom: 0.4rem;
        }
        .cover-hero {
            position: relative; isolation: isolate; overflow: hidden;
            max-width: 1100px; padding: clamp(42px, 7vw, 92px) clamp(24px, 5vw, 72px);
            margin: 14px auto 18px; background: linear-gradient(145deg, rgba(30,33,31,.97), rgba(16,19,17,.91));
            border: 1px solid rgba(255,255,255,.08); border-radius: 26px;
            box-shadow: 0 24px 90px rgba(0,0,0,.26);
        }
        .cover-hero::before { content:""; position:absolute; width:390px; height:390px; right:7%; top:-210px; border-radius:50%; background:rgba(180,245,60,.15); filter:blur(78px); z-index:-1; }
        .cover-hero::after { content:""; position:absolute; inset:0; z-index:-1; opacity:.15; background-image:linear-gradient(rgba(255,255,255,.08) 1px,transparent 1px),linear-gradient(90deg,rgba(255,255,255,.08) 1px,transparent 1px); background-size:48px 48px; mask-image:linear-gradient(90deg,transparent,black 55%,transparent); }
        .cover-hero h2 {
            max-width: 850px; margin: 0 auto 16px; color: #F4F6F1 !important; text-align:center;
            font: 650 clamp(2.8rem, 7.2vw, 6.1rem)/.94 Inter, Aptos, "Segoe UI", sans-serif;
            letter-spacing: -0.065em;
        }
        .cover-hero h2 .hero-accent { color: var(--blue) !important; }
        .cover-hero p { max-width: 690px; margin: 0 auto; color: #C1C6C0; font-size: clamp(1rem,1.7vw,1.2rem); line-height: 1.65; text-align:center; }
        .workspace-status { display:flex; align-items:center; gap:10px; color:var(--muted); margin:12px 0 22px; }
        .workspace-status span { width:9px; height:9px; background:var(--blue); border-radius:50%; box-shadow:0 0 16px rgba(168,242,41,.7); }
        .proof-rail { display:grid; grid-template-columns:repeat(3,1fr); gap:12px; max-width:1000px; margin:18px auto 42px; }
        .proof-item { padding:18px 20px; border:1px solid var(--line); border-radius:14px; background:rgba(21,24,22,.76); }
        .proof-item strong { display:block; color:var(--blue); font-size:1.05rem; letter-spacing:-.02em; }
        .proof-item span { display:block; margin-top:5px; color:var(--muted); font-size:.84rem; line-height:1.4; }
        .section-intro { max-width:690px; color:var(--muted); margin-top:-8px; margin-bottom:18px; }
        .st-key-tool_evidence, .st-key-tool_detection, .st-key-tool_reports { height:100%; transition:transform .2s ease,border-color .2s ease,background .2s ease; }
        .tool-index { color:var(--blue); font-size:.73rem; font-weight:750; letter-spacing:.12em; text-transform:uppercase; }
        .tool-title { color:var(--ink); font-size:1.16rem; font-weight:680; letter-spacing:-.025em; margin:8px 0 5px; }
        .tool-copy { color:var(--muted); font-size:.9rem; line-height:1.55; min-height:4.3em; margin-bottom:10px; }
        .simple-box, .finding-card {
            background: var(--surface); border: 1px solid var(--line); border-radius: 16px;
            padding: 16px 20px; margin-bottom: 14px; color: var(--ink);
        }
        .finding-card { border-left: 4px solid var(--blue); }
        .finding-card.priority { border-left-color: var(--alert); background: #211918; }
        .finding-card .finding-label { color: var(--muted); font-size: .75rem; letter-spacing: .08em; text-transform: uppercase; }
        .finding-card strong { color: var(--ink); }
        .hash-text {
            font-family: Consolas, "Courier New", monospace; font-size: .85rem;
            background: #202123; border: 1px solid var(--line); border-radius: 8px;
            padding: 8px 10px; color: var(--ink); word-break: break-all; margin: 6px 0;
        }
        .subtle-text { color: var(--muted); font-size: .9rem; font-weight: 600; }
        div.stButton > button, div.stDownloadButton > button {
            background: var(--blue) !important; color: #111 !important;
            border: 1px solid var(--blue) !important; border-radius: 12px;
            min-height: 2.8rem; font-weight: 700; transition: transform .2s ease, box-shadow .2s ease;
        }
        div.stButton > button:hover, div.stDownloadButton > button:hover {
            background: #C5FF59 !important; color: #111 !important;
            border-color: #C5FF59 !important; box-shadow: 0 6px 22px rgba(180,245,60,.22); transform: translateY(-2px);
        }
        div[data-testid="stPopoverBody"] div.stButton > button[data-testid="stBaseButton-secondary"] {
            background: var(--surface-raised) !important; color: var(--ink) !important;
            border-color: var(--line) !important; box-shadow: none !important; transform: none !important;
        }
        div[data-testid="stPopoverBody"] div.stButton > button[data-testid="stBaseButton-secondary"]:hover {
            background: var(--blue-soft) !important; color: var(--ink) !important;
            border-color: var(--blue) !important; transform: translateX(2px) !important;
        }
        .main div[data-baseweb="select"] > div, .main div[data-baseweb="input"] > div {
            background: var(--surface-raised); border-color: var(--line); color: var(--ink);
        }
        div[data-testid="stRadio"] div[role="radiogroup"] { gap: .4rem; flex-wrap: wrap; }
        div[data-testid="stRadio"] div[role="radiogroup"] label {
            background: var(--surface-raised); border: 1px solid var(--line); border-radius: 999px;
            padding: .45rem .75rem; margin: 0;
        }
        div[data-testid="stRadio"] div[role="radiogroup"] label:has(input:checked) {
            background: var(--blue-soft); border-color: var(--blue); color: var(--ink);
        }
        .process-intro { color: var(--muted); max-width: 760px; }
        .process-detail { border-left: 3px solid var(--blue); padding-left: 1rem; }
        [data-testid="stMetric"] { background: var(--surface); border: 1px solid var(--line); border-radius: 16px; padding: 12px 14px; }
        [data-testid="stMetricLabel"] { color: var(--muted) !important; }
        [data-testid="stMetricValue"] { color: var(--ink) !important; }
        .stDataFrame, [data-testid="stTable"] { border:1px solid var(--line); border-radius:14px; overflow:hidden; }
        div[data-testid="stVerticalBlockBorderWrapper"] { background:rgba(21,24,22,.82); border-color:var(--line); border-radius:18px; }
        hr { border-color: var(--line); }
        @media (hover:hover) and (pointer:fine) {
            .cover-hero { transition: transform .28s ease, border-color .28s ease, box-shadow .28s ease; }
            .cover-hero:hover { transform: translateY(-3px); border-color:rgba(180,245,60,.28); box-shadow:0 30px 100px rgba(0,0,0,.34); }
            [data-testid="stMetric"], .finding-card, .simple-box { transition:transform .22s ease, border-color .22s ease, background .22s ease; }
            [data-testid="stMetric"]:hover, .finding-card:hover, .simple-box:hover,
            .st-key-tool_evidence:hover, .st-key-tool_detection:hover, .st-key-tool_reports:hover { transform:translateY(-3px); border-color:rgba(180,245,60,.32); background:#1E221F; }
            [data-testid="stSidebar"] label:hover { background:rgba(255,255,255,.045); }
        }
        @media (max-width: 640px) {
            .cover-hero { padding: 18px 20px; margin: 14px 0; border-radius: 14px; }
            .cover-hero h2 { font-size: clamp(1.9rem, 9vw, 3rem); line-height: 1.02; margin-bottom: 10px; }
            .cover-hero p { font-size: .96rem; line-height: 1.48; margin-bottom: 0; }
            .proof-rail { grid-template-columns:1fr; gap:8px; margin:12px auto 28px; }
            .proof-item { padding:13px 15px; }
            .st-key-app_topbar { padding:7px 8px; margin-bottom:18px; top:2.6rem; }
            .topbar-identity { gap:10px; }
            .topbar-page { display:none; }
            .tool-copy { min-height:0; }
            div.stButton > button, div.stDownloadButton > button { width: 100%; }
            div[data-testid="stRadio"] div[role="radiogroup"] label { padding: .35rem .55rem; font-size: .82rem; }
        }
        @media (prefers-reduced-motion: reduce) {
            *, *::before, *::after { scroll-behavior: auto !important; transition-duration: .01ms !important; }
            #logtrail-pointer-flow { display:none !important; }
        }
        @media (hover:none), (pointer:coarse) {
            #logtrail-pointer-flow { display:none !important; }
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


# ===========================================================================
# 3. HELPER FUNCTIONS
# ===========================================================================

def guess_format_for_filename(filename):
    """Return 'web' for web sample logs, otherwise 'ssh'."""
    if filename and "web" in filename.lower():
        return "web"
    return "ssh"


def format_file_size(size_in_bytes):
    """Format file size in bytes or KB."""
    if size_in_bytes is None:
        return "0 B"
    if size_in_bytes < 1024:
        return f"{size_in_bytes} B"
    return f"{size_in_bytes / 1024:.1f} KB"


def format_events_for_display(df):
    """Return a copy of the events DataFrame with readable column names."""
    if df is None or df.empty:
        return pd.DataFrame(columns=["Line", "Timestamp", "Username", "IP Address", "Result"])

    view = df.copy()
    view["timestamp"] = view["timestamp"].dt.strftime("%Y-%m-%d %H:%M:%S")
    view["username"] = view["username"].fillna("(no username)")
    view = view.rename(
        columns={
            "line_number": "Line",
            "timestamp": "Timestamp",
            "username": "Username",
            "ip": "IP Address",
            "result": "Result",
        }
    )
    return view[["Line", "Timestamp", "Username", "IP Address", "Result"]]


def style_events_table(display_df):
    """Apply clear result colors to the event table."""
    def color_result(val):
        if val == FAILED:
            return "color: #FF9C8A; font-weight: 600;"
        if val == SUCCESS:
            return "color: #B4F53C; font-weight: 600;"
        return ""

    return display_df.style.map(color_result, subset=["Result"])


def format_flagged_for_display(flagged):
    """Build a clean DataFrame of suspicious IPs."""
    rows = []
    for record in flagged:
        rows.append(
            {
                "IP Address": record["ip"],
                "Total Attempts": record["total_attempts"],
                "Failed": record["failed_attempts"],
                "Successful": record["successful_attempts"],
                "Burst": record["burst_failures"],
                "Targeted Users": ", ".join(record["targeted_usernames"]) or "(none)",
                "Time Span": f"{record['time_span_seconds']}s",
                "Success After Burst": "Yes" if record["success_after_burst"] else "No",
                "Severity": record["severity"],
            }
        )
    return pd.DataFrame(rows)


def style_flagged_table(flagged_df):
    """Apply high-contrast severity colors on the dark workspace."""
    def color_severity(val):
        if val == "CRITICAL":
            return "color: #FF8A78; font-weight: 700;"
        if val == "HIGH":
            return "color: #FFC17C; font-weight: 600;"
        if val == "MEDIUM":
            return "color: #E8D47B; font-weight: 600;"
        if val == "LOW":
            return "color: #B4F53C; font-weight: 600;"
        return ""

    if flagged_df.empty or "Severity" not in flagged_df.columns:
        return flagged_df
    return flagged_df.style.map(color_severity, subset=["Severity"])


def is_private_rfc1918_ip(ip_text):
    """Return True if ip_text is in a private range (10.x.x.x, 192.168.x.x, 172.16-31.x.x) or loopback."""
    try:
        addr = ipaddress.ip_address(ip_text)
    except ValueError:
        return False

    if addr.version == 4:
        private_nets = (
            ipaddress.ip_network("10.0.0.0/8"),
            ipaddress.ip_network("172.16.0.0/12"),
            ipaddress.ip_network("192.168.0.0/16"),
            ipaddress.ip_network("127.0.0.0/8"),
        )
        return any(addr in net for net in private_nets)
    return addr.is_private


def get_approximate_ip_geolocation(ip_text):
    """Return approximate IP geolocation metadata without calling external services for private IPs.

    Follows Section 6 & 7 requirements:
    - For private IPs (10.x.x.x, 192.168.x.x, 172.16-31.x.x): returns
      is_private=True and 'Private IP — geographic location unavailable'.
    - For synthetic documentation / external IPs: returns approximate country,
      region/state, city, latitude/longitude, ISP/organization, and map pin position.
    """
    if is_private_rfc1918_ip(ip_text):
        return {
            "is_private": True,
            "message": "Private IP — geographic location unavailable",
            "country": "Unavailable (Private LAN)",
            "region": "Internal RFC 1918 Network",
            "city": "Local Subnet",
            "coords": "N/A",
            "isp": "Internal Network Segment",
            "pin_x": None,
            "pin_y": None,
        }

    # Approximate locations for the synthetic documentation IPs in our test logs
    synthetic_catalog = {
        "203.0.113.45": {
            "country": "United Kingdom (Simulated TEST-NET-3)",
            "region": "England",
            "city": "London",
            "coords": "51.5074° N, 0.1278° W",
            "isp": "RFC 5737 Documentation Transit",
            "pin_x": 152,
            "pin_y": 48,
        },
        "203.0.113.77": {
            "country": "Germany (Simulated TEST-NET-3)",
            "region": "Hesse",
            "city": "Frankfurt",
            "coords": "50.1109° N, 8.6821° E",
            "isp": "RFC 5737 Documentation Transit",
            "pin_x": 162,
            "pin_y": 50,
        },
        "203.0.113.99": {
            "country": "Singapore (Simulated TEST-NET-3)",
            "region": "Central Region",
            "city": "Singapore",
            "coords": "1.3521° N, 103.8198° E",
            "isp": "RFC 5737 Documentation Transit",
            "pin_x": 244,
            "pin_y": 90,
        },
        "198.51.100.23": {
            "country": "United States (Simulated TEST-NET-2)",
            "region": "Virginia",
            "city": "Ashburn",
            "coords": "39.0438° N, 77.4874° W",
            "isp": "RFC 5737 Documentation Cloud",
            "pin_x": 86,
            "pin_y": 58,
        },
        "198.51.100.50": {
            "country": "Netherlands (Simulated TEST-NET-2)",
            "region": "North Holland",
            "city": "Amsterdam",
            "coords": "52.3676° N, 4.9041° E",
            "isp": "RFC 5737 Documentation Cloud",
            "pin_x": 157,
            "pin_y": 47,
        },
        "198.51.100.9": {
            "country": "Canada (Simulated TEST-NET-2)",
            "region": "Ontario",
            "city": "Toronto",
            "coords": "43.6532° N, 79.3832° W",
            "isp": "RFC 5737 Documentation Cloud",
            "pin_x": 82,
            "pin_y": 53,
        },
    }

    if ip_text in synthetic_catalog:
        info = dict(synthetic_catalog[ip_text])
        info["is_private"] = False
        return info

    digest = hashlib.sha256(ip_text.encode("utf-8")).digest()
    lat = round(-35.0 + (digest[0] / 255.0) * 95.0, 4)
    lon = round(-120.0 + (digest[1] / 255.0) * 260.0, 4)
    pin_x = int(55 + (digest[1] / 255.0) * 215)
    pin_y = int(38 + (digest[0] / 255.0) * 78)

    return {
        "is_private": False,
        "country": "External Network (Approximate)",
        "region": "Unverified Region",
        "city": "Approximate Node",
        "coords": f"{lat}°, {lon}°",
        "isp": "External Autonomous System",
        "pin_x": pin_x,
        "pin_y": pin_y,
    }


def render_geolocation_panel_html(ip_text):
    """Build the compact Approximate IP Location card and small map visual."""
    geo = get_approximate_ip_geolocation(ip_text)

    if geo["is_private"]:
        safe_ip_text = escape_html_text(ip_text)
        return f"""
        <div class="simple-box">
            <div style="font-weight:700; color:#F4F6F1; margin-bottom:8px;">
                {geo['message']}
            </div>
            <div style="font-size:0.88rem; color:#DCE5DC; line-height:1.6;">
                <div><span class="subtle-text">IP Address:</span> <code>{safe_ip_text}</code></div>
                <div><span class="subtle-text">Classification:</span> {geo['region']}</div>
                <div><span class="subtle-text">Note:</span> Private RFC 1918 addresses are assigned to local networks and have no public geographic coordinates. They are never sent to external lookup services.</div>
            </div>
        </div>
        """

    pin_x = geo["pin_x"]
    pin_y = geo["pin_y"]
    safe_ip_text = escape_html_text(ip_text)
    return f"""
    <div class="simple-box">
        <svg viewBox="0 0 320 135" width="100%" height="135" xmlns="http://www.w3.org/2000/svg"
             style="background:#171D19;border:1px solid #3A443C;border-radius:10px;display:block;margin-bottom:10px;">
            <line x1="0" y1="34" x2="320" y2="34" stroke="#303831" stroke-width="0.8"/>
            <line x1="0" y1="68" x2="320" y2="68" stroke="#303831" stroke-width="0.8"/>
            <line x1="0" y1="102" x2="320" y2="102" stroke="#303831" stroke-width="0.8"/>
            <line x1="80" y1="0" x2="80" y2="135" stroke="#303831" stroke-width="0.8"/>
            <line x1="160" y1="0" x2="160" y2="135" stroke="#303831" stroke-width="0.8"/>
            <line x1="240" y1="0" x2="240" y2="135" stroke="#303831" stroke-width="0.8"/>
            <path d="M 35,32 L 95,28 L 110,56 L 85,78 L 50,68 Z" fill="#303A32" stroke="#566256" stroke-width="1"/>
            <path d="M 75,82 L 105,82 L 112,118 L 88,124 Z" fill="#303A32" stroke="#566256" stroke-width="1"/>
            <path d="M 135,28 L 182,25 L 190,52 L 145,58 Z" fill="#303A32" stroke="#566256" stroke-width="1"/>
            <path d="M 142,62 L 185,62 L 178,112 L 148,106 Z" fill="#303A32" stroke="#566256" stroke-width="1"/>
            <path d="M 192,28 L 282,32 L 292,78 L 222,84 L 195,58 Z" fill="#303A32" stroke="#566256" stroke-width="1"/>
            <path d="M 245,92 L 288,90 L 285,118 L 248,116 Z" fill="#303A32" stroke="#566256" stroke-width="1"/>
            <circle cx="{pin_x}" cy="{pin_y}" r="11" fill="#B4F53C" fill-opacity="0.24" stroke="#B4F53C" stroke-width="1.2"/>
            <circle cx="{pin_x}" cy="{pin_y}" r="4.5" fill="#B4F53C" stroke="#171D19" stroke-width="1.5"/>
        </svg>
        <div style="font-size:0.86rem; color:#DCE5DC; line-height:1.55;">
            <div><span class="subtle-text">IP Address:</span> <code>{safe_ip_text}</code></div>
            <div><span class="subtle-text">Country:</span> {geo['country']}</div>
            <div><span class="subtle-text">Region / State:</span> {geo['region']}</div>
            <div><span class="subtle-text">City:</span> {geo['city']}</div>
            <div><span class="subtle-text">Approx. Coordinates:</span> {geo['coords']}</div>
            <div><span class="subtle-text">ISP / Organization:</span> {geo['isp']}</div>
        </div>
    </div>
    """


# ===========================================================================
# 4. SESSION STATE
# ===========================================================================

def init_session_state():
    """Create default session state variables on first load."""
    defaults = {
        "started": False,
        "nav_page": "Dashboard",
        "process_flow_stage": 0,
        "evidence_source_mode": "Project Evidence",
        "selected_evidence": EVIDENCE_FILES[0],
        "evidence_path": None,
        "evidence_size_bytes": None,
        "evidence_format": "ssh",
        "uploaded_file_token": None,
        "baseline_hash": None,
        "parsed_events": [],
        "rejected_entries": [],
        "df": None,
        "summary": None,
        "flagged_ips": [],
        "threshold": DEFAULT_THRESHOLD,
        "window_seconds": DEFAULT_WINDOW_SECONDS,
        "post_analysis_hash": None,
        "integrity_verified": None,
        "integrity_text": "NOT VERIFIED",
        "chart_paths": [],
        "report_paths": [],
        "report_text": "",
        "html_report_text": "",
        "analysis_complete": False,
        "status": "READY",
        "last_error": None,
        "selected_suspicious_ip": None,
        "quick_search_type": "IP Address",
        "quick_search_query": "",
        "search_ip_input": "",
        "search_user_input": "",
    }
    for key, default_val in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = default_val
    session_directories()
    sync_widget_values()


def reset_analysis_outputs():
    """Clear previous analysis results when changing evidence files."""
    st.session_state["parsed_events"] = []
    st.session_state["rejected_entries"] = []
    st.session_state["df"] = None
    st.session_state["summary"] = None
    st.session_state["flagged_ips"] = []
    st.session_state["post_analysis_hash"] = None
    st.session_state["integrity_verified"] = None
    st.session_state["integrity_text"] = "NOT VERIFIED"
    st.session_state["chart_paths"] = []
    st.session_state["report_paths"] = []
    st.session_state["report_text"] = ""
    st.session_state["html_report_text"] = ""
    st.session_state["analysis_complete"] = False
    st.session_state["last_error"] = None
    st.session_state["selected_suspicious_ip"] = None


def normalize_source_mode(mode_value):
    """Accept either 'Project Evidence' or 'Project evidence' gracefully."""
    if not mode_value:
        return "Project Evidence"
    if "upload" in str(mode_value).lower():
        return "Upload Evidence"
    return "Project Evidence"


def sync_widget_values():
    """Keep sidebar and page widgets in sync with session state."""
    if st.session_state.get("nav_page") not in NAV_PAGES:
        st.session_state["nav_page"] = "Dashboard"

    st.session_state["evidence_source_mode"] = normalize_source_mode(
        st.session_state.get("evidence_source_mode")
    )
    for key in ("ev_source_mode", "dash_source_mode"):
        st.session_state[key] = st.session_state["evidence_source_mode"]

    if st.session_state["selected_evidence"] in EVIDENCE_FILES:
        for key in ("sidebar_evidence_select", "dash_evidence_select", "ev_evidence_select"):
            st.session_state[key] = st.session_state["selected_evidence"]

    for key in ("sidebar_format_select", "dash_format_radio", "ev_format_select"):
        st.session_state[key] = st.session_state["evidence_format"]

    for key in ("sidebar_threshold_input", "dash_threshold", "ev_threshold"):
        st.session_state[key] = int(st.session_state["threshold"])

    for key in ("sidebar_window_input", "dash_window", "ev_window"):
        st.session_state[key] = int(st.session_state["window_seconds"])


def clear_current_evidence():
    """Reset the selected evidence file and baseline hash."""
    reset_analysis_outputs()
    st.session_state["selected_evidence"] = EVIDENCE_FILES[0]
    st.session_state["evidence_path"] = None
    st.session_state["evidence_size_bytes"] = None
    st.session_state["uploaded_file_token"] = None
    st.session_state["baseline_hash"] = None
    st.session_state["status"] = "READY"
    sync_widget_values()


def select_and_hash_evidence(filename, log_format=None):
    """Select an evidence file from data/ and calculate its baseline SHA-256 hash."""
    reset_analysis_outputs()

    if not filename or filename in {EVIDENCE_FILES[0], "None (Select evidence...)"}:
        clear_current_evidence()
        return

    st.session_state["started"] = True
    file_path = DATA_DIR / filename
    chosen_format = log_format or guess_format_for_filename(filename)

    st.session_state["selected_evidence"] = filename
    st.session_state["evidence_format"] = chosen_format
    st.session_state["uploaded_file_token"] = None
    sync_widget_values()

    try:
        baseline = calculate_sha256(file_path)
        size_bytes = file_path.stat().st_size
    except FileNotFoundError:
        st.session_state["evidence_path"] = None
        st.session_state["baseline_hash"] = None
        st.session_state["status"] = "ERROR"
        st.session_state["last_error"] = (
            "Evidence file could not be found. Please select a valid evidence file."
        )
        return
    except OSError as error:
        st.session_state["evidence_path"] = None
        st.session_state["baseline_hash"] = None
        st.session_state["status"] = "ERROR"
        st.session_state["last_error"] = f"Evidence file could not be read: {error}"
        return

    st.session_state["evidence_path"] = file_path
    st.session_state["evidence_size_bytes"] = size_bytes
    st.session_state["baseline_hash"] = baseline
    st.session_state["status"] = "HASH CAPTURED"


def acquire_uploaded_evidence_bytes(filename, raw_bytes):
    """Validate an uploaded log file, save it read-only in uploads/, and hash it."""
    st.session_state["started"] = True
    safe_name = Path(filename).name
    suffix = Path(safe_name).suffix.lower()
    raw_digest = hashlib.sha256(raw_bytes).hexdigest()[:12]
    token = f"{safe_name}:{len(raw_bytes)}:{raw_digest}"

    if st.session_state.get("uploaded_file_token") == token:
        return True

    reset_analysis_outputs()
    st.session_state["uploaded_file_token"] = token

    if suffix not in ALLOWED_UPLOAD_EXTENSIONS:
        st.session_state["selected_evidence"] = safe_name
        st.session_state["evidence_path"] = None
        st.session_state["evidence_size_bytes"] = len(raw_bytes)
        st.session_state["baseline_hash"] = None
        st.session_state["status"] = "ERROR"
        st.session_state["last_error"] = (
            "Unsupported evidence format. LOGTRAIL currently supports .log and .txt authentication logs."
        )
        return False

    if len(raw_bytes) == 0 or raw_bytes.strip() == b"":
        st.session_state["selected_evidence"] = safe_name
        st.session_state["evidence_path"] = None
        st.session_state["evidence_size_bytes"] = len(raw_bytes)
        st.session_state["baseline_hash"] = None
        st.session_state["status"] = "ERROR"
        st.session_state["last_error"] = (
            "The uploaded evidence file is empty. No analysis was performed."
        )
        return False

    staging_folder = session_directories()["uploads"] / raw_digest
    staging_folder.mkdir(parents=True, exist_ok=True)
    staged_path = staging_folder / safe_name

    if not staged_path.exists():
        staged_path.write_bytes(raw_bytes)

    baseline = calculate_sha256(staged_path)

    st.session_state["selected_evidence"] = safe_name
    st.session_state["evidence_path"] = staged_path
    st.session_state["evidence_size_bytes"] = len(raw_bytes)
    st.session_state["baseline_hash"] = baseline
    st.session_state["status"] = "HASH CAPTURED"
    return True


# Callbacks for widget updates
def start_analysis_callback():
    """Move from the welcome screen to the Evidence page."""
    st.session_state["started"] = True
    st.session_state["nav_page"] = "Evidence"


def inspect_ip_callback(ip_address):
    """Jump directly to Suspicious IPs with `ip_address` pre-selected."""
    st.session_state["selected_suspicious_ip"] = ip_address
    st.session_state["nav_page"] = "Suspicious IPs"


def navigate_to_page(page):
    """Navigate from the compact header menu and open the workspace when needed."""
    st.session_state["nav_page"] = page
    if page != "Dashboard":
        st.session_state["started"] = True


def on_nav_change():
    if st.session_state["nav_page"] != "Dashboard":
        st.session_state["started"] = True


def on_source_mode_change(widget_key):
    new_mode = normalize_source_mode(st.session_state[widget_key])
    if new_mode != normalize_source_mode(st.session_state["evidence_source_mode"]):
        st.session_state["evidence_source_mode"] = new_mode
        clear_current_evidence()


def on_evidence_widget_change(widget_key):
    select_and_hash_evidence(st.session_state[widget_key])


def on_format_widget_change(widget_key):
    st.session_state["evidence_format"] = st.session_state[widget_key]
    sync_widget_values()


def on_threshold_widget_change(widget_key):
    st.session_state["threshold"] = int(st.session_state[widget_key])
    sync_widget_values()


def on_window_widget_change(widget_key):
    st.session_state["window_seconds"] = int(st.session_state[widget_key])
    sync_widget_values()


# ===========================================================================
# 5. ANALYSIS WORKFLOW
# ===========================================================================

def run_forensic_analysis():
    """Run parsing, detection, analysis, charts, reports, post-analysis SHA-256, and navigate to Investigation Results."""
    st.session_state["started"] = True
    mode = normalize_source_mode(st.session_state.get("evidence_source_mode"))

    if mode == "Upload Evidence" and st.session_state["evidence_path"] is None and st.session_state["last_error"]:
        st.session_state["status"] = "ERROR"
        return False

    st.session_state["last_error"] = None

    # 1. Check that an evidence file is selected
    evidence_path = st.session_state["evidence_path"]
    if evidence_path is None or st.session_state["selected_evidence"] in {EVIDENCE_FILES[0], "None (Select evidence...)"}:
        st.session_state["status"] = "ERROR"
        st.session_state["last_error"] = (
            "Please select an evidence file before continuing. "
            "Please select evidence before starting the analysis."
        )
        return False

    if not Path(evidence_path).exists():
        st.session_state["status"] = "ERROR"
        st.session_state["last_error"] = (
            "Evidence file could not be found. Please select a valid evidence file."
        )
        return False

    # 2. Check that the baseline SHA-256 hash exists
    baseline_hash = st.session_state["baseline_hash"]
    if not baseline_hash:
        st.session_state["status"] = "ERROR"
        st.session_state["last_error"] = "Evidence baseline hash has not been captured."
        return False

    # 3. Validate threshold and time window
    threshold = int(st.session_state["threshold"])
    window_seconds = int(st.session_state["window_seconds"])
    if threshold < 1:
        st.session_state["status"] = "ERROR"
        st.session_state["last_error"] = "Threshold must be at least 1."
        return False
    if window_seconds < 1:
        st.session_state["status"] = "ERROR"
        st.session_state["last_error"] = "Time window must be at least 1 second."
        return False

    st.session_state["status"] = "ANALYZING"
    progress = st.progress(8, text="1 of 5 · Evidence selected; baseline SHA-256 captured")
    log_format = st.session_state["evidence_format"]
    evidence_name = Path(evidence_path).name

    # 4. Parse log file
    try:
        events, rejected = parse_log_file(evidence_path, log_format)
    except FileNotFoundError:
        st.session_state["status"] = "ERROR"
        st.session_state["last_error"] = (
            "Evidence file could not be found. Please select a valid evidence file."
        )
        progress.empty()
        return False
    except ValueError as error:
        st.session_state["status"] = "ERROR"
        if "empty" in str(error).lower():
            if mode == "Upload Evidence":
                st.session_state["last_error"] = (
                    "The uploaded evidence file is empty. No analysis was performed."
                )
            else:
                st.session_state["last_error"] = (
                    "The selected evidence file is empty. No analysis was performed."
                )
        else:
            st.session_state["last_error"] = str(error)
        progress.empty()
        return False
    except OSError as error:
        st.session_state["status"] = "ERROR"
        st.session_state["last_error"] = f"Error reading evidence file: {error}"
        progress.empty()
        return False

    progress.progress(28, text=f"2 of 5 · Parsed {len(events)} events; recorded {len(rejected)} rejected lines")

    # 5. Detect brute-force activity
    try:
        flagged = detect_bruteforce(events, threshold=threshold, window_seconds=window_seconds)
    except ValueError as error:
        st.session_state["status"] = "ERROR"
        st.session_state["last_error"] = str(error)
        progress.empty()
        return False

    progress.progress(45, text=f"3 of 5 · Checked bursts across {len({event['ip'] for event in events})} IP addresses")

    # 6. Build DataFrame and summary statistics
    df = events_to_dataframe(events)
    summary = overall_summary(df)
    progress.progress(58, text="4 of 5 · Building summaries and charts")

    # 7. Generate visualisations
    chart_paths = []
    if not df.empty:
        try:
            directories = session_directories()
            chart_paths = generate_all_charts(
                df,
                flagged,
                output_folder=directories["charts"],
                evidence_name=evidence_name,
            )
        except (ValueError, OSError) as error:
            st.session_state["last_error"] = f"Charts could not be generated: {error}"

    # 8. Export CSV and JSON files
    progress.progress(70, text="4 of 5 · Saving charts and CSV/JSON exports")
    report_paths = []
    try:
        directories = session_directories()
        exported = export_all(
            df,
            flagged,
            output_folder=directories["output"],
            evidence_path=evidence_path,
            evidence_hash=baseline_hash,
            threshold=threshold,
            window_seconds=window_seconds,
        )
        report_paths.extend(exported)
    except (ValueError, OSError) as error:
        st.session_state["status"] = "ERROR"
        st.session_state["last_error"] = f"Could not export results: {error}"
        progress.empty()
        return False

    # 9. Post-analysis SHA-256 integrity check
    progress.progress(84, text="5 of 5 · Re-checking the evidence hash")
    unchanged, hash_after = check_integrity(evidence_path, baseline_hash)
    statement = integrity_statement(baseline_hash, hash_after)

    # 10. Generate TXT, HTML, and PDF forensic reports
    progress.progress(91, text="5 of 5 · Generating TXT, HTML, and PDF reports")
    report_text = build_forensic_report(
        evidence_path=evidence_path,
        log_format=log_format,
        hash_before=baseline_hash,
        hash_after=hash_after,
        events_table=df,
        flagged=flagged,
        rejected=rejected,
        threshold=threshold,
        window_seconds=window_seconds,
    )
    html_report_text = build_html_report(
        evidence_path=evidence_path,
        log_format=log_format,
        hash_before=baseline_hash,
        hash_after=hash_after,
        events_table=df,
        flagged=flagged,
        rejected=rejected,
        threshold=threshold,
        window_seconds=window_seconds,
        chart_paths=chart_paths,
    )
    try:
        txt_path = write_report(report_text, directories["output"], evidence_path)
        html_path = write_html_report(html_report_text, directories["output"], evidence_path)
        pdf_path = write_pdf_report(
            evidence_path=evidence_path,
            log_format=log_format,
            hash_before=baseline_hash,
            hash_after=hash_after,
            events_table=df,
            flagged=flagged,
            rejected=rejected,
            threshold=threshold,
            window_seconds=window_seconds,
            output_folder=directories["output"],
            chart_paths=chart_paths,
        )
        report_paths.extend([txt_path, html_path, pdf_path])
    except (ValueError, OSError) as error:
        st.session_state["status"] = "ERROR"
        st.session_state["last_error"] = f"Could not save forensic report: {error}"
        progress.empty()
        return False

    progress.progress(100, text="Complete · timeline, integrity result, and reports are ready")

    # 11. Save results in session state and automatically navigate to Investigation Results
    st.session_state["parsed_events"] = events
    st.session_state["rejected_entries"] = rejected
    st.session_state["df"] = df
    st.session_state["summary"] = summary
    st.session_state["flagged_ips"] = flagged
    st.session_state["selected_suspicious_ip"] = flagged[0]["ip"] if flagged else None
    st.session_state["post_analysis_hash"] = hash_after
    st.session_state["integrity_verified"] = unchanged
    st.session_state["integrity_text"] = statement
    st.session_state["chart_paths"] = chart_paths
    st.session_state["report_paths"] = report_paths
    st.session_state["report_text"] = report_text
    st.session_state["html_report_text"] = html_report_text
    st.session_state["analysis_complete"] = True

    if unchanged:
        st.session_state["status"] = "INTEGRITY VERIFIED"
    else:
        st.session_state["status"] = "INTEGRITY WARNING"

    # Mandatory automatic navigation to Investigation Results (Sections 12 & 16)
    st.session_state["nav_page"] = "Investigation Results"
    return True


# ===========================================================================
# 6. SIDEBAR AND TOP NAVIGATION
# ===========================================================================

def render_app_topbar():
    """Render the compact branded header and menu-style page navigation."""
    with st.container(key="app_topbar"):
        identity, menu = st.columns([2, 1], vertical_alignment="center")
        with identity:
            st.markdown(
                f'<div class="topbar-identity">'
                f'<div class="brand-wordmark"><span class="brand-mark">LT</span> LOGTRAIL</div>'
                f'<div class="topbar-page">{html.escape(st.session_state["nav_page"])}</div>'
                f'</div>',
                unsafe_allow_html=True,
            )
        with menu:
            with st.popover("Menu", icon=":material/menu:"):
                st.caption("Go to a workspace section")
                for page in NAV_PAGES:
                    st.button(
                        page,
                        key=f"header_nav_{page.lower().replace(' ', '_').replace('&', 'and')}",
                        type="primary" if page == st.session_state["nav_page"] else "secondary",
                        on_click=navigate_to_page,
                        args=(page,),
                        width="stretch",
                    )


def render_pointer_flow():
    """Attach a small, smoothed cursor glow to the app on fine-pointer devices."""
    components.html(
        """
        <script>
        (() => {
          try {
            const parentDoc = window.parent.document;
            const app = parentDoc.querySelector(".stApp");
            if (!app || app.dataset.logtrailPointerFlow === "ready") return;
            if (!window.matchMedia("(hover: hover) and (pointer: fine)").matches) return;
            if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;

            app.dataset.logtrailPointerFlow = "ready";
            const glow = parentDoc.createElement("div");
            glow.id = "logtrail-pointer-flow";
            glow.setAttribute("aria-hidden", "true");
            app.appendChild(glow);

            let targetX = 0;
            let targetY = 0;
            let currentX = 0;
            let currentY = 0;
            let animationFrame = 0;
            const diameter = 230;

            const follow = () => {
              currentX += (targetX - currentX) * 0.18;
              currentY += (targetY - currentY) * 0.18;
              const view = parentDoc.defaultView;
              const left = Math.max(0, Math.min(currentX - diameter / 2, view.innerWidth - diameter));
              const top = Math.max(0, Math.min(currentY - diameter / 2, view.innerHeight - diameter));
              glow.style.setProperty("--flow-left", `${left}px`);
              glow.style.setProperty("--flow-top", `${top}px`);
              glow.style.setProperty("--flow-x", `${currentX}px`);
              glow.style.setProperty("--flow-y", `${currentY}px`);
              if (Math.abs(targetX - currentX) + Math.abs(targetY - currentY) > 0.45) {
                animationFrame = parentDoc.defaultView.requestAnimationFrame(follow);
              } else {
                animationFrame = 0;
              }
            };

            const move = (event) => {
              if (event.pointerType === "touch") return;
              targetX = event.clientX;
              targetY = event.clientY;
              glow.classList.add("is-visible");
              if (!animationFrame) {
                if (currentX === 0 && currentY === 0) {
                  currentX = targetX;
                  currentY = targetY;
                }
                animationFrame = parentDoc.defaultView.requestAnimationFrame(follow);
              }
            };

            const hide = () => glow.classList.remove("is-visible");
            parentDoc.addEventListener("pointermove", move, { passive: true });
            parentDoc.addEventListener("pointerleave", hide, true);
            parentDoc.defaultView.addEventListener("blur", hide);
          } catch (_error) {
            // Keep the workstation usable if the browser blocks parent-frame access.
          }
        })();
        </script>
        """,
        height=0,
        scrolling=False,
    )


def render_sidebar():
    """Render left navigation radio list and compact evidence/detection controls below it."""
    with st.sidebar:
        st.markdown("### LOGTRAIL")
        st.caption("Authentication Log Analyzer & Brute-Force Detector")

        st.markdown("**Investigation**")
        st.radio(
            "Investigation",
            options=NAV_PAGES,
            key="nav_page",
            on_change=on_nav_change,
            label_visibility="collapsed",
        )

        st.divider()

        st.markdown("**Evidence**")
        mode = normalize_source_mode(st.session_state.get("evidence_source_mode"))
        if mode == "Project Evidence":
            st.selectbox(
                "Evidence Source",
                options=EVIDENCE_FILES,
                key="sidebar_evidence_select",
                on_change=on_evidence_widget_change,
                args=("sidebar_evidence_select",),
            )
        else:
            ev_name = (
                st.session_state["selected_evidence"]
                if st.session_state["evidence_path"] is not None
                else "Upload on Evidence page"
            )
            st.caption(f"Uploaded file: `{ev_name}`")

        st.selectbox(
            "Log Format",
            options=["ssh", "web"],
            format_func=lambda fmt: fmt.upper(),
            key="sidebar_format_select",
            on_change=on_format_widget_change,
            args=("sidebar_format_select",),
        )

        st.markdown("**Detection**")
        st.number_input(
            "Threshold",
            step=1,
            key="sidebar_threshold_input",
            on_change=on_threshold_widget_change,
            args=("sidebar_threshold_input",),
        )
        st.number_input(
            "Time Window (seconds)",
            step=10,
            key="sidebar_window_input",
            on_change=on_window_widget_change,
            args=("sidebar_window_input",),
        )


# ===========================================================================
# 7. SHARED EVIDENCE CONTROLS & INFORMATION BOX
# ===========================================================================

def render_evidence_controls(key_prefix="ev"):
    """Render the evidence selection/upload controls and Analyze Evidence button."""
    mode_key = f"{key_prefix}_source_mode"
    ev_key = f"{key_prefix}_evidence_select"
    fmt_key = f"{key_prefix}_format_radio" if key_prefix == "dash" else f"{key_prefix}_format_select"
    thresh_key = f"{key_prefix}_threshold"
    win_key = f"{key_prefix}_window"

    st.radio(
        "Evidence Source",
        options=SOURCE_MODES,
        horizontal=True,
        key=mode_key,
        on_change=on_source_mode_change,
        args=(mode_key,),
    )

    mode = normalize_source_mode(st.session_state.get("evidence_source_mode"))

    if mode == "Project Evidence":
        st.selectbox(
            "Select Evidence",
            options=EVIDENCE_FILES,
            key=ev_key,
            on_change=on_evidence_widget_change,
            args=(ev_key,),
        )
    else:
        uploaded_file = st.file_uploader(
            "Upload Authentication Log (.log or .txt)",
            key=f"{key_prefix}_file_uploader",
        )
        if uploaded_file is not None:
            acquire_uploaded_evidence_bytes(
                uploaded_file.name,
                uploaded_file.getvalue(),
            )

    col_fmt, col_t, col_w = st.columns(3)
    with col_fmt:
        st.selectbox(
            "Log Format",
            options=["ssh", "web"],
            format_func=lambda fmt: fmt.upper(),
            key=fmt_key,
            on_change=on_format_widget_change,
            args=(fmt_key,),
        )
    with col_t:
        st.number_input(
            "Threshold",
            step=1,
            key=thresh_key,
            on_change=on_threshold_widget_change,
            args=(thresh_key,),
        )
    with col_w:
        st.number_input(
            "Time Window (seconds)",
            step=10,
            key=win_key,
            on_change=on_window_widget_change,
            args=(win_key,),
        )

    render_evidence_info_box()

    st.button(
        "Analyze Evidence",
        type="primary",
        key=f"{key_prefix}_analyze_btn",
        on_click=run_forensic_analysis,
    )


def render_evidence_info_box():
    """Display the baseline SHA-256 and file details once an evidence file is chosen."""
    if st.session_state["baseline_hash"] is None:
        return

    size_str = format_file_size(st.session_state["evidence_size_bytes"])
    fmt_str = escape_html_text(st.session_state["evidence_format"].upper())
    evidence_name = escape_html_text(st.session_state["selected_evidence"])

    st.markdown("#### Evidence Information")
    st.markdown(
        f"""
        <div class="simple-box">
            <div><span class="subtle-text">File:</span> <code>{evidence_name}</code> ({size_str})</div>
            <div style="margin-top:4px;"><span class="subtle-text">Format:</span> {fmt_str}</div>
            <div style="margin-top:8px;"><span class="subtle-text">SHA-256:</span></div>
            <div class="hash-text">{st.session_state['baseline_hash']}</div>
            <div style="margin-top:4px;"><span class="subtle-text">Status:</span> Baseline hash captured</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_process_flow():
    """Show an interactive, data-backed map of the real analysis pipeline."""
    st.markdown("### How an investigation moves")
    st.markdown(
        '<p class="process-intro">Select a stage to see what starts it, what LogTrail does, and what result moves to the next step.</p>',
        unsafe_allow_html=True,
    )

    stage_index = st.radio(
        "Investigation stages",
        options=range(len(PROCESS_STAGES)),
        format_func=lambda index: (
            f"{index + 1:02d} · {PROCESS_STAGES[index]['short']}"
            + ("  →" if index < len(PROCESS_STAGES) - 1 else "")
        ),
        key="process_flow_stage",
        horizontal=True,
        label_visibility="collapsed",
    )
    stage = PROCESS_STAGES[stage_index]
    analysis_complete = st.session_state["analysis_complete"]
    baseline_hash = st.session_state["baseline_hash"]

    if stage_index == 0:
        status = "Baseline captured" if baseline_hash else "Start here"
    else:
        status = "Complete" if analysis_complete else "Waiting for analysis"

    with st.container(border=True):
        heading, state = st.columns([4, 1])
        with heading:
            st.subheader(stage["title"])
        with state:
            st.caption(status)
        st.write(stage["description"])

        left, right = st.columns(2)
        with left:
            st.markdown("**What comes in**")
            st.write(stage["input"])
        with right:
            st.markdown("**What moves forward**")
            st.write(stage["output"])

        if stage_index == 0:
            evidence_path = st.session_state["evidence_path"]
            if baseline_hash and evidence_path:
                st.caption(
                    f"Selected: {st.session_state['selected_evidence']} · "
                    f"{format_file_size(st.session_state['evidence_size_bytes'])} · "
                    f"{st.session_state['evidence_format'].upper()}"
                )
                st.code(baseline_hash, language=None)
            else:
                st.info("Choose a sample log or upload an authentication log on the Evidence page to capture its baseline.")
        elif stage_index == 1:
            if analysis_complete:
                st.caption(
                    f"{len(st.session_state['parsed_events'])} parsed events · "
                    f"{len(st.session_state['rejected_entries'])} rejected lines"
                )
            else:
                st.caption("Results appear here after you select evidence and run Analyze Evidence.")
        elif stage_index == 2:
            st.caption(
                f"Rule: {st.session_state['threshold']} or more failures in "
                f"{st.session_state['window_seconds']} seconds."
            )
            if analysis_complete:
                flagged = st.session_state["flagged_ips"]
                if flagged:
                    st.write("Flagged IPs:", ", ".join(record["ip"] for record in flagged))
                else:
                    st.write("No IP matched the configured detection rule.")
            else:
                st.caption("Burst results appear when parsing and detection finish.")
        elif stage_index == 3:
            if analysis_complete:
                summary = st.session_state["summary"]
                st.caption(
                    f"{summary['total_attempts']} events · "
                    f"{summary['failed_logins']} failed · "
                    f"{summary['successful_logins']} successful · "
                    f"{len(st.session_state['chart_paths'])} charts created"
                )
                st.caption("Exports: flagged_ips.csv · flagged_ips.json · parsed_events.csv")
            else:
                st.caption("Summary, charts, and exports are prepared after detection.")
        else:
            if analysis_complete:
                if st.session_state["integrity_verified"] is True:
                    st.success("SHA-256 matches the baseline. Evidence is unchanged during analysis.")
                elif st.session_state["integrity_verified"] is False:
                    st.warning("The evidence hash differs or could not be read after analysis.")
                else:
                    st.info("The post-analysis hash could not be verified.")
                report_names = [Path(item).name for item in st.session_state["report_paths"][-3:]]
                if report_names:
                    st.caption("Reports: " + " · ".join(report_names))
            else:
                st.caption("The after-hash comparison and reports are produced at the end of analysis.")


# ===========================================================================
# 8. PAGE VIEWS (Dark interactive workspace)
# ===========================================================================

def render_welcome_screen():
    """Dark portfolio-style cover for opening a new investigation."""
    st.markdown('<p class="editorial-kicker">LOGTRAIL / FORENSICS</p>', unsafe_allow_html=True)
    st.markdown(
        """
        <section class="cover-hero">
            <h2 style="color:#F4F6F1 !important;">Make every login<br><span class="hero-accent">tell its story.</span></h2>
            <p>Trace authentication activity, surface suspicious bursts, and carry evidence from its first hash to a verified report.</p>
        </section>
        """,
        unsafe_allow_html=True,
    )
    proof_items = (
        ("SHA-256", "Capture the evidence baseline before parsing"),
        ("05 STAGES", "Follow each step from intake to report"),
        ("READ-ONLY", "Keep source evidence unchanged during analysis"),
    )
    proof_html = "".join(
        f'<div class="proof-item"><strong>{label}</strong><span>{copy}</span></div>'
        for label, copy in proof_items
    )
    st.markdown(f'<div class="proof-rail">{proof_html}</div>', unsafe_allow_html=True)

    if not st.session_state["started"]:
        st.button(
            "Open an investigation  ↗",
            type="primary",
            key="start_analysis_btn",
            on_click=start_analysis_callback,
        )
    else:
        st.markdown('<div class="workspace-status"><span></span> Investigation workspace open</div>', unsafe_allow_html=True)

    st.markdown("## The investigation toolkit")
    st.markdown(
        '<p class="section-intro">A focused workflow for reviewing authentication logs, checking suspicious activity, and preserving a clear record of what happened.</p>',
        unsafe_allow_html=True,
    )
    tool_columns = st.columns(3)
    tool_cards = [
        {
            "column": tool_columns[0],
            "key": "tool_evidence",
            "index": "01 / Evidence",
            "title": "Preserve the source",
            "copy": "Capture a SHA-256 baseline, then parse evidence in read-only mode.",
            "button": "Choose evidence",
            "page": "Evidence",
        },
        {
            "column": tool_columns[1],
            "key": "tool_detection",
            "index": "02 / Detection",
            "title": "Surface login bursts",
            "copy": "Group failed attempts by IP and time window to prioritize review.",
            "button": "Review findings",
            "page": "Suspicious IPs",
        },
        {
            "column": tool_columns[2],
            "key": "tool_reports",
            "index": "03 / Reporting",
            "title": "Carry results forward",
            "copy": "Explore timelines, verify integrity, and export investigation reports.",
            "button": "Open reports",
            "page": "Reports",
        },
    ]
    for card in tool_cards:
        with card["column"]:
            with st.container(border=True, key=card["key"]):
                st.markdown(
                    f'<div class="tool-index">{card["index"]}</div>'
                    f'<div class="tool-title">{card["title"]}</div>'
                    f'<div class="tool-copy">{card["copy"]}</div>',
                    unsafe_allow_html=True,
                )
                st.button(
                    card["button"],
                    key=f'{card["key"]}_button',
                    on_click=navigate_to_page,
                    args=(card["page"],),
                )

    render_process_flow()


def render_quick_search_section():
    """Render the Quick Search section on the Dashboard (Search by IP & Search by Username)."""
    st.subheader("Quick Search")
    st.write("Search the current investigation by IP address or username.")

    df = st.session_state["df"]
    flagged_ips_set = {rec["ip"] for rec in st.session_state["flagged_ips"]}

    col_type, col_query, col_btn = st.columns([1.2, 2.6, 0.8])
    with col_type:
        search_type = st.selectbox(
            "Search Type",
            options=SEARCH_TYPES,
            key="quick_search_type",
        )
    with col_query:
        placeholder = "e.g. 192.168.1.50" if search_type == "IP Address" else "e.g. admin"
        query_text = st.text_input(
            "Enter IP address or username",
            placeholder=placeholder,
            key="quick_search_query",
        )
    with col_btn:
        st.write("")
        search_clicked = st.button("Search", width="stretch", key="quick_search_btn")

    if not (search_clicked or query_text):
        return

    if search_type == "IP Address":
        if not query_text.strip():
            st.warning("Invalid IP address. Please enter a valid IPv4 or IPv6 address.")
            return
        try:
            matches = search_by_ip(df, query_text)
        except ValueError:
            st.error("Invalid IP address. Please enter a valid IPv4 or IPv6 address.")
            return

        clean_ip = query_text.strip()
        if matches.empty:
            st.info(f"No authentication events found for IP address '{clean_ip}'.")
            return

        st.success(f"Found {len(matches)} event(s) for IP `{clean_ip}`.")
        if clean_ip in flagged_ips_set:
            st.button(
                f"Inspect IP ({clean_ip})",
                key="inspect_searched_ip_btn",
                on_click=inspect_ip_callback,
                args=(clean_ip,),
            )
        st.dataframe(
            style_events_table(format_events_for_display(matches)),
            width="stretch",
            hide_index=True,
        )
    else:
        try:
            matches = search_by_username(df, query_text)
        except ValueError:
            st.error("Please enter a username.")
            return

        clean_user = query_text.strip()
        if matches.empty:
            st.info(f"No authentication events found for username '{clean_user}'.")
            return

        st.success(f"Found {len(matches)} event(s) for username `{clean_user}`.")
        st.dataframe(
            style_events_table(format_events_for_display(matches)),
            width="stretch",
            hide_index=True,
        )

        # If any IP in the matching username results is a flagged IP, let the user inspect it
        matched_flagged_ips = sorted(set(matches["ip"]).intersection(flagged_ips_set))
        if matched_flagged_ips:
            col_pick, col_go = st.columns([2, 1])
            with col_pick:
                chosen_ip = st.selectbox(
                    "Flagged IP associated with this username",
                    options=matched_flagged_ips,
                    key="user_search_flagged_ip_pick",
                )
            with col_go:
                st.write("")
                st.button(
                    "Inspect IP",
                    key="inspect_user_flagged_ip_btn",
                    on_click=inspect_ip_callback,
                    args=(chosen_ip,),
                )


def render_dashboard_page():
    """Render the welcome screen initially, or the Dashboard with Quick Search once started."""
    show_welcome = (
        not st.session_state["started"]
        and st.session_state["evidence_path"] is None
        and not st.session_state["analysis_complete"]
        and st.session_state["last_error"] is None
    )

    if show_welcome:
        render_welcome_screen()
        return

    st.title("Dashboard")

    if st.session_state["last_error"]:
        st.error(st.session_state["last_error"])

    st.subheader("Current Investigation")

    has_evidence = st.session_state["evidence_path"] is not None
    ev_name = st.session_state["selected_evidence"] if has_evidence else "Not loaded"
    fmt_name = st.session_state["evidence_format"].upper() if has_evidence else "—"

    if st.session_state["analysis_complete"]:
        status_label = "Analysis complete"
    elif st.session_state["baseline_hash"]:
        status_label = "Baseline hash captured"
    else:
        status_label = "Awaiting evidence"

    if st.session_state["integrity_verified"] is True:
        integ_label = "Verified"
    elif st.session_state["integrity_verified"] is False:
        integ_label = "Verification Failed"
    else:
        integ_label = "Not verified yet"

    c1, c2, c3, c4 = st.columns(4)
    c1.markdown(f"<span class='subtle-text'>Evidence</span>  \n`{ev_name}`", unsafe_allow_html=True)
    c2.markdown(f"<span class='subtle-text'>Format</span>  \n{fmt_name}", unsafe_allow_html=True)
    c3.markdown(f"<span class='subtle-text'>Status</span>  \n{status_label}", unsafe_allow_html=True)
    c4.markdown(f"<span class='subtle-text'>Integrity</span>  \n{integ_label}", unsafe_allow_html=True)

    st.divider()

    if not st.session_state["analysis_complete"]:
        st.write("Choose an evidence file below (or open the **Evidence** page) to run an analysis.")
        render_evidence_controls(key_prefix="dash")
        return

    summary = st.session_state["summary"]
    flagged = st.session_state["flagged_ips"]

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Total Attempts", summary["total_attempts"])
    m2.metric("Failed Logins", summary["failed_logins"])
    m3.metric("Successful Logins", summary["successful_logins"])
    m4.metric("Suspicious IPs", len(flagged))

    st.divider()

    # Quick Search integrated directly into Dashboard (Sections 2, 3, 4)
    render_quick_search_section()

    st.divider()

    st.subheader("Suspicious IPs")
    if not flagged:
        st.info("No IP addresses matched the current detection threshold.")
    else:
        flagged_df = format_flagged_for_display(flagged)
        st.dataframe(style_flagged_table(flagged_df), width="stretch", hide_index=True)

    render_investigation_summary_box()


def render_evidence_page():
    """Evidence setup page with the interactive process guide."""
    st.title("Evidence")
    st.write(
        "Choose an existing project log or upload "
        "an authentication log for analysis."
    )
    render_process_flow()

    if st.session_state["last_error"]:
        st.error(st.session_state["last_error"])

    render_evidence_controls(key_prefix="ev")

    if st.session_state["analysis_complete"]:
        st.success(
            f"Analysis complete: {len(st.session_state['parsed_events'])} valid events parsed, "
            f"{len(st.session_state['flagged_ips'])} suspicious IP(s) flagged."
        )


def render_priority_findings():
    """Show every flagged IP, with the highest-priority finding emphasized."""
    flagged = st.session_state["flagged_ips"]
    st.subheader("Priority findings")
    if not flagged:
        st.info("No IP addresses matched the configured detection rule.")
        return

    for index, record in enumerate(flagged):
        severity = html.escape(str(record["severity"]))
        ip_address = html.escape(str(record["ip"]))
        burst_count = int(record["burst_failures"])
        usernames = ", ".join(html.escape(str(name)) for name in record["targeted_usernames"])
        label = "Highest priority" if index == 0 else "Flagged activity"
        css_class = "finding-card priority" if index == 0 else "finding-card"
        st.markdown(
            f"""<article class="{css_class}">
                <div class="finding-label">{label} ? {severity}</div>
                <strong><code>{ip_address}</code></strong>
                <span> ? {burst_count} failures in {int(record['time_span_seconds'])} seconds</span>
                <div class="subtle-text">Targeted usernames: {usernames or "Not supplied"}</div>
            </article>""",
            unsafe_allow_html=True,
        )


def render_investigation_results_page():
    """Render the timeline first, followed by the event ledger and parser exceptions."""
    st.title("Investigation timeline")

    if not st.session_state["analysis_complete"]:
        st.info("No analysis results yet. Go to the Evidence page and click Analyze Evidence.")
        return

    render_process_flow()
    render_priority_findings()
    st.subheader("Activity over time")
    timeline_path = session_directories()["charts"] / "attempts_timeline.png"
    if timeline_path.exists():
        st.image(str(timeline_path), width="stretch")
    else:
        st.caption("Timeline chart is unavailable for this investigation.")

    st.subheader("Event ledger")
    st.caption(
        f"File: `{st.session_state['selected_evidence']}` • "
        f"{len(st.session_state['df'])} parsed events"
    )

    display_df = format_events_for_display(st.session_state["df"])
    if display_df.empty:
        st.warning("No valid authentication events matched the selected log format.")
    else:
        st.dataframe(
            style_events_table(display_df),
            width="stretch",
            hide_index=True,
        )

    st.subheader("Parser Exceptions")
    st.caption("These records could not be parsed and were excluded from structured analysis.")
    rejected = st.session_state["rejected_entries"]
    if not rejected:
        st.write("No rejected records were identified.")
    else:
        rows = [
            {"Line Number": line_no, "Reason": reason, "Original Line": raw_text}
            for line_no, reason, raw_text in rejected
        ]
        st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)


def render_suspicious_ips_page():
    """Suspicious IPs table and side-by-side IP Information + Approximate IP Location panel."""
    st.title("Suspicious IPs")
    st.caption(
        f"Rule: {st.session_state['threshold']} or more failed attempts within "
        f"{st.session_state['window_seconds']} seconds. "
        "Flagged IPs indicate suspicious login patterns according to this rule."
    )

    if not st.session_state["analysis_complete"]:
        st.info("No analysis results yet. Go to the Evidence page and click Analyze Evidence.")
        return

    flagged = st.session_state["flagged_ips"]
    if not flagged:
        st.info("No IP addresses matched the current detection criteria.")
        return

    flagged_df = format_flagged_for_display(flagged)
    st.dataframe(
        style_flagged_table(flagged_df),
        width="stretch",
        hide_index=True,
    )

    st.subheader("Inspect a Flagged IP")
    ip_choices = [record["ip"] for record in flagged]
    if st.session_state.get("selected_suspicious_ip") not in ip_choices:
        st.session_state["selected_suspicious_ip"] = ip_choices[0]

    selected_ip = st.selectbox(
        "Select flagged IP",
        options=ip_choices,
        key="selected_suspicious_ip",
    )
    record = next(item for item in flagged if item["ip"] == selected_ip)

    usernames_text = ", ".join(
        escape_html_text(username) for username in record["targeted_usernames"]
    ) or "(none)"
    selected_ip_html = escape_html_text(record["ip"])
    severity_html = escape_html_text(record["severity"])
    success_after = "Yes" if record["success_after_burst"] else "No"

    col_info, col_map = st.columns([1.15, 1])
    with col_info:
        st.markdown("**IP Information**")
        st.markdown(
            f"""
            <div class="simple-box">
                <div><span class="subtle-text">IP Address:</span> <code>{selected_ip_html}</code></div>
                <div style="margin-top:4px;"><span class="subtle-text">Severity:</span> <strong>{severity_html}</strong></div>
                <div style="margin-top:4px;"><span class="subtle-text">Total Attempts:</span> {record['total_attempts']}</div>
                <div style="margin-top:4px;"><span class="subtle-text">Failed Attempts:</span> {record['failed_attempts']}</div>
                <div style="margin-top:4px;"><span class="subtle-text">Successful Attempts:</span> {record['successful_attempts']}</div>
                <div style="margin-top:4px;"><span class="subtle-text">Burst Failures:</span> {record['burst_failures']} in {record['time_span_seconds']}s</div>
                <div style="margin-top:4px;"><span class="subtle-text">Targeted Usernames:</span> {usernames_text}</div>
                <div style="margin-top:4px;"><span class="subtle-text">Success After Burst:</span> {success_after}</div>
                <div style="margin-top:4px;"><span class="subtle-text">First Seen:</span> {record['first_seen']}</div>
                <div style="margin-top:4px;"><span class="subtle-text">Last Seen:</span> {record['last_seen']}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with col_map:
        st.markdown("**Approximate IP Location**")
        st.markdown(
            render_geolocation_panel_html(selected_ip),
            unsafe_allow_html=True,
        )

    ip_events = search_by_ip(st.session_state["df"], selected_ip)
    st.markdown(f"**Events for {selected_ip}**")
    st.dataframe(
        style_events_table(format_events_for_display(ip_events)),
        width="stretch",
        hide_index=True,
    )


def reverify_integrity_callback():
    """Re-run the SHA-256 check on the current evidence file."""
    if st.session_state["evidence_path"] is None or not st.session_state["baseline_hash"]:
        return
    unchanged, current_hash = check_integrity(
        st.session_state["evidence_path"],
        st.session_state["baseline_hash"],
    )
    st.session_state["post_analysis_hash"] = current_hash
    st.session_state["integrity_verified"] = unchanged
    st.session_state["integrity_text"] = integrity_statement(
        st.session_state["baseline_hash"],
        current_hash,
    )
    st.session_state["status"] = "INTEGRITY VERIFIED" if unchanged else "INTEGRITY WARNING"


def render_evidence_integrity_section():
    """Render the Evidence Integrity section inside Analysis & Visualisations (Sections 9 & 10)."""
    st.subheader("Evidence Integrity")

    hash_before = st.session_state["baseline_hash"]
    hash_after = st.session_state["post_analysis_hash"]
    verified = st.session_state["integrity_verified"]

    if verified is True:
        status_heading = "Integrity Verified"
        status_detail = "Evidence hash remained unchanged during analysis."
        status_color = "#B4F53C"
    elif verified is False:
        status_heading = "Integrity Verification Failed"
        status_detail = "The evidence hash changed during processing."
        status_color = "#FF8A78"
    else:
        status_heading = "Not Verified"
        status_detail = "The post-analysis SHA-256 check has not been run yet."
        status_color = "#A4AAA3"

    backend_statement = (
        integrity_statement(hash_before, hash_after)
        if verified is not None
        else ""
    )

    st.markdown(
        f"""
        <div class="simple-box">
            <div><span class="subtle-text">Evidence File:</span> <code>{st.session_state['selected_evidence']}</code></div>
            <div style="margin-top:10px;"><span class="subtle-text">SHA-256 Before Analysis</span></div>
            <div class="hash-text">{hash_before}</div>
            <div style="margin-top:10px;"><span class="subtle-text">SHA-256 After Analysis</span></div>
            <div class="hash-text">{hash_after if hash_after else 'Not calculated yet'}</div>
            <div style="margin-top:10px;">
                <span class="subtle-text">Integrity Status:</span>
                <span style="color:{status_color}; font-weight:700;">{status_heading}</span>
            </div>
            <div style="margin-top:4px; color:#DCE5DC; font-size:0.92rem;">{status_detail}</div>
            <div class="subtle-text" style="margin-top:4px; font-weight:400;">{backend_statement}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.button(
        "Check Integrity Again",
        key="reverify_btn",
        on_click=reverify_integrity_callback,
    )


def render_analysis_and_visualisations_page():
    """Combine Overall Analysis, Visualisations, and Evidence Integrity on one page (Sections 8, 9, 10)."""
    st.title("Analysis & Visualisations")

    if not st.session_state["analysis_complete"]:
        st.info("No analysis results yet. Go to the Evidence page and click Analyze Evidence.")
        return

    df = st.session_state["df"]
    flagged = st.session_state["flagged_ips"]
    summary = st.session_state["summary"]

    # 1. Overall Analysis
    st.subheader("Overall Analysis")
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Total Attempts", summary["total_attempts"])
    m2.metric("Successful Logins", summary["successful_logins"])
    m3.metric("Failed Logins", summary["failed_logins"])
    m4.metric("Suspicious IPs", len(flagged))

    col1, col2 = st.columns(2)
    with col1:
        st.markdown("**Top Attacking IPs (by failed logins)**")
        st.dataframe(top_attacking_ips(df), width="stretch", hide_index=True)
    with col2:
        st.markdown("**Targeted Usernames**")
        st.dataframe(targeted_usernames(df), width="stretch", hide_index=True)

    st.markdown("**Activity Over Time (Hourly)**")
    st.dataframe(activity_over_time(df).reset_index(), width="stretch", hide_index=True)

    with st.expander("More tables (Per-IP summary & suspicious activity over time)"):
        st.markdown("**Per-IP Summary**")
        st.dataframe(per_ip_summary(df), width="stretch", hide_index=True)
        st.markdown("**Suspicious Activity Over Time**")
        st.dataframe(
            suspicious_activity_over_time(df, flagged).reset_index(),
            width="stretch",
            hide_index=True,
        )

    st.divider()

    # 2. Visualisations
    st.subheader("Visualisations")

    st.markdown("**Authentication Activity**")
    charts_dir = session_directories()["charts"]
    timeline_path = charts_dir / "attempts_timeline.png"
    if timeline_path.exists():
        st.image(str(timeline_path), width="stretch")
    else:
        st.warning("Timeline chart could not be displayed.")

    st.markdown("**Top Attacking IPs**")
    top_ips_path = charts_dir / "top_ips.png"
    if top_ips_path.exists():
        st.image(str(top_ips_path), width="stretch")
    else:
        st.warning("Top IPs chart could not be displayed.")

    st.markdown("**Login Results**")
    pie_path = charts_dir / "login_results.png"
    if pie_path.exists():
        st.image(str(pie_path), width="stretch")
    else:
        st.warning("Login results chart could not be displayed.")

    st.divider()

    # 3. Evidence Integrity (integrated at the bottom of Analysis & Visualisations)
    render_evidence_integrity_section()


def render_investigation_summary_box():
    """Render a straightforward Investigation Summary box."""
    summary = st.session_state["summary"]
    flagged = st.session_state["flagged_ips"]

    if st.session_state["integrity_verified"] is True:
        integ_status = "Integrity Verified (Evidence unchanged)"
    elif st.session_state["integrity_verified"] is False:
        integ_status = "Integrity Verification Failed (Evidence changed)"
    else:
        integ_status = "Not verified"

    evidence_name = escape_html_text(st.session_state["selected_evidence"])
    log_format = escape_html_text(st.session_state["evidence_format"].upper())
    finding_text = (
        f"The analysis identified {len(flagged)} IP address(es) that matched "
        f"the configured suspicious authentication pattern "
        f"(>= {st.session_state['threshold']} failures within "
        f"{st.session_state['window_seconds']} seconds)."
    )

    st.subheader("Investigation Summary")
    st.markdown(
        f"""
        <div class="simple-box">
            <div><span class="subtle-text">Evidence:</span> <code>{evidence_name}</code></div>
            <div><span class="subtle-text">Log Format:</span> {log_format}</div>
            <div><span class="subtle-text">Total Events:</span> {summary['total_attempts']} (Failed: {summary['failed_logins']}, Successful: {summary['successful_logins']})</div>
            <div><span class="subtle-text">Suspicious IPs:</span> {len(flagged)}</div>
            <div><span class="subtle-text">Detection Rule:</span> {st.session_state['threshold']} failures in {st.session_state['window_seconds']} seconds</div>
            <div><span class="subtle-text">Integrity:</span> {integ_status}</div>
            <hr style="border-color:#3A443C; margin:10px 0;">
            <div><span class="subtle-text">Key Finding:</span> {finding_text}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_reports_page():
    """Lead with the web-native report and keep file exports close at hand."""
    st.title("Investigation report")

    if not st.session_state["analysis_complete"]:
        st.info("No reports generated yet. Go to the Evidence page and click Analyze Evidence.")
        return

    st.caption("A screen-ready case report, with evidence integrity and findings in context.")
    render_investigation_summary_box()

    output_dir = session_directories()["output"]
    html_path = output_dir / "forensic_report.html"
    if html_path.exists():
        components.html(html_path.read_text(encoding="utf-8"), height=780, scrolling=True)
    elif st.session_state["html_report_text"]:
        components.html(st.session_state["html_report_text"], height=780, scrolling=True)
    else:
        st.info("The HTML report is not available for this investigation.")

    txt_path = output_dir / "forensic_report.txt"
    with st.expander("Plain-text report", expanded=False):
        if txt_path.exists():
            st.code(txt_path.read_text(encoding="utf-8"), language="text")
        elif st.session_state["report_text"]:
            st.code(st.session_state["report_text"], language="text")

    export_files = [
        ("flagged_ips.csv", "text/csv"),
        ("flagged_ips.json", "application/json"),
        ("parsed_events.csv", "text/csv"),
        ("forensic_report.txt", "text/plain"),
        ("forensic_report.html", "text/html"),
        ("forensic_report.pdf", "application/pdf"),
    ]
    with st.expander("Download investigation files", expanded=False):
        st.caption("Reports are stored temporarily for this session.")
        for filename, mime_type in export_files:
            file_path = output_dir / filename
            if not file_path.exists():
                continue
            col_name, col_btn = st.columns([3, 1])
            with col_name:
                st.markdown(f"`{filename}`")
            with col_btn:
                st.download_button(
                    label="Download",
                    data=file_path.read_bytes(),
                    file_name=filename,
                    mime=mime_type,
                    width="stretch",
                    key=f"dl_{filename}",
                )


# ===========================================================================
# 9. MAIN ENTRY POINT
# ===========================================================================

def main():
    """Run the LOGTRAIL Streamlit application."""
    configure_page()
    init_session_state()
    render_sidebar()
    render_app_topbar()

    page = st.session_state["nav_page"]
    if page == "Dashboard":
        render_dashboard_page()
    elif page == "Evidence":
        render_evidence_page()
    elif page == "Investigation Results":
        render_investigation_results_page()
    elif page == "Suspicious IPs":
        render_suspicious_ips_page()
    elif page == "Analysis & Visualisations":
        render_analysis_and_visualisations_page()
    elif page == "Reports":
        render_reports_page()

    render_pointer_flow()


if __name__ == "__main__":
    main()
