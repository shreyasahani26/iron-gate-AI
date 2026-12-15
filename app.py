import os
import json
import httpx
import plotly.graph_objects as go
import streamlit as st
from dotenv import load_dotenv
from engine import run_code_review, AVAILABLE_MODELS
from auth_db import init_db, register_user, authenticate_user

load_dotenv()
init_db()

st.set_page_config(
    page_title="Command Center · PR-Sentinel",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ==============================================================================
# MULTI-THEME PALETTE ENGINE (4 BUILT-IN ENTERPRISE THEMES)
# ==============================================================================
THEMES = {
    "Midnight Slate (Command Center)": {
        "bg": "#0B1120",
        "sidebar": "#0F172A",
        "card": "#131C31",
        "card_inner": "#0E1526",
        "border": "#1E293B",
        "accent": "#3B82F6",
        "accent_soft": "rgba(59, 130, 246, 0.16)",
        "green": "#10B981",
        "amber": "#F59E0B",
        "red": "#EF4444",
        "purple": "#8B5CF6",
        "text": "#F8FAFC",
        "muted": "#94A3B8",
    },
    "Obsidian Cyber-Cyan": {
        "bg": "#060B14",
        "sidebar": "#09101D",
        "card": "#0E1726",
        "card_inner": "#080E1A",
        "border": "#16253B",
        "accent": "#06B6D4",
        "accent_soft": "rgba(6, 182, 212, 0.16)",
        "green": "#22C55E",
        "amber": "#F59E0B",
        "red": "#F43F5E",
        "purple": "#A855F7",
        "text": "#F1F5F9",
        "muted": "#7DD3FC",
    },
    "Emerald SOC Matrix": {
        "bg": "#07100D",
        "sidebar": "#0B1713",
        "card": "#10211B",
        "card_inner": "#0A1511",
        "border": "#19332A",
        "accent": "#10B981",
        "accent_soft": "rgba(16, 185, 129, 0.16)",
        "green": "#34D399",
        "amber": "#FBBF24",
        "red": "#EF4444",
        "purple": "#6366F1",
        "text": "#ECFDF5",
        "muted": "#6EE7B7",
    },
    "Royal Amethyst": {
        "bg": "#0D0A1A",
        "sidebar": "#130F26",
        "card": "#191433",
        "card_inner": "#110D24",
        "border": "#29214D",
        "accent": "#8B5CF6",
        "accent_soft": "rgba(139, 92, 246, 0.18)",
        "green": "#10B981",
        "amber": "#F59E0B",
        "red": "#F43F5E",
        "purple": "#EC4899",
        "text": "#FAF5FF",
        "muted": "#C4B5FD",
    },
}

# ==============================================================================
# SESSION STATE & INITIAL COMMAND CENTER SNAPSHOT
# ==============================================================================
if "authenticated" not in st.session_state:
    st.session_state.authenticated = False
if "current_user" not in st.session_state:
    st.session_state.current_user = None
if "selected_theme" not in st.session_state:
    st.session_state.selected_theme = "Midnight Slate (Command Center)"
if "active_nav" not in st.session_state:
    st.session_state.active_nav = "Command Center"
if "pr_history_counts" not in st.session_state:
    st.session_state.pr_history_counts = [3, 4, 2, 5, 3, 6, 4, 2, 5, 4, 6, 9]
if "pr_title" not in st.session_state:
    st.session_state.pr_title = "Add user login query"
if "pr_repo_path" not in st.session_state:
    st.session_state.pr_repo_path = "acme/payments-api / pull / 482"

if "latest_result" not in st.session_state:
    st.session_state.latest_result = {
        "active_model_used": "llama-3.1-8b-instant",
        "latency_sec": 2.4,
        "agent_timings": {
            "Security and Auth": 0.9,
            "Performance and Big-O": 1.3,
            "Bug and Concurrency": 1.1,
            "Line verifier": 0.1,
        },
        "final_comments": [
            {
                "severity": "CRITICAL",
                "title": "SQL injection via f-string query",
                "subtitle": "Username and password interpolated directly into SQL statement",
                "category": "Security and Auth",
                "vuln_type": "Injection",
                "file": "auth.py",
                "line": 11,
                "line_verified": True,
                "suggestion": "Use parameterized cursor placeholders (%s) instead of string interpolation.",
                "patched_code": 'db_cursor.execute("SELECT * FROM users WHERE username = %s AND password = %s", (username, password))',
            },
            {
                "severity": "CRITICAL",
                "title": "Plaintext password comparison",
                "subtitle": "No cryptographic hashing or constant-time verification",
                "category": "Security and Auth",
                "vuln_type": "Injection",
                "file": "auth.py",
                "line": 11,
                "line_verified": True,
                "suggestion": "Verify credentials using bcrypt.checkpw() against a salted password hash.",
                "patched_code": "if user and bcrypt.checkpw(password.encode(), user.password_hash): return user",
            },
            {
                "severity": "HIGH",
                "title": "N+1 query inside user loop",
                "subtitle": "audit_logs fetched once per user iteration, O(n·m) complexity",
                "category": "Performance and Big-O",
                "vuln_type": "Complexity",
                "file": "auth.py",
                "line": 15,
                "line_verified": True,
                "suggestion": "Hoist the audit_logs query outside the loop or replace with an indexed SQL JOIN.",
                "patched_code": 'logs_by_uid = {r[1]: r for r in db_cursor.execute("SELECT * FROM audit_logs").fetchall()}',
            },
            {
                "severity": "HIGH",
                "title": "Unbounded SELECT * on audit_logs",
                "subtitle": "No LIMIT or WHERE clause loads entire table into memory",
                "category": "Performance and Big-O",
                "vuln_type": "Complexity",
                "file": "auth.py",
                "line": 15,
                "line_verified": True,
                "suggestion": "Filter by user_id in SQL and apply pagination limits.",
                "patched_code": 'db_cursor.execute("SELECT id, action FROM audit_logs WHERE user_id = %s LIMIT 100", (u[0],))',
            },
            {
                "severity": "MEDIUM",
                "title": "Shared cursor used across nested queries",
                "subtitle": "Inner execute() overwrites outer cursor result set",
                "category": "Bug and Concurrency",
                "vuln_type": "Concurrency",
                "file": "auth.py",
                "line": 15,
                "line_verified": True,
                "suggestion": "Materialize fetchall() before iterating or allocate a dedicated cursor.",
                "patched_code": "with conn.cursor() as audit_cur:\n    audit_cur.execute(query)",
            },
        ],
    }

T = THEMES[st.session_state.selected_theme]

# ==============================================================================
# GLOBAL COMMAND CENTER CSS (DYNAMICALLY BOUND TO SELECTED THEME)
# ==============================================================================
st.markdown(
    f"""
    <style>
    @import url('[https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap](https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap)');

    .stApp {{
        background-color: {T['bg']};
        color: {T['text']};
        font-family: 'Inter', sans-serif;
    }}
    section[data-testid="stSidebar"] {{
        background-color: {T['sidebar']};
        border-right: 1px solid {T['border']};
    }}
    code, pre {{
        font-family: 'JetBrains Mono', monospace !important;
    }}
    .cc-card {{
        background: {T['card']};
        border: 1px solid {T['border']};
        border-radius: 14px;
        padding: 1.15rem 1.25rem;
        margin-bottom: 0.9rem;
    }}
    .cc-subcard {{
        background: {T['card_inner']};
        border: 1px solid {T['border']};
        border-radius: 12px;
        padding: 0.95rem 1.1rem;
        margin-bottom: 0.7rem;
    }}
    .cc-label {{
        font-size: 0.72rem;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        color: {T['muted']};
    }}
    .cc-big-num {{
        font-size: 2rem;
        font-weight: 800;
        margin: 0.15rem 0;
        line-height: 1.15;
    }}
    .cc-desc {{
        font-size: 0.78rem;
        color: {T['muted']};
    }}
    .pill-status {{
        display: inline-flex;
        align-items: center;
        gap: 6px;
        background: {T['accent_soft']};
        color: {T['text']};
        border: 1px solid {T['accent']};
        border-radius: 999px;
        padding: 0.3rem 0.85rem;
        font-size: 0.78rem;
        font-weight: 600;
    }}
    .dot-green {{
        height: 8px; width: 8px; border-radius: 50%;
        background-color: {T['green']};
        display: inline-block;
    }}
    .prog-track {{
        width: 100%;
        height: 7px;
        background: {T['border']};
        border-radius: 999px;
        overflow: hidden;
        margin: 0.55rem 0 0.45rem 0;
    }}
    .prog-fill {{
        height: 100%;
        border-radius: 999px;
    }}
    .sev-pill {{
        display: inline-block;
        padding: 0.22rem 0.6rem;
        border-radius: 6px;
        font-size: 0.7rem;
        font-weight: 800;
        letter-spacing: 0.04em;
    }}
    .sev-CRITICAL {{ background: rgba(239,68,68,0.18); color: #F87171; border: 1px solid rgba(239,68,68,0.45); }}
    .sev-HIGH {{ background: rgba(245,158,11,0.18); color: #FBBF24; border: 1px solid rgba(245,158,11,0.45); }}
    .sev-MEDIUM {{ background: rgba(234,179,8,0.16); color: #FDE047; border: 1px solid rgba(234,179,8,0.4); }}
    .sev-LOW {{ background: rgba(59,130,246,0.18); color: #60A5FA; border: 1px solid rgba(59,130,246,0.45); }}
    .auth-box {{
        max-width: 460px;
        margin: 2rem auto 1rem auto;
        background: {T['card']};
        border: 1px solid {T['border']};
        border-top: 3px solid {T['accent']};
        border-radius: 16px;
        padding: 1.8rem;
        text-align: center;
        box-shadow: 0 20px 50px rgba(0,0,0,0.45);
    }}
    </style>
    """,
    unsafe_allow_html=True,
)

# ==============================================================================
# 1. PUBLIC SIGN IN / SIGN UP / GUEST PORTAL (PERSISTENT SQLITE AUTH)
# ==============================================================================
if not st.session_state.authenticated:
    st.markdown(
        f"""
        <div class="auth-box">
            <div style="font-size:2.4rem;">🛡️</div>
            <div style="font-size:1.6rem;font-weight:800;color:{T['text']};margin-top:0.2rem;">PR-Sentinel Command Center</div>
            <div style="font-size:0.86rem;color:{T['muted']};margin-top:0.3rem;">
                Sign in or create a free workspace account to run multi-agent code audits
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    _, col_mid, _ = st.columns([1, 1.25, 1])
    with col_mid:
        t_login, t_reg = st.tabs(["🔐 Sign In", "✨ Sign Up (New User)"])

        with t_login:
            em = st.text_input("Email Address", placeholder="you@example.com", key="login_em")
            pw = st.text_input("Password", type="password", placeholder="Enter your password", key="login_pw")

            if st.button("🚀 Sign In", type="primary", use_container_width=True, key="login_btn"):
                verified_user = authenticate_user(em, pw)
                if verified_user:
                    st.session_state.authenticated = True
                    st.session_state.current_user = verified_user
                    st.rerun()
                else:
                    st.error("Incorrect email or password. If you are new, switch to the 'Sign Up' tab.")

            st.markdown(
                f"<div style='text-align:center;color:{T['muted']};font-size:0.78rem;margin:0.5rem 0;'>— OR —</div>",
                unsafe_allow_html=True,
            )
            if st.button("⚡ Continue as Guest (1-Click Demo)", use_container_width=True, key="guest_btn"):
                st.session_state.authenticated = True
                st.session_state.current_user = {
                    "email": "recruiter@demo.com",
                    "name": "Guest Recruiter",
                    "role": "Engineering Evaluator",
                }
                st.rerun()

        with t_reg:
            r_name = st.text_input("Full Name", placeholder="Enter your full name", key="reg_name")
            r_email = st.text_input("Email Address", placeholder="you@gmail.com", key="reg_email")
            r_role = st.selectbox(
                "Role",
                ["Software Engineer", "AI/ML Engineer", "Security Architect", "Student / Developer", "Recruiter"],
                key="reg_role",
            )
            r_pw = st.text_input("Create Password (min 4 chars)", type="password", key="reg_pw")

            if st.button("✨ Create My Account", type="primary", use_container_width=True, key="reg_btn"):
                ok, msg = register_user(r_name, r_email, r_role, r_pw)
                if ok:
                    st.session_state.authenticated = True
                    st.session_state.current_user = {
                        "email": r_email.strip().lower(),
                        "name": r_name.strip(),
                        "role": r_role,
                    }
                    st.rerun()
                else:
                    st.warning(msg)
    st.stop()


# ==============================================================================
# 2. COMMAND CENTER LEFT SIDEBAR (NAV + INFERENCE + TOGGLES + PROFILE/LOGOUT)
# ==============================================================================
user = st.session_state.current_user

with st.sidebar:
    st.markdown("### 🛡️ PR-Sentinel")
    st.session_state.active_nav = st.radio(
        "Navigation",
        ["Command Center", "Diff Review", "Pipeline Trace", "Policies and Gates"],
        label_visibility="collapsed",
    )

    st.markdown("---")
    st.markdown('<div class="cc-label">THEME PALETTE</div>', unsafe_allow_html=True)
    st.session_state.selected_theme = st.selectbox(
        "Theme",
        list(THEMES.keys()),
        index=list(THEMES.keys()).index(st.session_state.selected_theme),
        label_visibility="collapsed",
    )

    st.markdown("---")
    st.markdown('<div class="cc-label">INFERENCE</div>', unsafe_allow_html=True)
    env_key = os.environ.get("GROQ_API_KEY", "")
    selected_model = st.selectbox("Provider: Groq LPU", AVAILABLE_MODELS, index=0)
    if env_key:
        st.markdown(
            f'<span style="color:{T["green"]};font-size:0.8rem;font-weight:600;">● Server key active</span>',
            unsafe_allow_html=True,
        )
    else:
        uk = st.text_input("Groq API Key", type="password", placeholder="gsk_...")
        if uk:
            os.environ["GROQ_API_KEY"] = uk
            st.markdown(
                f'<span style="color:{T["green"]};font-size:0.8rem;font-weight:600;">● Key connected</span>',
                unsafe_allow_html=True,
            )

    st.markdown("---")
    st.markdown('<div class="cc-label">PIPELINE TOGGLES</div>', unsafe_allow_html=True)
    tog_strict = st.toggle("Strict AST line gate", value=True)
    tog_patches = st.toggle("Auto-suggest fixes", value=True)
    tog_block = st.toggle("Block merge on Critical", value=True)

    st.markdown("---")
    st.markdown(
        f"""
        <div class="cc-subcard">
            <div style="font-weight:700;font-size:0.9rem;color:{T['text']};">{user['name']}</div>
            <div style="font-size:0.75rem;color:{T['muted']};margin-bottom:0.2rem;">{user['role']}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    if st.button("Log out", use_container_width=True):
        st.session_state.authenticated = False
        st.session_state.current_user = None
        st.rerun()


# ==============================================================================
# 3. TOP HEADER BAR & ACTION CONTROLS
# ==============================================================================
res = st.session_state.latest_result
comments = res["final_comments"]
latency = res["latency_sec"]
timings = res.get(
    "agent_timings",
    {"Security and Auth": 0.9, "Performance and Big-O": 1.3, "Bug and Concurrency": 1.1, "Line verifier": 0.1},
)

crit_cnt = sum(1 for c in comments if c.get("severity") == "CRITICAL")
high_cnt = sum(1 for c in comments if c.get("severity") == "HIGH")
med_low_cnt = sum(1 for c in comments if c.get("severity") in ("MEDIUM", "LOW"))
ver_cnt = sum(1 for c in comments if c.get("line_verified"))
total_cnt = len(comments)

risk_score = min(98, crit_cnt * 24 + high_cnt * 10 + med_low_cnt * 4) if comments else 8
risk_label = "High risk" if risk_score >= 60 else ("Moderate risk" if risk_score >= 30 else "Low risk")
risk_color = T["amber"] if risk_score >= 50 else T["green"]

hdr_left, hdr_right = st.columns([2.2, 1.8])
with hdr_left:
    st.caption(st.session_state.pr_repo_path)
    st.markdown(
        f"<h1 style='margin:0;font-size:1.95rem;font-weight:800;'>{st.session_state.pr_title}</h1>",
        unsafe_allow_html=True,
    )

with hdr_right:
    st.markdown("<div style='height:12px;'></div>", unsafe_allow_html=True)
    b1, b2, b3 = st.columns([1.8, 1.1, 1.1])
    with b1:
        st.markdown(
            f'<div class="pill-status"><span class="dot-green"></span> Audit complete · {latency} s · 3 of 3 agents</div>',
            unsafe_allow_html=True,
        )
    with b2:
        rerun_clicked = st.button("Re-run audit", use_container_width=True)
    with b3:
        sarif_payload = json.dumps(
            {
                "$schema": "[https://json.schemastore.org/sarif-2.1.0.json](https://json.schemastore.org/sarif-2.1.0.json)",
                "version": "2.1.0",
                "runs": [{"tool": {"driver": {"name": "PR-Sentinel", "version": "2.0"}}, "results": comments}],
            },
            indent=2,
        )
        st.download_button(
            "Export SARIF",
            data=sarif_payload,
            file_name="pr_sentinel.sarif.json",
            mime="application/json",
            use_container_width=True,
        )

# ==============================================================================
# 4. DIFF INPUT DRAWER (COLLAPSIBLE OR ACTIVE IN 'DIFF REVIEW' TAB)
# ==============================================================================
SAMPLE_DIFF = """--- a/auth.py
+++ b/auth.py
@@ -8,6 +8,14 @@ def authenticate_user(db_cursor, username, password):
+    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
+    db_cursor.execute(query)
+    users = db_cursor.fetchall()
+    for u in users:
+        for log in db_cursor.execute("SELECT * FROM audit_logs").fetchall():
+            if log[1] == u[0]:
+                print("Matched log")
+    return users[0]
"""

expand_input = st.session_state.active_nav == "Diff Review"
with st.expander("📝 Live Code Diff / GitHub PR URL Input (Click to Test Custom Code or Public PR)", expanded=expand_input):
    in_c1, in_c2 = st.columns([2, 1])
    with in_c1:
        custom_diff = st.text_area("Unified Git Diff or Source Code:", value=SAMPLE_DIFF, height=150)
    with in_c2:
        pr_title_in = st.text_input("PR Title Label:", value=st.session_state.pr_title)
        gh_url = st.text_input("Or Public GitHub PR URL:", placeholder="[https://github.com/owner/repo/pull/123](https://github.com/owner/repo/pull/123)")
        run_live = st.button("🚀 Run Live Groq Multi-Agent Audit", type="primary", use_container_width=True)

if run_live or rerun_clicked:
    target_diff = custom_diff
    if gh_url and "/pull/" in gh_url:
        clean_u = gh_url.split("#")[0].rstrip("/") + ".diff"
        r = httpx.get(clean_u, follow_redirects=True, timeout=15.0)
        if r.status_code == 200:
            target_diff = r.text[:18000]
            st.session_state.pr_repo_path = gh_url.replace("[https://github.com/](https://github.com/)", "")
    with st.spinner("Running parallel LangGraph agents on Groq LPU..."):
        try:
            new_res = run_code_review(target_diff, model_name=selected_model, strict_line_gate=tog_strict)
            st.session_state.latest_result = new_res
            st.session_state.pr_title = pr_title_in
            st.session_state.pr_history_counts = st.session_state.pr_history_counts[1:] + [len(new_res["final_comments"])]
            st.rerun()
        except Exception as exc:
            st.error(f"Audit Error: {exc}")

st.markdown("<div style='height:8px;'></div>", unsafe_allow_html=True)

# ==============================================================================
# 5. TOP ROW: RISK SCORE DONUT RING + 4 SUMMARY METRIC CARDS
# ==============================================================================
top_left, top_right = st.columns([1.15, 2.35])

with top_left:
    fig_ring = go.Figure(
        data=[
            go.Pie(
                values=[risk_score, max(0, 100 - risk_score)],
                hole=0.76,
                marker_colors=[risk_color, T["border"]],
                textinfo="none",
                hoverinfo="skip",
                sort=False,
            )
        ]
    )
    fig_ring.add_annotation(
        text=f"<b style='font-size:28px;color:{T['text']}'>{risk_score}</b><br><span style='font-size:11px;color:{T['muted']}'>of 100</span>",
        x=0.5,
        y=0.5,
        showarrow=False,
    )
    fig_ring.update_layout(
        showlegend=False,
        height=155,
        margin=dict(l=5, r=5, t=5, b=5),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
    )

    st.markdown('<div class="cc-card">', unsafe_allow_html=True)
    r_col1, r_col2 = st.columns([1, 1.35])
    with r_col1:
        st.plotly_chart(fig_ring, use_container_width=True, config={"displayModeBar": False})
    with r_col2:
        gate_msg = (
            f"Merge gate: <b>blocked</b> until the {crit_cnt} critical findings are resolved."
            if (tog_block and crit_cnt > 0)
            else "Merge gate: <b>passed</b> under current policy."
        )
        st.markdown(
            f"""
            <div class="cc-label" style="margin-top:0.35rem;">RISK SCORE</div>
            <div style="font-size:1.35rem;font-weight:800;color:{risk_color};margin:0.15rem 0;">{risk_label}</div>
            <div class="cc-desc">{gate_msg}</div>
            """,
            unsafe_allow_html=True,
        )
    st.markdown("</div>", unsafe_allow_html=True)

with top_right:
    m1, m2, m3, m4 = st.columns(4)
    m1.markdown(
        f"""
        <div class="cc-card">
            <div class="cc-label">Critical</div>
            <div class="cc-big-num" style="color:{T['red']};">{crit_cnt}</div>
            <div class="cc-desc">SQLi, auth bypass</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    m2.markdown(
        f"""
        <div class="cc-card">
            <div class="cc-label">High</div>
            <div class="cc-big-num" style="color:{T['amber']};">{high_cnt}</div>
            <div class="cc-desc">N+1, race, leak</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    m3.markdown(
        f"""
        <div class="cc-card">
            <div class="cc-label">Medium / Low</div>
            <div class="cc-big-num" style="color:#FDE047;">{med_low_cnt}</div>
            <div class="cc-desc">style, naming</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    m4.markdown(
        f"""
        <div class="cc-card">
            <div class="cc-label">Lines verified</div>
            <div class="cc-big-num" style="color:{T['green']};">{ver_cnt}/{max(1, total_cnt)}</div>
            <div class="cc-desc">AST match on diff</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

# ==============================================================================
# 6. AGENT PIPELINE SECTION (PARALLEL DAG CARDS + LINE VERIFIER BAR)
# ==============================================================================
p_hdr1, p_hdr2 = st.columns([2, 1])
with p_hdr1:
    st.markdown("<h3 style='margin:0.2rem 0 0.6rem 0;font-size:1.15rem;'>Agent pipeline</h3>", unsafe_allow_html=True)
with p_hdr2:
    st.markdown(
        f"<div style='text-align:right;color:{T['muted']};font-size:0.8rem;padding-top:0.4rem;'>Parallel DAG · fan-out 3 → verify → merge</div>",
        unsafe_allow_html=True,
    )

sec_cnt = sum(1 for c in comments if "Security" in c.get("category", ""))
perf_cnt = sum(1 for c in comments if "Performance" in c.get("category", ""))
bug_cnt = sum(1 for c in comments if "Bug" in c.get("category", ""))

ag1, ag2, ag3 = st.columns(3)
agent_specs = [
    (ag1, "Security and Auth", sec_cnt, timings.get("Security and Auth", 0.9), T["accent"]),
    (ag2, "Performance and Big-O", perf_cnt, timings.get("Performance and Big-O", 1.3), T["accent"]),
    (ag3, "Bug and Concurrency", bug_cnt, timings.get("Bug and Concurrency", 1.1), T["purple"]),
]

for col_obj, ag_name, f_count, ag_sec, bar_col in agent_specs:
    with col_obj:
        st.markdown(
            f"""
            <div class="cc-card">
                <div style="display:flex;justify-content:space-between;align-items:center;">
                    <span style="font-weight:700;font-size:0.95rem;">{ag_name}</span>
                    <span style="color:{T['green']};font-size:0.78rem;font-weight:700;">Done</span>
                </div>
                <div class="prog-track"><div class="prog-fill" style="width:100%;background:{bar_col};"></div></div>
                <div style="display:flex;justify-content:space-between;color:{T['muted']};font-size:0.78rem;">
                    <span>{f_count} findings</span>
                    <span>{ag_sec} s</span>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

st.markdown(
    f"""
    <div class="cc-card">
        <div style="display:flex;justify-content:space-between;align-items:center;">
            <span style="font-weight:700;font-size:0.95rem;">Line verifier</span>
            <span style="color:{T['green']};font-size:0.78rem;font-weight:700;">Done</span>
        </div>
        <div class="prog-track"><div class="prog-fill" style="width:100%;background:{T['green']};"></div></div>
        <div style="display:flex;justify-content:space-between;color:{T['muted']};font-size:0.78rem;">
            <span>{ver_cnt} of {max(1, total_cnt)} lines matched</span>
            <span>{timings.get('Line verifier', 0.1)} s</span>
        </div>
    </div>
    """,
    unsafe_allow_html=True,
)

# ==============================================================================
# 7. FINDINGS TABLE WITH INTERACTIVE 'VIEW PATCH' INSPECTORS
# ==============================================================================
f_hdr1, f_hdr2 = st.columns([2, 1])
with f_hdr1:
    st.markdown("<h3 style='margin:0.4rem 0 0.6rem 0;font-size:1.15rem;'>Findings</h3>", unsafe_allow_html=True)
with f_hdr2:
    st.markdown(
        f"<div style='text-align:right;color:{T['muted']};font-size:0.8rem;padding-top:0.5rem;'>Live audit · sorted by severity</div>",
        unsafe_allow_html=True,
    )

st.markdown(
    f"""
    <div style="display:grid;grid-template-columns:1.1fr 3.2fr 1.6fr 1.1fr 1.1fr 1fr;padding:0.5rem 1rem;color:{T['muted']};font-size:0.72rem;font-weight:700;letter-spacing:0.05em;">
        <div>SEVERITY</div>
        <div>ISSUE</div>
        <div>AGENT</div>
        <div>LOCATION</div>
        <div>VERIFIED</div>
        <div>FIX</div>
    </div>
    """,
    unsafe_allow_html=True,
)

for idx, item in enumerate(comments):
    sev = item.get("severity", "MEDIUM")
    ver_txt = "Line match" if item.get("line_verified") else "Unanchored"
    ver_col = T["green"] if item.get("line_verified") else T["amber"]

    with st.container():
        c_sev, c_iss, c_ag, c_loc, c_ver, c_fix = st.columns([1.1, 3.2, 1.6, 1.1, 1.1, 1.0])
        c_sev.markdown(
            f'<div style="padding-top:8px;"><span class="sev-pill sev-{sev}">{sev}</span></div>',
            unsafe_allow_html=True,
        )
        c_iss.markdown(
            f"<div style='font-weight:700;font-size:0.92rem;color:{T['text']};'>{item.get('title')}</div>"
            f"<div style='font-size:0.78rem;color:{T['muted']};'>{item.get('subtitle', item.get('suggestion', ''))}</div>",
            unsafe_allow_html=True,
        )
        c_ag.markdown(
            f"<div style='font-size:0.82rem;color:{T['muted']};padding-top:6px;'>{item.get('category')}</div>",
            unsafe_allow_html=True,
        )
        c_loc.markdown(
            f"<div style='font-size:0.82rem;font-family:JetBrains Mono;padding-top:6px;'>{item.get('file')}:{item.get('line')}</div>",
            unsafe_allow_html=True,
        )
        c_ver.markdown(
            f"<div style='font-size:0.82rem;color:{ver_col};font-weight:600;padding-top:6px;'>{ver_txt}</div>",
            unsafe_allow_html=True,
        )
        with c_fix:
            if st.button("View patch", key=f"patch_btn_{idx}", use_container_width=True):
                st.session_state[f"open_patch_{idx}"] = not st.session_state.get(f"open_patch_{idx}", False)

        if st.session_state.get(f"open_patch_{idx}", False):
            st.info(f"**Remediation:** {item.get('suggestion')}")
            if tog_patches and item.get("patched_code"):
                st.code(item["patched_code"], language="python")
        st.markdown(f"<hr style='margin:0.45rem 0;border-color:{T['border']};'>", unsafe_allow_html=True)

# ==============================================================================
# 8. BOTTOM ANALYTICS: 'FINDINGS PER PR · LAST 12' + 'BY CATEGORY'
# ==============================================================================
bot_left, bot_right = st.columns([1.45, 1])

with bot_left:
    counts_12 = st.session_state.pr_history_counts
    max_val = max(counts_12)
    bar_colors = [
        T["amber"] if (i == len(counts_12) - 1 and v == max_val) else T["accent"]
        for i, v in enumerate(counts_12)
    ]

    fig_bars = go.Figure(
        data=[
            go.Bar(
                x=[f"PR-{i+1}" for i in range(12)],
                y=counts_12,
                marker_color=bar_colors,
                marker_line_width=0,
            )
        ]
    )
    fig_bars.update_layout(
        height=195,
        margin=dict(l=10, r=10, t=10, b=10),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        xaxis=dict(showticklabels=False, showgrid=False),
        yaxis=dict(showticklabels=False, showgrid=False),
    )
    st.markdown('<div class="cc-card">', unsafe_allow_html=True)
    st.markdown(
        f"<div style='display:flex;justify-content:space-between;'><b>Findings per PR · last 12</b><span style='color:{T['muted']};font-size:0.78rem;'>Live telemetry</span></div>",
        unsafe_allow_html=True,
    )
    st.plotly_chart(fig_bars, use_container_width=True, config={"displayModeBar": False})
    st.markdown(
        f"<div class='cc-desc'>This PR has the highest count in the last 12 ({counts_12[-1]} findings).</div>",
        unsafe_allow_html=True,
    )
    st.markdown("</div>", unsafe_allow_html=True)

with bot_right:
    cat_counts = {}
    for c in comments:
        vt = c.get("vuln_type", "Injection")
        cat_counts[vt] = cat_counts.get(vt, 0) + 1
    if not cat_counts:
        cat_counts = {"Injection": 2, "Complexity": 2, "Concurrency": 1}

    st.markdown('<div class="cc-card">', unsafe_allow_html=True)
    st.markdown("<b>By category</b>", unsafe_allow_html=True)
    st.markdown("<div style='height:8px;'></div>", unsafe_allow_html=True)
    cat_colors = [T["red"], T["amber"], T["purple"], T["accent"], T["green"]]
    max_c = max(cat_counts.values())
    for idx_c, (c_name, c_val) in enumerate(cat_counts.items()):
        pct = int((c_val / max_c) * 100)
        col_bar = cat_colors[idx_c % len(cat_colors)]
        st.markdown(
            f"""
            <div style="display:flex;align-items:center;justify-content:space-between;margin:0.55rem 0;">
                <span style="width:28%;font-size:0.84rem;color:{T['muted']};">{c_name}</span>
                <div style="width:60%;height:7px;background:{T['border']};border-radius:999px;overflow:hidden;">
                    <div style="width:{pct}%;height:100%;background:{col_bar};border-radius:999px;"></div>
                </div>
                <span style="width:8%;text-align:right;font-weight:700;font-size:0.85rem;">{c_val}</span>
            </div>
            """,
            unsafe_allow_html=True,
        )
    st.markdown("</div>", unsafe_allow_html=True)