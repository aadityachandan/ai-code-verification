import streamlit as st
from aiverify.cli import analyze_code
from aiverify.visualizer import flow_graph_html
import streamlit.components.v1 as components

# PAGE CONFIG (FULL WIDTH)
st.set_page_config(
    page_title="AI Code Repair",
    layout="wide"
)
st.markdown("""
<style>

/* REMOVE STREAMLIT HEADER */
header {visibility: hidden;}

/* REMOVE HAMBURGER MENU */
#MainMenu {visibility: hidden;}

/* REMOVE FOOTER */
footer {visibility: hidden;}

/* OPTIONAL: REMOVE DEPLOY BUTTON SPACE */
[data-testid="stToolbar"] {
    display: none;
}

</style>
""", unsafe_allow_html=True)

# PREMIUM DARK UI CSS
st.markdown("""
<style>

/* ===== BACKGROUND ===== */
.stApp {
    background: radial-gradient(circle at top, #0f172a, #020617);
    color: #e5e7eb;
}

/* ===== FULL WIDTH ===== */
.block-container {
    max-width: 100% !important;
    padding-left: 3rem;
    padding-right: 3rem;
}

/* ===== TITLE ===== */
h1, h1 * {
    font-size: 5rem !important;
    font-weight: 800 !important;
    text-align: center !important;
    margin-top: -1.5rem !important;
    display: block !important;
    padding-bottom: 5px !important;
    background-image: linear-gradient(90deg, #5227FF, #FF9FFC, #B19EEF, #5227FF) !important;
    background-size: 200% auto !important;
    color: transparent !important;
    -webkit-background-clip: text !important;
    -webkit-text-fill-color: transparent !important;
    animation: gradientFlow 4s linear infinite;
}

@keyframes gradientFlow {
    to {
        background-position: 200% center;
    }
}

/* ===== SUBTITLE ===== */
.subtitle {
    text-align: center;
    color: #9ca3af;
    margin-bottom: 25px;
    font-size: 18px;
}

/* ===== INPUT BOX ===== */
div[data-baseweb="textarea"] {
    background-color: #020617 !important;
    border-radius: 12px !important;
    border: 1px solid #1e293b !important;
    box-shadow: inset 0 2px 4px rgba(0,0,0,0.5) !important;
    padding: 5px !important;
    transition: all 0.3s ease-in-out !important;
}

div[data-baseweb="textarea"]:focus-within {
    border-color: #22c55e !important;
    box-shadow: 0 0 15px rgba(34, 197, 94, 0.4) !important;
    outline: none !important;
}

div[data-baseweb="textarea"] * {
    border: none !important;
    box-shadow: none !important;
    outline: none !important;
}

div[data-baseweb="textarea"] textarea {
    background-color: #020617 !important;
    color: #e5e7eb !important;
    font-family: 'Courier New', monospace !important;
    padding: 10px !important;
}

/* ===== BUTTON ===== */
.stButton>button {
    background: linear-gradient(90deg, #01c1ba, #06d64d);
    color: white;
    border-radius: 12px;
    height: 3em;
    width: 100%;
    font-size: 16px;
    border: none;
    transition: 0.3s;
}

.stButton>button:hover {
    transform: scale(1.02);
    box-shadow: 0 0 12px rgba(6, 214, 77, 0.5);
}

/* ===== SECTION SPACING ===== */
section {
    margin-bottom: 25px;
}

/* ===== METRIC CARDS ===== */
[data-testid="stMetric"] {
    background-color: #020617;
    padding: 15px;
    border-radius: 12px;
    border: 1px solid #1e293b;
    box-shadow: 0 0 10px rgba(0,0,0,0.3);
}

/* ===== CODE BLOCK ===== */
pre {
    background-color: #020617 !important;
    border-radius: 12px !important;
    border: 1px solid #1e293b;
    box-shadow: inset 0 0 8px rgba(0,0,0,0.5);
}

/* ===== DIVIDER ===== */
hr {
    border: 1px solid #1e293b;
}

/* ===== ALERT COLORS ===== */
.stAlert-success {
    background-color: #022c22;
}

.stAlert-error {
    background-color: #2c0202;
}

.stAlert-warning {
    background-color: #2c1e02;
}

</style>
""", unsafe_allow_html=True)

# HEADER
st.title("AI Code Verification & Repair")
st.markdown('<div class="subtitle">Detect • Fix • Secure AI-generated code</div>', unsafe_allow_html=True)

st.divider()

# SMALL UX IMPROVEMENT
st.info("Paste Python code and click Analyze to detect bugs and vulnerabilities")

# INPUT
st.markdown("""
<div style="display: flex; align-items: center; gap: 12px; margin-bottom: 20px; border-bottom: 1px solid #1e293b; padding-bottom: 15px;">
    <div style="background: linear-gradient(90deg, #3b82f6, #6366f1); padding: 6px 12px; border-radius: 8px; color: white; font-weight: 800; font-family: 'Courier New', monospace; font-size: 16px; box-shadow: 0 0 12px rgba(99,102,241,0.6);">
        &lt;/&gt;
    </div>
    <h3 style="color: #f8fafc; font-weight: 600; margin: 0; font-size: 22px; letter-spacing: 0.5px;">Input Source Code</h3>
</div>
""", unsafe_allow_html=True)

code = st.text_area("hidden_label", placeholder="Paste your Python code here...", height=320, label_visibility="collapsed")

error_placeholder = st.empty()

run = st.button("Analyze Code")

# REPAIR SETTINGS
with st.sidebar:
    st.header("Repair settings")
    use_ai = st.toggle("Use AI repair (Gemini)", value=True,
                       help="Rule-based fixes run first; AI is only called if they fail verification.")
    max_attempts = st.slider("Max AI attempts", 1, 5, 3)
    check_behaviour = st.toggle("Differential behaviour testing", value=True,
                                help="Runs original and patched functions in a sandbox on "
                                     "Hypothesis-generated inputs and compares results.")
    st.header("Triage")
    triage_on = st.toggle("Rank by exploitability", value=True,
                          help="Scores each finding 0-10 from impact, attacker reachability and "
                               "the traced data flow, and explains it with cited CWE/OWASP sources.")
    confirm_on = st.toggle("Confirm exploits in sandbox", value=False,
                           help="Replays attack payloads against each finding. Runs your code "
                                "with dangerous calls replaced by recorders.")
    explain_ai = st.toggle("Word explanations with AI", value=False, disabled=not triage_on,
                           help="Gemini rewrites the explanation using only the retrieved "
                                "sources; answers without valid citations are discarded.")

STATUS_STYLE = {
    "VERIFIED": (st.success, "VERIFIED - patch passed syntax, security and behaviour checks"),
    "PARTIAL": (st.warning, "PARTIAL - safer than the original, but not every check passed"),
    "REJECTED": (st.error, "REJECTED - no candidate passed verification; original code kept"),
}
STAGE_ICON = {"pass": "✅", "fail": "❌", "skipped": "⏭️", "warn": "⚠️"}

# ANALYSIS
if run:
    if not code.strip():
        st.markdown("""<style>
        div[data-baseweb="textarea"] {
            border-color: #ef4444 !important;
            box-shadow: 0 0 15px rgba(239, 68, 68, 0.6) !important;
        }
        </style>""", unsafe_allow_html=True)
        error_placeholder.error("Please paste some code before running the analysis.")
        st.stop()

    with st.spinner("Analyzing, repairing and verifying..."):
        llm = None
        if triage_on and explain_ai:
            from aiverify.repair.ai_repair import gemini_text_llm
            llm = gemini_text_llm()
        data = analyze_code(code, use_ai=use_ai, max_ai_attempts=max_attempts,
                            check_behaviour=check_behaviour, triage=triage_on, explain_llm=llm,
                            confirm_exploits=confirm_on)
        flow_edges = data.get("flow_edges", [])

    if "error" in data:
        st.error(data["error"])
    else:
        st.divider()

        # ISSUES
        st.subheader("Issues Detected")
        if not data["issues"]:
            st.success("No issues found")

        for issue in data["issues"]:
            sev = issue["severity"]
            text = f"[{sev}] {issue['issue']['type']} (line {issue['issue'].get('line', '?')}) -> {issue['issue']['message']}"

            if sev in ("CRITICAL", "HIGH"):
                st.error(text)
            elif sev == "MEDIUM":
                st.warning(text)
            else:
                st.info(text)

            st.write("Fix:", issue["fix"], " | Confidence:", issue.get("confidence", "N/A"), "%")

            exploit = issue.get("exploit")
            if exploit and exploit["status"] == "CONFIRMED":
                st.error(f"Exploit CONFIRMED in sandbox: {exploit['evidence']}")
            elif exploit and exploit["status"] == "CONDITIONAL":
                st.warning(f"Exploit conditional: {exploit['evidence']}")
            elif exploit and exploit["status"] == "NOT_REPRODUCED":
                st.caption(f"Exploit not reproduced: {exploit['evidence']}")
            ex = issue.get("exploitability")
            if ex:
                with st.expander(f"Exploitability {ex['score']}/10 - {ex['label']}"):
                    st.progress(min(1.0, ex["score"] / 10))
                    for why in ex["rationale"]:
                        st.markdown(f"- {why}")
                    if ex.get("attack_path"):
                        st.code(" -> ".join(ex["attack_path"]), language="text")
                    exp = issue["explanation"]
                    st.markdown(f"**Why it matters** ({exp['mode']}): {exp['text']}")
                    for ref in exp["references"]:
                        st.markdown(f"[{ref['n']}] [{ref['source']}]({ref['url']})")

        rep = data["repair"]

        # VERIFIED REPAIR
        st.subheader("Verified Repair")
        show, label = STATUS_STYLE[rep["status"]]
        show(label)
        if rep.get("ai_error") and use_ai:
            st.caption(f"AI repair: {rep['ai_error']}")

        if rep["diff"]:
            tab_diff, tab_code = st.tabs(["Diff", "Fixed code"])
            tab_diff.code(rep["diff"], language="diff")
            tab_code.code(data["fixed_code"], language="python")

        # ATTEMPT TIMELINE
        if rep["attempts"]:
            st.subheader("Repair Attempts")
        for a in rep["attempts"]:
            report = a["report"]
            title = f"Attempt #{a['number']} · {a['source'].upper()}"
            title += f" · {report['status']}" if report else " · no patch"
            if a["number"] == rep["best_attempt"]:
                title += " · ⭐ selected"
            with st.expander(title, expanded=a["number"] == rep["best_attempt"]):
                if a["error"]:
                    st.write(a["error"])
                if a["explanation"]:
                    st.write(f"**Explanation:** {a['explanation']}")
                if report:
                    for s in report["stages"]:
                        st.write(f"{STAGE_ICON.get(s['status'], '')} **{s['name'].title()}** - {s['message']}")
                        for f in s.get("details", {}).get("diverged", []):
                            cx = f.get("counterexample")
                            if cx:
                                st.code(f"{f['function']}{cx['args']}\n  original: {cx['original']}\n  patched:  {cx['patched']}")
                    st.caption(f"{a['seconds']}s")

        # SCORE
        st.subheader("Score Dashboard")

        col1, col2, col3 = st.columns(3)

        col1.metric("Original Score", data["original_score"])
        col2.metric("Fixed Score", data["fixed_score"])
        col3.metric("Improvement", round(data["fixed_score"] - data["original_score"], 2))

        # FLOW GRAPH
        flow_edges = data.get("flow_edges", [])
        if flow_edges:
            st.subheader("Taint Flow Graph")
            st.caption("Red: attacker-controlled sources · Indigo: variables · Amber: dangerous sinks")
            components.html(flow_graph_html(flow_edges, height="380px"), height=400)
