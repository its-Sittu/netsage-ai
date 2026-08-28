"""
NetSage AI — Automated Network Diagnostic Platform
Streamlit NOC Operations Dashboard
"""

import os
import sys
import json
import time
from pathlib import Path
import pandas as pd
import streamlit as st

# Add project root to sys.path
root_dir = Path(__file__).resolve().parent.parent
if str(root_dir) not in sys.path:
    sys.path.insert(0, str(root_dir))

from src.models import Case, DecisionType, SeverityLevel
from src.utils import load_cases, load_system_config, save_system_config
from src.checker import DeterministicChecker
from src.llm_client import LLMClient
from src.engine import DiagnosticEngine
from src.audit import AuditLogger


# -------------------------------------------------------------
# PAGE CONFIG & NOC STYLING
# -------------------------------------------------------------
st.set_page_config(
    page_title="NetSage AI — Automated Network Diagnostic Platform",
    page_icon="🌐",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom NOC Enterprise CSS
st.markdown("""
<style>
    @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:ital,wght@0,400;0,600;0,700;1,400&family=Outfit:wght@400;500;600;700;800&display=swap');
    
    html, body, [class*="css"] {
        font-family: 'Outfit', -apple-system, BlinkMacSystemFont, sans-serif;
    }
    
    code, pre, .stCode, [data-testid="stCodeBlock"] {
        font-family: 'JetBrains Mono', monospace !important;
    }

    /* Enterprise NOC Header */
    .noc-header-card {
        background: linear-gradient(135deg, #090e1a 0%, #131d31 60%, #1a2844 100%);
        padding: 22px 28px;
        border-radius: 14px;
        border: 1px solid rgba(56, 189, 248, 0.2);
        box-shadow: 0 10px 30px rgba(0, 0, 0, 0.4), inset 0 1px 0 rgba(255, 255, 255, 0.1);
        margin-bottom: 22px;
        display: flex;
        align-items: center;
        justify-content: space-between;
    }
    .noc-title-area {
        display: flex;
        flex-direction: column;
    }
    .noc-brand {
        display: flex;
        align-items: center;
        gap: 12px;
    }
    .noc-brand-icon {
        font-size: 2rem;
        background: rgba(56, 189, 248, 0.15);
        padding: 8px 12px;
        border-radius: 10px;
        border: 1px solid rgba(56, 189, 248, 0.3);
    }
    .noc-title {
        font-size: 1.75rem;
        font-weight: 800;
        letter-spacing: -0.02em;
        background: linear-gradient(135deg, #ffffff 30%, #38bdf8 100%);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        margin: 0;
    }
    .noc-subtitle {
        font-size: 0.9rem;
        color: #94a3b8;
        margin-top: 4px;
        font-weight: 500;
    }

    /* Telemetry Ribbon Metrics */
    .telemetry-card {
        background: rgba(15, 23, 42, 0.85);
        padding: 14px 18px;
        border-radius: 10px;
        border: 1px solid rgba(51, 65, 85, 0.7);
        text-align: center;
        box-shadow: 0 4px 12px rgba(0, 0, 0, 0.25);
        transition: transform 0.15s ease, border-color 0.15s ease;
    }
    .telemetry-card:hover {
        border-color: rgba(56, 189, 248, 0.4);
        transform: translateY(-2px);
    }
    .telemetry-val {
        font-size: 1.7rem;
        font-weight: 700;
        color: #38bdf8;
        font-family: 'JetBrains Mono', monospace;
    }
    .telemetry-label {
        font-size: 0.75rem;
        color: #94a3b8;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        font-weight: 600;
        margin-top: 2px;
    }

    /* Status Badges */
    .badge-critical {
        background: rgba(239, 68, 68, 0.2);
        color: #fca5a5;
        border: 1px solid #ef4444;
        padding: 3px 10px;
        border-radius: 6px;
        font-size: 0.75rem;
        font-weight: 700;
        letter-spacing: 0.05em;
    }
    .badge-high {
        background: rgba(249, 115, 22, 0.2);
        color: #fdba74;
        border: 1px solid #f97316;
        padding: 3px 10px;
        border-radius: 6px;
        font-size: 0.75rem;
        font-weight: 700;
        letter-spacing: 0.05em;
    }
    .badge-medium {
        background: rgba(234, 179, 8, 0.2);
        color: #fde047;
        border: 1px solid #eab308;
        padding: 3px 10px;
        border-radius: 6px;
        font-size: 0.75rem;
        font-weight: 700;
        letter-spacing: 0.05em;
    }
    .badge-low {
        background: rgba(34, 197, 94, 0.2);
        color: #86efac;
        border: 1px solid #22c55e;
        padding: 3px 10px;
        border-radius: 6px;
        font-size: 0.75rem;
        font-weight: 700;
        letter-spacing: 0.05em;
    }
    .badge-osi {
        background: rgba(99, 102, 241, 0.2);
        color: #c7d2fe;
        border: 1px solid #6366f1;
        padding: 4px 12px;
        border-radius: 6px;
        font-size: 0.85rem;
        font-weight: 700;
        display: inline-block;
    }
    .badge-rule-match {
        background: rgba(16, 185, 129, 0.15);
        color: #6ee7b7;
        border: 1px solid #10b981;
        padding: 5px 12px;
        border-radius: 6px;
        font-size: 0.82rem;
        font-weight: 700;
        display: inline-flex;
        align-items: center;
        gap: 6px;
    }
    .badge-llm-match {
        background: rgba(139, 92, 246, 0.15);
        color: #c4b5fd;
        border: 1px solid #8b5cf6;
        padding: 5px 12px;
        border-radius: 6px;
        font-size: 0.82rem;
        font-weight: 700;
        display: inline-flex;
        align-items: center;
        gap: 6px;
    }

    /* Diagnosis Result Card */
    .diag-card {
        background: #0f172a;
        border: 1px solid #1e293b;
        border-left: 5px solid #38bdf8;
        border-radius: 10px;
        padding: 20px;
        margin-bottom: 20px;
        box-shadow: 0 4px 20px rgba(0, 0, 0, 0.3);
    }
    .diag-title {
        font-size: 0.8rem;
        color: #94a3b8;
        text-transform: uppercase;
        font-weight: 700;
        letter-spacing: 0.08em;
    }
    .diag-root-cause {
        font-size: 1.25rem;
        font-weight: 700;
        color: #f8fafc;
        margin-top: 6px;
        line-height: 1.4;
    }
    .evidence-box {
        background: #020617;
        border: 1px solid #1e293b;
        border-radius: 8px;
        padding: 12px 16px;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.88rem;
        color: #38bdf8;
        margin-top: 8px;
    }
</style>
""", unsafe_allow_html=True)


# -------------------------------------------------------------
# INITIALIZE SERVICES & SESSION STATE
# -------------------------------------------------------------
@st.cache_resource
def get_services():
    checker = DeterministicChecker()
    llm = LLMClient()
    engine = DiagnosticEngine(checker=checker, llm_client=llm)
    audit = AuditLogger()
    return checker, llm, engine, audit

checker_service, llm_service, engine_service, audit_service = get_services()

if "selected_case_id" not in st.session_state:
    st.session_state.selected_case_id = "NET-001"

if "current_report" not in st.session_state:
    st.session_state.current_report = None

if "remediation_state" not in st.session_state:
    st.session_state.remediation_state = None  # (status, message)

if "edited_commands" not in st.session_state:
    st.session_state.edited_commands = ""

if "show_editor" not in st.session_state:
    st.session_state.show_editor = False


# -------------------------------------------------------------
# DATA LOADING
# -------------------------------------------------------------
try:
    all_cases = load_cases()
    cases_dict = {c.case_id: c for c in all_cases}
except Exception as e:
    st.error(f"Failed to load dataset data/cases.csv: {e}")
    st.stop()

system_config = load_system_config()
audit_metrics = audit_service.calculate_metrics()


# -------------------------------------------------------------
# TOP HEADER & TELEMETRY RIBBON
# -------------------------------------------------------------
st.markdown("""
<div class="noc-header-card">
    <div class="noc-brand">
        <div class="noc-brand-icon">🌐</div>
        <div class="noc-title-area">
            <div class="noc-title">NetSage AI — Automated Network Diagnostic Platform</div>
            <div class="noc-subtitle">Enterprise Cisco IOS / Packet Tracer NOC Console | Deterministic Rule Engine + LLM Reasoning + Mandatory HITL Gate</div>
        </div>
    </div>
</div>
""", unsafe_allow_html=True)

# Telemetry KPI Ribbon
m1, m2, m3, m4, m5 = st.columns(5)
with m1:
    st.markdown(f"""
    <div class="telemetry-card">
        <div class="telemetry-val">{len(all_cases)}</div>
        <div class="telemetry-label">Lab Test Cases</div>
    </div>
    """, unsafe_allow_html=True)

with m2:
    st.markdown(f"""
    <div class="telemetry-card">
        <div class="telemetry-val">{audit_metrics['total_diagnoses']}</div>
        <div class="telemetry-label">Total Diagnoses</div>
    </div>
    """, unsafe_allow_html=True)

with m3:
    st.markdown(f"""
    <div class="telemetry-card">
        <div class="telemetry-val">{audit_metrics['agreement_rate']:.0f}%</div>
        <div class="telemetry-label">Rule / AI Agreement</div>
    </div>
    """, unsafe_allow_html=True)

with m4:
    st.markdown(f"""
    <div class="telemetry-card">
        <div class="telemetry-val">{audit_metrics['human_overrides']}</div>
        <div class="telemetry-label">Operator Overrides</div>
    </div>
    """, unsafe_allow_html=True)

with m5:
    st.markdown(f"""
    <div class="telemetry-card">
        <div class="telemetry-val">{audit_metrics['approved_count']}</div>
        <div class="telemetry-label">Approved Deployments</div>
    </div>
    """, unsafe_allow_html=True)

st.write("")


# -------------------------------------------------------------
# SIDEBAR CONTROLS
# -------------------------------------------------------------
with st.sidebar:
    st.markdown("### 🎯 Case Navigation")
    
    case_ids = list(cases_dict.keys())
    selected_id = st.selectbox(
        "Select Network Case:",
        options=case_ids,
        index=case_ids.index(st.session_state.selected_case_id) if st.session_state.selected_case_id in case_ids else 0,
        help="Select a Cisco Packet Tracer failure scenario"
    )
    st.session_state.selected_case_id = selected_id
    current_case = cases_dict[selected_id]

    # Metadata badges
    sev_badge_class = f"badge-{current_case.severity.value.lower()}"
    st.markdown(f"""
    <div style="background:#0f172a; padding:12px; border-radius:8px; border:1px solid #1e293b; margin: 10px 0;">
        <div><b>Severity:</b> <span class="{sev_badge_class}">{current_case.severity.value}</span></div>
        <div style="margin-top:6px;"><b>Protocol / Concept:</b> <code>{current_case.concept_tag}</code></div>
    </div>
    """, unsafe_allow_html=True)

    st.divider()

    # Primary Action Buttons
    col_b1, col_b2 = st.columns(2)
    with col_b1:
        run_clicked = st.button("🚀 Run Diagnosis", type="primary", use_container_width=True)
    with col_b2:
        if st.button("🔄 Clear / Reset", use_container_width=True):
            st.session_state.current_report = None
            st.session_state.remediation_state = None
            st.session_state.show_editor = False
            st.rerun()

    # Custom CLI input toggle
    st.divider()
    use_custom_cli = st.checkbox("✏️ Modify / Paste Custom CLI", value=False)
    custom_cli_text = None
    if use_custom_cli:
        custom_cli_text = st.text_area("Custom Cisco `show` Output:", value=current_case.show_outputs, height=180)

    st.divider()
    st.markdown("### 🛡️ Enterprise Guardrails")
    st.caption("🔒 **Zero Auto-Execution**: Live device execution blocked.")
    st.caption("👤 **Mandatory HITL Gate**: Operator must approve every CLI command.")
    st.caption("⚡ **Deterministic-First**: Fast regex pattern matching prior to LLM.")
    st.caption("📜 **Full Auditability**: Every decision synced to markdown & JSON.")


# -------------------------------------------------------------
# RUN DIAGNOSIS TRIGGER
# -------------------------------------------------------------
if run_clicked:
    with st.spinner("Analyzing Cisco CLI telemetry with Deterministic Engine & AI Reasoner..."):
        report = engine_service.run_case_diagnosis(
            case=current_case,
            custom_show_output=custom_cli_text if use_custom_cli else None
        )
        st.session_state.current_report = report
        st.session_state.remediation_state = None
        st.session_state.show_editor = False
        st.session_state.edited_commands = "\n".join(report.llm_diagnostic.fix_steps)
        st.toast(f"Diagnostic completed for {current_case.case_id}!", icon="✅")


# -------------------------------------------------------------
# MAIN INTERFACE TABS
# -------------------------------------------------------------
tab_ops, tab_rules, tab_ai, tab_audit, tab_arch, tab_config = st.tabs([
    "⚡ 1. NOC Operations Console",
    "🔍 2. Rule Checker Details",
    "🧠 3. AI Reasoning Deep-Dive",
    "📊 4. Compliance Audit Ledger",
    "📐 5. System Architecture",
    "⚙️ 6. System Config"
])


# -------------------------------------------------------------
# TAB 1: NOC OPERATIONS CONSOLE (PRIMARY UNIFIED DASHBOARD)
# -------------------------------------------------------------
with tab_ops:
    col_left, col_right = st.columns([1, 1], gap="large")

    # LEFT COLUMN: CASE TELEMETRY & RAW CLI
    with col_left:
        st.markdown(f"### 📋 Case Telemetry: `{current_case.case_id}`")
        
        st.info(f"**Observed Symptom:**\n\n{current_case.symptom}")
        st.warning(f"**Topology Context:**\n\n{current_case.topology_note}")

        st.markdown("#### Cisco IOS Telemetry (`show` command output)")
        active_output = custom_cli_text if (use_custom_cli and custom_cli_text) else current_case.show_outputs
        st.code(active_output, language="text")

        with st.expander("🔐 Ground Truth Reference (Instructor / Lab Key)"):
            st.write(f"**Expected Underlying Fault:** {current_case.expected_fault}")

    # RIGHT COLUMN: DIAGNOSTIC REPORT & HITL DECISION GATE
    with col_right:
        st.markdown("### 🔬 Diagnostic Report & Remediation Gate")

        if st.session_state.current_report is None:
            st.markdown("""
            <div style="background:#0f172a; padding:40px 24px; border-radius:12px; border:2px dashed #334155; text-align:center; margin-top:20px;">
                <div style="font-size:2.5rem; margin-bottom:10px;">🚀</div>
                <div style="font-size:1.15rem; font-weight:700; color:#f8fafc;">Diagnostic Engine Ready</div>
                <div style="color:#94a3b8; font-size:0.9rem; margin-top:6px;">
                    Select a case from the sidebar and click <b>Run Diagnosis</b> to execute deterministic validation and semantic reasoning.
                </div>
            </div>
            """, unsafe_allow_html=True)
        else:
            report = st.session_state.current_report
            llm_diag = report.llm_diagnostic
            det_res = report.deterministic_result

            # Status Header Badges
            col_b1, col_b2 = st.columns([1, 1])
            with col_b1:
                if det_res.has_errors:
                    st.markdown('<span class="badge-rule-match">⚡ Rule Match: DETECTED</span>', unsafe_allow_html=True)
                else:
                    st.markdown('<span class="badge-llm-match">🧠 Inference: CLEAN RULES</span>', unsafe_allow_html=True)
            with col_b2:
                st.markdown(f'<span class="badge-osi">{llm_diag.osi_layer}</span>', unsafe_allow_html=True)

            st.write("")

            # Main Root Cause Card
            st.markdown(f"""
            <div class="diag-card">
                <div class="diag-title">Root Cause Analysis</div>
                <div class="diag-root-cause">{llm_diag.root_cause}</div>
            </div>
            """, unsafe_allow_html=True)

            # Confidence and Verification
            col_c1, col_c2 = st.columns([1, 1])
            with col_c1:
                conf_pct = int(llm_diag.confidence * 100)
                st.markdown(f"**Confidence Score:** `{conf_pct}%`")
                st.progress(llm_diag.confidence)
            with col_c2:
                st.markdown("**Next Verification Command:**")
                st.code(llm_diag.next_command, language="bash")

            # Evidence Callout
            st.markdown("#### 🔍 Extracted Evidence Line(s)")
            if llm_diag.evidence:
                for ev in llm_diag.evidence:
                    st.markdown(f"<div class='evidence-box'>➜ {ev}</div>", unsafe_allow_html=True)
            else:
                st.caption("No specific evidence extracted.")

            st.divider()

            # HITL Remediation Gate Header
            st.markdown("### 🛡️ Operator Decision Gate")
            st.caption("Mandatory review required before simulated deployment to Cisco infrastructure.")

            # Display any active remediation notification
            if st.session_state.remediation_state:
                res_type, res_msg = st.session_state.remediation_state
                if res_type == "APPROVED":
                    st.success(f"✅ **Deployment Approved:** {res_msg}")
                elif res_type == "HUMAN_MODIFIED":
                    st.info(f"✏️ **Modified Fix Deployed:** {res_msg}")
                elif res_type == "REJECTED":
                    st.error(f"❌ **Diagnosis Rejected / Flagged:** {res_msg}")

            # Proposed CLI commands display
            st.markdown("#### Proposed Cisco IOS Remediation Commands:")
            if not st.session_state.show_editor:
                st.code("\n".join(llm_diag.fix_steps), language="bash")
            else:
                st.markdown("**✏️ Inline Command Editor:**")
                edited_text = st.text_area(
                    "Edit CLI commands before approval:",
                    value=st.session_state.edited_commands,
                    height=130,
                    key="inline_cmd_editor"
                )
                st.session_state.edited_commands = edited_text

            # 3-BUTTON OPERATOR GATE
            col_act1, col_act2, col_act3 = st.columns(3)
            
            with col_act1:
                if st.button("✅ Approve & Deploy", type="primary", use_container_width=True):
                    cmds = [c.strip() for c in st.session_state.edited_commands.splitlines() if c.strip()] if st.session_state.show_editor else llm_diag.fix_steps
                    decision_type = DecisionType.HUMAN_MODIFIED if st.session_state.show_editor else DecisionType.APPROVED
                    
                    audit_entry = audit_service.record_decision(
                        report=report,
                        decision=decision_type,
                        modified_commands=cmds if decision_type == DecisionType.HUMAN_MODIFIED else None,
                        operator="NOC_Engineer_1"
                    )
                    st.session_state.remediation_state = (
                        "APPROVED" if decision_type == DecisionType.APPROVED else "HUMAN_MODIFIED",
                        f"Case {report.case_id} recorded in audit ledger at {audit_entry.timestamp}."
                    )
                    st.rerun()

            with col_act2:
                if not st.session_state.show_editor:
                    if st.button("✏️ Edit Commands", use_container_width=True):
                        st.session_state.show_editor = True
                        st.rerun()
                else:
                    if st.button("↩️ Reset Editor", use_container_width=True):
                        st.session_state.show_editor = False
                        st.session_state.edited_commands = "\n".join(llm_diag.fix_steps)
                        st.rerun()

            with col_act3:
                with st.popover("❌ Reject Diagnosis"):
                    st.markdown("**Flag False Positive**")
                    rej_reason = st.text_input("Rejection Reason:", placeholder="e.g. False positive rule match")
                    if st.button("Confirm Rejection", type="secondary", use_container_width=True):
                        audit_entry = audit_service.record_decision(
                            report=report,
                            decision=DecisionType.REJECTED,
                            rejection_reason=rej_reason or "Operator manual rejection",
                            operator="NOC_Engineer_1"
                        )
                        st.session_state.remediation_state = (
                            "REJECTED",
                            f"Case {report.case_id} marked as false positive: {rej_reason or 'No reason provided'}."
                        )
                        st.rerun()

            # Simulated Cisco IOS Terminal Session Output
            if st.session_state.remediation_state and st.session_state.remediation_state[0] in ("APPROVED", "HUMAN_MODIFIED"):
                st.markdown("#### 💻 Cisco IOS Terminal Session (Simulated Output)")
                active_cmds = [c.strip() for c in st.session_state.edited_commands.splitlines() if c.strip()] if st.session_state.show_editor else llm_diag.fix_steps
                sim_lines = [
                    "Connecting to Cisco Catalyst / ISR device console via SSH...",
                    "Authentication verified (User: NOC_Engineer_1, Privilege: 15).",
                    "Entering global configuration mode...",
                    ""
                ]
                for c in active_cmds:
                    if c:
                        sim_lines.append(f"Router(config)# {c}")
                sim_lines.extend([
                    "",
                    "% SYS-5-CONFIG_I: Configured from console by NOC_Engineer_1 on vty0",
                    "Applying interface state verification...",
                    "Status: REMEDIATION APPLIED TO RUNNING-CONFIG.",
                    "Diagnostic Status: RESOLVED."
                ])
                st.code("\n".join(sim_lines), language="text")


# -------------------------------------------------------------
# TAB 2: DETERMINISTIC RULE CHECKER DETAILS
# -------------------------------------------------------------
with tab_rules:
    st.subheader("🔍 Deterministic Rule Engine Analysis")
    st.caption("Scans Cisco CLI text using 20+ specialized high-precision regular expressions.")

    if st.session_state.current_report is None:
        st.info("👈 Run a diagnosis from the sidebar to view deterministic rule evaluation.")
    else:
        det_result = st.session_state.current_report.deterministic_result
        if det_result.status == "ERRORS_DETECTED":
            st.error(f"⚠️ **STATUS: ERRORS_DETECTED** — {len(det_result.matches)} rule(s) triggered")
        else:
            st.success(f"✅ **STATUS: {det_result.status}** — No deterministic rule violations found.")

        st.write(det_result.summary)

        if det_result.matches:
            for idx, match in enumerate(det_result.matches, 1):
                with st.container():
                    st.markdown(f"#### Rule #{idx}: `{match.rule}`")
                    c1, c2 = st.columns([1, 2])
                    with c1:
                        st.markdown(f"**Severity:** `{match.severity.value}`")
                        st.markdown(f"**Matched Pattern:** `{match.matched_pattern}`")
                    with c2:
                        st.markdown(f"**Evidence:**\n> `{match.evidence}`")
                        if match.description:
                            st.markdown(f"**Description:** {match.description}")
                    if match.suggested_commands:
                        with st.expander("Suggested Deterministic Remediation"):
                            st.code("\n".join(match.suggested_commands), language="bash")
                    st.divider()


# -------------------------------------------------------------
# TAB 3: AI REASONING DEEP-DIVE
# -------------------------------------------------------------
with tab_ai:
    st.subheader("🧠 Semantic AI Reasoning & Schema Validation")
    
    if st.session_state.current_report is None:
        st.info("👈 Run a diagnosis from the sidebar to inspect AI diagnostic schema and reasoning.")
    else:
        rep = st.session_state.current_report
        llm = rep.llm_diagnostic

        col_ai1, col_ai2 = st.columns([2, 1])
        with col_ai1:
            st.markdown("#### Structured Diagnostic JSON Object")
            raw_diag_dict = {
                "root_cause": llm.root_cause,
                "osi_layer": llm.osi_layer,
                "confidence": llm.confidence,
                "evidence": llm.evidence,
                "next_command": llm.next_command,
                "fix_steps": llm.fix_steps
            }
            st.json(raw_diag_dict)

        with col_ai2:
            st.markdown("#### Diagnostic Attribution")
            st.markdown(f"**Inference Source:** `{rep.source}`")
            st.markdown(f"**Rule/AI Agreement:** `{'✅ Aligned' if rep.agreement else '⚠️ Discrepancy'}`")
            st.markdown(f"**Confidence:** `{int(llm.confidence * 100)}%`")
            st.markdown(f"**OSI Classification:** `{llm.osi_layer}`")


# -------------------------------------------------------------
# TAB 4: COMPLIANCE AUDIT LEDGER
# -------------------------------------------------------------
with tab_audit:
    st.subheader("📊 Compliance Audit Ledger & Model Governance")
    st.caption("Immutable record of operator approvals, modifications, and rejections.")

    entries = audit_service.load_entries()
    if not entries:
        st.info("No audit logs recorded yet. Execute and approve/edit/reject a case to generate ledger records.")
    else:
        col_flt1, col_flt2 = st.columns([3, 1])
        with col_flt1:
            selected_decisions = st.multiselect(
                "Filter by Decision Type:",
                options=["APPROVED", "HUMAN_MODIFIED", "REJECTED"],
                default=["APPROVED", "HUMAN_MODIFIED", "REJECTED"]
            )
        with col_flt2:
            st.metric("Total Ledger Entries", len(entries))

        filtered = [e for e in entries if e.decision.value in selected_decisions]

        if filtered:
            table_records = []
            for e in reversed(filtered):
                table_records.append({
                    "Timestamp (UTC)": e.timestamp,
                    "Case ID": e.case_id,
                    "Decision": e.decision.value,
                    "Confidence": f"{int(e.confidence * 100)}%",
                    "OSI Layer": e.osi_layer,
                    "Root Cause": e.root_cause[:70] + "..." if len(e.root_cause) > 70 else e.root_cause,
                    "Rules Triggered": ", ".join(e.triggered_rules) if e.triggered_rules else "None",
                    "Operator": e.operator
                })
            df_display = pd.DataFrame(table_records)
            st.dataframe(df_display, use_container_width=True)

            # Export JSON
            json_export = json.dumps([e.model_dump() for e in entries], indent=2)
            st.download_button(
                label="📥 Export Full Audit Log (JSON)",
                data=json_export,
                file_name="netsage_audit_ledger.json",
                mime="application/json"
            )


# -------------------------------------------------------------
# TAB 5: SYSTEM ARCHITECTURE
# -------------------------------------------------------------
with tab_arch:
    st.subheader("📐 System Architecture & Flowchart")
    st.caption("4-tier hybrid architecture combining deterministic rule verification with LLM reasoning and HITL safety.")

    st.markdown("""
    ```mermaid
    flowchart TD
        A[Start: Operator Opens NetSage AI Dashboard] --> B[Load Dataset cases.csv]
        B --> C[Select Case ID e.g., NET-001]
        C --> D[Display Symptom, Topology Note & Show Outputs]
        D --> E[Run Deterministic Rule Checker checker.py]
        E --> F{Errors / Anomalies Detected?}
        F -->|Yes| G[Flag Errors e.g., Sub-interface down]
        F -->|No| H[Pass to Prompt Engine for LLM Inference]
        G --> I[Format Structured JSON Diagnostic Output]
        H --> I
        I --> J[Display Diagnosis & Remediation CLI Commands on UI]
        J --> K{Operator Decision Gate}
        K -->|Approve & Deploy| L[Log Deployment Approval]
        K -->|Edit Commands| M[Allow Operator CLI Override]
        K -->|Reject| N[Flag False Positive in Audit Log]
        L --> O[End: Action Recorded in System Log]
        M --> O
        N --> O
    ```
    """)

    st.markdown("""
    ### 4-Tier Architectural Breakdown
    1. **Data Tier**: `cases.csv` (30 Packet Tracer scenarios), `system_config.json`, `diagnose_prompt.md`.
    2. **Diagnostic Core**: `checker.py` (deterministic regex rules) + `llm_client.py` (semantic reasoning) + `engine.py` (JSON validation).
    3. **Human-in-the-Loop Gate**: Streamlit NOC Dashboard enforcing operator review before any action.
    4. **Audit & Governance**: `audit_log.json` and `docs/model_audit_log.md` recording all operator actions and running KPIs.
    """)


# -------------------------------------------------------------
# TAB 6: SYSTEM CONFIGURATION
# -------------------------------------------------------------
with tab_config:
    st.subheader("⚙️ Runtime Configuration & Connectivity")
    
    col_c1, col_c2 = st.columns(2)
    with col_c1:
        st.markdown("#### Operational Safety Toggles")
        c_thresh = st.slider("Confidence Threshold:", 0.50, 0.99, float(system_config.confidence_threshold), 0.05)
        llm_on = st.toggle("Enable LLM Reasoning Engine", value=system_config.llm_enabled)
        hitl_on = st.toggle("Require Human Approval (Mandatory)", value=system_config.require_human_approval, disabled=True)
        exec_on = st.toggle("Allow Direct Command Execution", value=system_config.allow_command_execution, disabled=True, help="Strictly disabled for network safety")
        timeout = st.number_input("API Timeout (seconds):", min_value=5, max_value=60, value=system_config.api_timeout_seconds)

        if st.button("💾 Save System Configuration"):
            system_config.confidence_threshold = c_thresh
            system_config.llm_enabled = llm_on
            system_config.api_timeout_seconds = timeout
            save_system_config(system_config)
            st.success("System configuration saved successfully!")
            time.sleep(0.5)
            st.rerun()

    with col_c2:
        st.markdown("#### LLM Endpoint Diagnostics")
        st.markdown(f"**Configured Model:** `{llm_service.model}`")
        st.markdown(f"**Base URL:** `{llm_service.base_url}`")
        
        has_key = bool(os.getenv("LLM_API_KEY"))
        st.markdown(f"**API Key Status:** {'🔑 Active in .env' if has_key else '⚠️ Unset (Offline Deterministic Fallback Active)'}")

        if st.button("🧪 Test LLM Connection"):
            with st.spinner("Pinging LLM endpoint..."):
                ok, msg = llm_service.test_connection()
                if ok:
                    st.success(f"Connection Successful: {msg}")
                else:
                    st.error(f"Connection Failed: {msg}")
