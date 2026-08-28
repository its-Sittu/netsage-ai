# NetSage AI — Automated Network Diagnostic Platform

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Streamlit](https://img.shields.io/badge/frontend-Streamlit-FF4B4B.svg)](https://streamlit.io/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

> **AI-Assisted, Deterministic-Validated Network Diagnostic Platform for Cisco IOS and Cisco Packet Tracer Environments.**

---

## 1. Problem Statement
Troubleshooting enterprise campus networks and Cisco Packet Tracer labs is often time-consuming, prone to human oversight, and susceptible to configuration mistakes. While Large Language Models (LLMs) offer intuitive natural language diagnostic reasoning, they cannot be trusted blindly with live network infrastructure due to hallucinations, unpredictable syntax errors, or unverified command generation.

## 2. Solution
**NetSage AI** delivers a dual-engine architecture:
1. **Deterministic Rule Engine**: Instantly inspects Cisco `show` outputs using regular expressions and semantic rules to detect interface states, VLAN mismatches, ACL drops, routing misconfigurations, and NAT errors.
2. **LLM Diagnostic Reasoner**: Synthesizes verified evidence into structured JSON detailing root cause, OSI layer, diagnostic confidence, next verification commands, and proposed Cisco CLI remediation.
3. **Human-in-the-Loop (HITL) Gate**: Mandates operator review (Approve / Edit / Reject) prior to simulated deployment.
4. **Auditability & Metrics**: Persists all operator decisions, agreement rates, and modified commands to machine-readable and markdown ledgers.

---

## 3. Key Features
- 🚀 **Dual-Engine Fusion**: Fast deterministic regex checking backed by LLM reasoning.
- 🛡️ **Zero-Trust Safety**: Live configuration execution is disabled by default (`allow_command_execution: false`).
- 📋 **30+ Realistic Test Cases**: Comprehensive dataset spanning OSI Layers 1 through 7 (VLANs, Trunks, OSPF, EIGRP, RIP, ACLs, NAT, DHCP, DNS, Port Security, HSRP, EtherChannel).
- 🧩 **Strict JSON Validation**: Automatic schema enforcement and JSON extraction with Pydantic.
- ⚡ **Offline Resiliency**: Operates seamlessly in deterministic fallback mode even without an LLM API key.
- 📊 **NOC Operations Dashboard**: Streamlit interface with real-time KPI ribbon, live Cisco CLI editor, interactive command modification, and compliance export.

---

## 4. Architecture

```
DATA TIER (cases.csv, system_config.json, diagnose_prompt.md)
  │
  ▼
DIAGNOSTIC CORE (checker.py, engine.py, llm_client.py)
  │
  ▼
HUMAN-IN-THE-LOOP GATE (Streamlit App — Approve / Edit / Reject)
  │
  ▼
AUDIT & GOVERNANCE (audit_log.json, model_audit_log.md)
```

See [docs/architecture.md](docs/architecture.md) and [docs/flowchart.md](docs/flowchart.md) for full architecture specifications and Mermaid diagrams.

---

## 5. Tech Stack
- **Backend / Core**: Python 3.10+, Pandas, Pydantic, Regular Expressions, HTTPX
- **Frontend**: Streamlit (NOC-grade dark/light theme)
- **AI Integration**: Configurable OpenAI-compatible client (OpenAI, Gemini, Ollama, Groq)
- **Documentation**: Markdown, Mermaid.js
- **Testing**: Pytest

---

## 6. Project Structure

```
netsage-ai/
│
├── data/
│   ├── cases.csv                  # 30 realistic Cisco Packet Tracer scenarios
│   ├── system_config.json         # Runtime configuration & safety flags
│   └── audit_log.json             # Machine-readable audit ledger
│
├── prompts/
│   └── diagnose_prompt.md         # CCIE-level diagnostic prompt template
│
├── src/
│   ├── __init__.py
│   ├── app.py                     # Streamlit NOC Dashboard
│   ├── checker.py                 # Deterministic regex rule engine
│   ├── engine.py                  # Orchestration & JSON validation engine
│   ├── llm_client.py              # LLM client with offline fallback
│   ├── models.py                  # Pydantic data schemas
│   ├── audit.py                   # Compliance logging & metrics calculator
│   └── utils.py                   # File & JSON parsing utilities
│
├── docs/
│   ├── model_audit_log.md         # Markdown audit trail & KPI summary
│   ├── architecture.md            # System architecture document
│   └── flowchart.md               # End-to-end process flowchart
│
├── tests/
│   ├── test_checker.py            # Unit tests for deterministic rules
│   ├── test_engine.py             # Unit tests for engine & JSON parsing
│   └── test_data.py               # Data validation tests for cases.csv
│
├── .env.example
├── .gitignore
├── requirements.txt
├── README.md
└── run.py                         # Single-command launcher
```

---

## 7. Installation

### 1. Clone or navigate to the repository
```bash
cd netsage-ai
```

### 2. Create and activate a virtual environment
**Windows (PowerShell):**
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

**Linux / macOS:**
```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install dependencies
```bash
pip install -r requirements.txt
```

---

## 8. Environment Variables
Copy `.env.example` to `.env`:
```bash
cp .env.example .env
```

Configure your LLM credentials (optional; deterministic mode works offline without keys):
```env
LLM_API_KEY=your_api_key_here
LLM_MODEL=gpt-4o-mini
LLM_BASE_URL=https://api.openai.com/v1
```

---

## 9. Running the Application

Launch using the entrypoint script:
```bash
python run.py
```
Or directly with Streamlit:
```bash
streamlit run src/app.py
```
Open your browser at `http://localhost:8501`.

---

## 10. Demo Workflow (Case NET-001)

1. Open the NetSage AI dashboard.
2. In the sidebar, select **`NET-001`** (*"PC1 cannot reach Server1 in VLAN 30"*).
3. Review the Cisco CLI `show` output showing `GigabitEthernet0/0.30 is administratively down`.
4. Click **🚀 Run Diagnosis**.
5. Inspect findings across tabs:
   - **🔍 2. Rule Checker**: Flags `INTERFACE_ADMIN_DOWN` with High severity.
   - **🧠 3. AI Diagnosis**: Explains root cause (*Subinterface is shutdown*), identifies **Layer 2 - Data Link**, assigns ~95% confidence, and provides next command `show interfaces GigabitEthernet0/0.30`.
   - **🛡️ 4. Remediation Gate**: Review proposed commands (`configure terminal`, `interface GigabitEthernet0/0.30`, `no shutdown`).
6. Click **✅ Approve & Deploy Fix** (or edit commands before deploying).
7. Observe the simulated Cisco IOS terminal session and check **📊 5. Compliance & Audit** to see updated KPIs and ledger entries.

---

## 11. Safety Architecture
- **No Unsupervised CLI Execution**: Network commands are NEVER dispatched directly to live hardware without operator sign-off.
- **Editable Remediation**: Operators can modify proposed syntax before deployment; modifications are explicitly marked as `HUMAN_MODIFIED` in audit logs.
- **Deterministic Cross-Validation**: LLM reasoning is validated against regex rule findings to compute an agreement index.

---

## 12. Automated Testing

Run the test suite with `pytest`:
```bash
pytest -v
```

Tests cover:
- Data integrity across all 30 cases (`test_data.py`)
- Regex pattern matching for administrative shutdown, VLAN mismatches, ACL drops, NAT issues, OSPF timers (`test_checker.py`)
- Strict JSON parsing, Pydantic schema validation, and fallback mechanisms (`test_engine.py`)

---

## 13. Future Scope
- Integration with live Cisco pyATS / Netmiko / RESTCONF connectors (with OAuth2 role-based authorization).
- Automated topology map visualizer via Graphviz / vis.js.
- Continuous model evaluation and fine-tuning on enterprise Cisco TAC case histories.
