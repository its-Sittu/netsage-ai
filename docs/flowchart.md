# NetSage AI — End-to-End Diagnostic Flowchart

The following flowchart outlines the diagnostic lifecycle from case selection to audit record storage.

```mermaid
flowchart TD

A[Start: Operator Opens NetSage AI Dashboard] --> B[Load Dataset: data/cases.csv]

B --> C[Select Case ID / Custom Cisco CLI Output]

C --> D[Display Symptom, Topology and Show Outputs]

D --> E[Run Deterministic Rule Checker]

E --> F{Errors / Anomalies Detected?}

F -->|Yes| G[Flag Network Errors with Evidence]

F -->|No| H[Deterministic Clean / Pass]

G --> I{LLM Client Available & Configured?}
H --> I

I -->|Yes: API Key Present| J[Compile CCIE Prompt + Context + Findings]
I -->|No: Offline Fallback| K[Deterministic Diagnostic Synthesizer]

J --> L[Invoke LLM Chat Completion]

L --> M{Valid Structured JSON?}

M -->|Yes| N[Validate Pydantic Schema]
M -->|No / Timeout| K

N --> O[Generate Final Diagnostic Report]
K --> O

O --> P[Display in NOC Dashboard: Root Cause, OSI Layer, Confidence, Evidence, Next Command, Fix Steps]

P --> Q{Human Decision Gate}

Q -->|Approve & Deploy| R[Record Approved Decision & Simulate Console Session]

Q -->|Edit Commands| S[Operator Edits Commands & Deploys Modified Fix]

Q -->|Reject| T[Operator Provides Rejection Reason]

R --> U[Append to data/audit_log.json & docs/model_audit_log.md]
S --> U
T --> U

U --> V[Recalculate Agreement & Override Metrics]

V --> W[End]
```
