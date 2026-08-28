# NetSage AI — Architecture Specification

## Overview

NetSage AI is an enterprise-grade automated network diagnostic platform engineered for Cisco IOS and Cisco Packet Tracer environments. It combines a **deterministic rule engine** (fast, reliable pattern matching on CLI output) with an **LLM reasoning layer** (semantic diagnosis when rules don't catch the issue), and gates every remediation action behind a **mandatory Human-in-the-Loop (HITL) approval step** so no AI-generated CLI command is ever auto-executed on real infrastructure.

---

## Full System Flowchart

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

---

## 4-Tier System Architecture

### 1. Data Tier
The Data Tier is the foundational layer of NetSage AI, managing all reference datasets, runtime thresholds, and prompt definitions. It houses `data/cases.csv`, containing 30 structured Cisco Packet Tracer test scenarios spanning Layers 1 through 7 of the OSI model; `data/system_config.json`, which governs confidence thresholds, model targets, and strict safety flags; and `prompts/diagnose_prompt.md`, which defines the few-shot prompt templates and strict JSON schema required for LLM reasoning.

### 2. Diagnostic Core Engine
The Diagnostic Core Engine executes a hybrid, deterministic-first analysis pipeline. When an operator triggers a case diagnosis, the deterministic rule engine (`src/checker.py`) immediately parses raw Cisco IOS CLI output against regular expressions for known faults (e.g. interface administratively down, VLAN mismatches, ACL drops, missing NAT overload). If rule violations are detected, structured findings are formatted instantly with high confidence. If no rule matches, the orchestrator (`src/engine.py`) engages the prompt engine for semantic LLM reasoning (`src/llm_client.py`), validating every response against a strict JSON schema.

### 3. Human-in-the-Loop (HITL) Gate
The HITL Gate guarantees operational safety on mission-critical networking infrastructure by enforcing a mandatory human decision before any proposed fix is deployed or recorded. Through the Streamlit NOC Dashboard (`src/app.py`), the network operator reviews the identified root cause, OSI layer classification, confidence level, extracted CLI evidence, and proposed remediation commands. The operator has three explicit action paths: **Approve & Deploy**, **Edit Commands** (inline CLI override), or **Reject** (flagging false positives). Direct autonomous command execution against live hardware is strictly prohibited by design.

### 4. Audit & Logging Tier
The Audit and Logging Tier maintains an immutable, compliance-ready record of every diagnosis and operator action. Managed by `src/audit.py`, every approved, modified, or rejected action is synchronized across both a machine-readable JSON ledger (`data/audit_log.json`) and a formatted Markdown ledger (`docs/model_audit_log.md`). This tier computes real-time operational statistics including total cases reviewed, rule/AI agreement rate, human override count, and average confidence scores.
