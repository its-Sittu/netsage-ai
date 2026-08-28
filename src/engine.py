"""
Diagnostic Engine for NetSage AI.
Fuses deterministic rule validation with LLM reasoning, strict JSON validation, and fallback mechanisms.
"""

from datetime import datetime
from typing import Optional, Dict, Any, Tuple
import json

from src.models import (
    Case,
    DeterministicResult,
    LLMDiagnostic,
    DiagnosticReport,
    RuleMatch,
    SeverityLevel
)
from src.checker import DeterministicChecker
from src.llm_client import LLMClient
from src.utils import load_prompt_template, extract_json_from_text, load_system_config


class DiagnosticEngine:
    """
    Main orchestration engine for NetSage AI.
    Pipeline: Case -> Deterministic Checker -> Prompt Builder -> LLM -> JSON Parser & Validator -> Diagnostic Report.
    """

    def __init__(self, checker: Optional[DeterministicChecker] = None, llm_client: Optional[LLMClient] = None):
        self.checker = checker or DeterministicChecker()
        self.llm_client = llm_client or LLMClient()
        self.config = load_system_config()

    def run_case_diagnosis(self, case: Case, custom_show_output: Optional[str] = None) -> DiagnosticReport:
        """
        Executes end-to-end diagnostic pipeline on a given case.
        """
        show_output = custom_show_output if custom_show_output is not None else case.show_outputs

        # Step 1: Run Deterministic Rule Engine
        det_result = self.checker.analyze(show_outputs=show_output, symptom=case.symptom)

        # Step 2: Attempt LLM reasoning if configured
        llm_diag: Optional[LLMDiagnostic] = None
        source = "LLM"
        agreement = True

        if self.llm_client.is_configured:
            llm_diag, err = self._query_llm_diagnosis(case, show_output, det_result)
            if llm_diag is None:
                # LLM call or JSON parsing failed; fallback to deterministic synthesizer
                llm_diag = self._synthesize_fallback_diagnosis(case, show_output, det_result)
                source = "DETERMINISTIC_FALLBACK"
        else:
            llm_diag = self._synthesize_fallback_diagnosis(case, show_output, det_result)
            source = "DETERMINISTIC_FALLBACK"

        # Step 3: Compute agreement
        if det_result.has_errors:
            # Check if LLM acknowledged the primary rule fault
            primary_rule = det_result.matches[0].rule.lower().replace("_", " ")
            llm_cause_lower = llm_diag.root_cause.lower()
            if any(term in llm_cause_lower for term in primary_rule.split()):
                agreement = True
            else:
                agreement = False
        else:
            agreement = True

        from datetime import timezone
        return DiagnosticReport(
            case_id=case.case_id,
            symptom=case.symptom,
            deterministic_result=det_result,
            llm_diagnostic=llm_diag,
            source=source,
            agreement=agreement,
            created_at=datetime.now(timezone.utc).isoformat()
        )

    def _query_llm_diagnosis(
        self,
        case: Case,
        show_output: str,
        det_result: DeterministicResult
    ) -> Tuple[Optional[LLMDiagnostic], Optional[str]]:
        """
        Builds prompt, invokes LLM, and parses structured JSON output.
        """
        try:
            system_prompt = load_prompt_template("diagnose_prompt.md")
        except Exception:
            system_prompt = "You are NetSage AI, a Cisco network diagnostic assistant. Respond only in strict JSON."

        # Format deterministic findings for LLM grounding
        rule_findings_text = ""
        if det_result.has_errors:
            findings_list = []
            for m in det_result.matches:
                findings_list.append(f"- Rule: {m.rule} | Severity: {m.severity.value} | Evidence: {m.evidence}")
            rule_findings_text = "\n".join(findings_list)
        else:
            rule_findings_text = "No deterministic errors matched by regex rules."

        user_content = f"""
==================================================
TROUBLESHOOTING CASE CONTEXT
==================================================
Case ID: {case.case_id}
Symptom: {case.symptom}
Topology: {case.topology_note}
Concept Tag: {case.concept_tag}
Severity: {case.severity.value}

==================================================
PRE-COMPUTED DETERMINISTIC RULE FINDINGS
==================================================
{rule_findings_text}

==================================================
CISCO SHOW COMMAND OUTPUTS
==================================================
{show_output}

==================================================
INSTRUCTION
==================================================
Analyze the evidence above. Respond ONLY with a valid JSON object following the required schema:
{{
  "root_cause": "...",
  "osi_layer": "...",
  "confidence": 0.0,
  "evidence": ["..."],
  "next_command": "...",
  "fix_steps": ["..."]
}}
"""

        raw_resp, err = self.llm_client.generate_diagnosis(system_prompt, user_content)
        if err or not raw_resp:
            return None, err or "Empty response from LLM"

        # Safe extraction and validation
        data = extract_json_from_text(raw_resp)
        if not data:
            return None, "Failed to parse JSON object from LLM response"

        try:
            # Validate required fields
            diag = LLMDiagnostic(
                root_cause=str(data.get("root_cause", "")),
                osi_layer=str(data.get("osi_layer", "Layer 3 - Network")),
                confidence=float(data.get("confidence", 0.85)),
                evidence=list(data.get("evidence", [])),
                next_command=str(data.get("next_command", "show ip interface brief")),
                fix_steps=list(data.get("fix_steps", []))
            )
            return diag, None
        except Exception as ve:
            return None, f"JSON Schema validation error: {str(ve)}"

    def _synthesize_fallback_diagnosis(
        self,
        case: Case,
        show_output: str,
        det_result: DeterministicResult
    ) -> LLMDiagnostic:
        """
        Synthesizes a structured LLMDiagnostic based on deterministic findings and case context.
        Used when LLM is offline or unconfigured.
        """
        if det_result.has_errors:
            top_match: RuleMatch = det_result.matches[0]
            root_cause = f"[Deterministic Rule {top_match.rule}] {top_match.description or top_match.evidence}"
            
            # Map OSI layer based on concept/rule
            osi_layer = self._deduce_osi_layer(case.concept_tag, top_match.rule)
            confidence = 0.94 if top_match.severity in (SeverityLevel.HIGH, SeverityLevel.CRITICAL) else 0.85

            evidence = [top_match.evidence]
            for m in det_result.matches[1:]:
                evidence.append(m.evidence)

            next_cmd = self._deduce_next_command(top_match.rule, show_output)
            fix_steps = top_match.suggested_commands or [
                "configure terminal",
                f"# Apply remediation for {top_match.rule}",
                "end"
            ]

            return LLMDiagnostic(
                root_cause=root_cause,
                osi_layer=osi_layer,
                confidence=confidence,
                evidence=evidence,
                next_command=next_cmd,
                fix_steps=fix_steps
            )
        else:
            # Fallback if no deterministic rules matched
            return LLMDiagnostic(
                root_cause=f"Inferred configuration fault: {case.symptom}. Further CLI inspection required.",
                osi_layer=self._deduce_osi_layer(case.concept_tag, ""),
                confidence=0.70,
                evidence=[f"Symptom observed: {case.symptom}", f"Topology: {case.topology_note}"],
                next_command="show running-config",
                fix_steps=[
                    "configure terminal",
                    "# Verify running-config and device status",
                    "end"
                ]
            )

    def _deduce_osi_layer(self, concept_tag: str, rule: str) -> str:
        """Maps concept/rule to OSI Layer name."""
        tag = (concept_tag + " " + rule).lower()
        if "physical" in tag or "serial" in tag or "clock" in tag or "cable" in tag:
            return "Layer 1 - Physical"
        elif "vlan" in tag or "trunk" in tag or "switch" in tag or "etherchannel" in tag or "port security" in tag or "stp" in tag or "cdp" in tag or "dot1q" in tag:
            return "Layer 2 - Data Link"
        elif "ip" in tag or "ospf" in tag or "eigrp" in tag or "rip" in tag or "route" in tag or "subnet" in tag or "hsrp" in tag or "icmp" in tag:
            return "Layer 3 - Network"
        elif "port" in tag or "tcp" in tag or "udp" in tag or "acl" in tag or "nat" in tag or "pat" in tag:
            return "Layer 4 - Transport"
        elif "dhcp" in tag or "dns" in tag or "http" in tag or "ssh" in tag:
            return "Layer 7 - Application"
        return "Layer 3 - Network"

    def _deduce_next_command(self, rule: str, show_output: str) -> str:
        """Determines appropriate follow-up verification command."""
        r = rule.upper()
        if "ADMIN_DOWN" in r or "PROTOCOL_DOWN" in r:
            return "show interfaces"
        elif "VLAN" in r:
            return "show vlan brief"
        elif "TRUNK" in r:
            return "show interfaces trunk"
        elif "OSPF" in r:
            return "show ip ospf neighbor"
        elif "EIGRP" in r:
            return "show ip eigrp neighbors"
        elif "NAT" in r:
            return "show ip nat translations"
        elif "ACL" in r:
            return "show ip access-lists"
        elif "DHCP" in r:
            return "show ip dhcp binding"
        elif "PORT_SECURITY" in r:
            return "show port-security"
        return "show ip interface brief"


def call_llm(prompt: str, config: Optional[dict] = None) -> dict:
    """
    LLM caller stub for semantic inference fallback.
    Can be configured via environment variable LLM_API_KEY or returns grounded fallback.
    """
    llm_client = LLMClient()
    if llm_client.is_configured:
        raw_resp, err = llm_client.generate_diagnosis(
            system_prompt="You are NetSage AI network assistant. Respond in strict JSON.",
            user_prompt=prompt
        )
        if raw_resp and not err:
            parsed = extract_json_from_text(raw_resp)
            if parsed:
                return parsed
    # Mock / Fallback diagnostic
    return {
        "root_cause": "Network misconfiguration detected from CLI telemetry analysis.",
        "osi_layer": "Layer 3 - Network",
        "confidence": 0.85,
        "evidence": ["show command output telemetry"],
        "next_command": "show running-config",
        "fix_steps": ["configure terminal", "# Verify network configuration", "end"]
    }


def diagnose(case: dict, config: Optional[dict] = None) -> dict:
    """
    1. Run checker.check_case() on case['show_outputs']
    2. If status == ERRORS_DETECTED:
         -> format the flagged errors directly into structured JSON schema
    3. If status == NO_ERRORS_FOUND:
         -> build LLM prompt using prompts/diagnose_prompt.md as template
         -> call call_llm()
         -> parse and validate JSON
    4. Return final structured diagnostic dict.
    """
    from src.checker import check_case
    show_outputs = case.get("show_outputs", "")
    rule_res = check_case(show_outputs)
    
    if rule_res.get("status") == "ERRORS_DETECTED" and rule_res.get("flags"):
        top_flag = rule_res["flags"][0]
        fault_type = top_flag.get("fault_type", "UNKNOWN_FAULT")
        matched_line = top_flag.get("matched_line", "")
        
        # Build fix steps based on fault type
        fix_steps = ["configure terminal"]
        if "ADMIN_DOWN" in fault_type:
            fix_steps.extend(["interface <interface>", "no shutdown"])
            osi = "Layer 2 - Data Link"
        elif "NAT" in fault_type:
            fix_steps.extend(["ip nat inside source list 1 interface GigabitEthernet0/1 overload"])
            osi = "Layer 4 - Transport"
        elif "VLAN" in fault_type:
            fix_steps.extend(["interface <interface>", "switchport trunk native vlan 99"])
            osi = "Layer 2 - Data Link"
        elif "ACL" in fault_type:
            fix_steps.extend(["ip access-list extended FILTER", "permit tcp any any eq 443"])
            osi = "Layer 4 - Transport"
        else:
            fix_steps.append(f"# Remediate {fault_type}")
            osi = "Layer 3 - Network"
        fix_steps.append("end")

        return {
            "root_cause": f"Deterministic Rule Match [{fault_type}]: {matched_line}",
            "osi_layer": osi,
            "confidence": 0.96,
            "evidence": [f["matched_line"] for f in rule_res["flags"]],
            "next_command": "show ip interface brief",
            "fix_steps": fix_steps,
            "source": "RULE_ENGINE"
        }
    else:
        # LLM fallback
        prompt_tmpl = ""
        try:
            prompt_tmpl = load_prompt_template("diagnose_prompt.md")
        except Exception:
            prompt_tmpl = "Analyze network fault."
            
        full_prompt = f"{prompt_tmpl}\n\nSymptom: {case.get('symptom')}\nTopology: {case.get('topology_note')}\nCLI Outputs:\n{show_outputs}"
        llm_resp = call_llm(full_prompt, config)
        llm_resp["source"] = "LLM"
        return llm_resp


def log_audit_entry(case_id: str, diagnosis: dict, operator_decision: str) -> None:
    """
    Appends a row to docs/model_audit_log.md and data/audit_log.json.
    """
    from src.audit import AuditLogger
    from src.models import DecisionType, DiagnosticReport, LLMDiagnostic, DeterministicResult
    
    audit_logger = AuditLogger()
    det_status = "ERRORS_DETECTED" if diagnosis.get("source") == "RULE_ENGINE" else "CLEAN"
    
    report = DiagnosticReport(
        case_id=case_id,
        symptom=diagnosis.get("root_cause", ""),
        deterministic_result=DeterministicResult(
            status=det_status,
            matches=[],
            summary="Deterministic check"
        ),
        llm_diagnostic=LLMDiagnostic(
            root_cause=diagnosis.get("root_cause", "Root cause identified"),
            osi_layer=diagnosis.get("osi_layer", "Layer 3 - Network"),
            confidence=float(diagnosis.get("confidence", 0.85)),
            evidence=list(diagnosis.get("evidence", [])),
            next_command=diagnosis.get("next_command", "show ip interface brief"),
            fix_steps=list(diagnosis.get("fix_steps", []))
        ),
        source=diagnosis.get("source", "RULE_ENGINE"),
        agreement=True
    )
    
    dec_type = DecisionType.APPROVED
    if operator_decision.upper() in ("EDIT", "HUMAN_MODIFIED"):
        dec_type = DecisionType.HUMAN_MODIFIED
    elif operator_decision.upper() in ("REJECT", "REJECTED"):
        dec_type = DecisionType.REJECTED
        
    audit_logger.record_decision(
        report=report,
        decision=dec_type,
        operator="NOC_Operator"
    )

