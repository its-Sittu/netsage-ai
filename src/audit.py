"""
Audit Logger and Metrics Tracker for NetSage AI.
Persists operator decisions, modified commands, timestamps, and agreement statistics.
"""

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Any, Optional

from src.models import AuditEntry, DecisionType, DiagnosticReport
from src.utils import get_data_dir, get_project_root


class AuditLogger:
    """
    Manages structured compliance audit logging and operational metrics calculation.
    """

    def __init__(self, log_path: Optional[Path] = None):
        self.log_path = log_path or (get_data_dir() / "audit_log.json")
        self.markdown_log_path = get_project_root() / "docs" / "model_audit_log.md"
        self._ensure_log_exists()

    def _ensure_log_exists(self) -> None:
        if not self.log_path.exists():
            with open(self.log_path, "w", encoding="utf-8") as f:
                json.dump([], f, indent=2)

    def load_entries(self) -> List[AuditEntry]:
        """Loads all audit entries from JSON storage."""
        self._ensure_log_exists()
        try:
            with open(self.log_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                return [AuditEntry(**item) for item in data]
        except Exception:
            return []

    def record_decision(
        self,
        report: DiagnosticReport,
        decision: DecisionType,
        modified_commands: Optional[List[str]] = None,
        rejection_reason: Optional[str] = None,
        operator: str = "Network_Engineer"
    ) -> AuditEntry:
        """
        Records an operator decision into the audit log and updates markdown ledger.
        """
        triggered_rules = [m.rule for m in report.deterministic_result.matches]

        entry = AuditEntry(
            timestamp=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            case_id=report.case_id,
            symptom=report.symptom,
            root_cause=report.llm_diagnostic.root_cause,
            osi_layer=report.llm_diagnostic.osi_layer,
            confidence=report.llm_diagnostic.confidence,
            deterministic_status=report.deterministic_result.status,
            triggered_rules=triggered_rules,
            llm_source=report.source,
            proposed_commands=report.llm_diagnostic.fix_steps,
            decision=decision,
            modified_commands=modified_commands if decision == DecisionType.HUMAN_MODIFIED else None,
            rejection_reason=rejection_reason if decision == DecisionType.REJECTED else None,
            deployment_simulated=True,
            operator=operator
        )

        entries = self.load_entries()
        entries.append(entry)

        # Write to JSON
        with open(self.log_path, "w", encoding="utf-8") as f:
            json.dump([e.model_dump() for e in entries], f, indent=2)

        # Update Markdown ledger
        self._sync_markdown_log(entries)

        return entry

    def calculate_metrics(self) -> Dict[str, Any]:
        """
        Calculates key dashboard KPIs:
        - Total Diagnoses
        - Approved count & %
        - Modified count & %
        - Rejected count & %
        - Average Confidence
        - Rule/LLM Agreement Rate
        """
        entries = self.load_entries()
        total = len(entries)
        if total == 0:
            return {
                "total_diagnoses": 0,
                "approved_count": 0,
                "approved_rate": 0.0,
                "modified_count": 0,
                "modified_rate": 0.0,
                "rejected_count": 0,
                "rejected_rate": 0.0,
                "avg_confidence": 0.0,
                "agreement_rate": 100.0,
                "human_overrides": 0
            }

        approved = sum(1 for e in entries if e.decision == DecisionType.APPROVED)
        modified = sum(1 for e in entries if e.decision == DecisionType.HUMAN_MODIFIED)
        rejected = sum(1 for e in entries if e.decision == DecisionType.REJECTED)
        human_overrides = modified + rejected
        avg_conf = sum(e.confidence for e in entries) / total

        # Agreement: cases where deterministic errors matched and decision was not rejected due to false positive
        agreements = sum(1 for e in entries if (len(e.triggered_rules) > 0 and e.decision != DecisionType.REJECTED) or (len(e.triggered_rules) == 0))
        agreement_rate = (agreements / total) * 100.0

        return {
            "total_diagnoses": total,
            "approved_count": approved,
            "approved_rate": (approved / total) * 100.0,
            "modified_count": modified,
            "modified_rate": (modified / total) * 100.0,
            "rejected_count": rejected,
            "rejected_rate": (rejected / total) * 100.0,
            "avg_confidence": avg_conf * 100.0,
            "agreement_rate": agreement_rate,
            "human_overrides": human_overrides
        }

    def _sync_markdown_log(self, entries: List[AuditEntry]) -> None:
        """Writes clean markdown audit table to docs/model_audit_log.md."""
        self.markdown_log_path.parent.mkdir(parents=True, exist_ok=True)
        lines = [
            "# NetSage AI — Model Audit Ledger & Compliance Log",
            "",
            f"**Last Updated**: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}  ",
            f"**Total Audit Records**: {len(entries)}",
            "",
            "| Timestamp | Case ID | Decision | Confidence | OSI Layer | Rules Triggered | Operator |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |"
        ]

        for e in reversed(entries[-50:]):  # Last 50 entries
            rules_str = ", ".join(e.triggered_rules) if e.triggered_rules else "None"
            conf_str = f"{int(e.confidence * 100)}%"
            lines.append(f"| {e.timestamp} | `{e.case_id}` | **{e.decision.value}** | {conf_str} | {e.osi_layer} | `{rules_str}` | {e.operator} |")

        lines.extend([
            "",
            "---",
            "### Summary Metrics",
            ""
        ])

        metrics = self.calculate_metrics()
        lines.append(f"- **Total Diagnoses Recorded**: {metrics['total_diagnoses']}")
        lines.append(f"- **Approved Fixes**: {metrics['approved_count']} ({metrics['approved_rate']:.1f}%)")
        lines.append(f"- **Human Modified Fixes**: {metrics['modified_count']} ({metrics['modified_rate']:.1f}%)")
        lines.append(f"- **Rejected Diagnoses**: {metrics['rejected_count']} ({metrics['rejected_rate']:.1f}%)")
        lines.append(f"- **Average Confidence**: {metrics['avg_confidence']:.1f}%")
        lines.append(f"- **Deterministic/LLM Agreement Rate**: {metrics['agreement_rate']:.1f}%")

        with open(self.markdown_log_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
