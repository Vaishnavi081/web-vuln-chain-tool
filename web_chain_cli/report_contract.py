"""Stable metadata and claim semantics for private CLI reports."""
from datetime import datetime, timezone
import secrets

TOOL_NAME = "exploit-chain"
TOOL_VERSION = "0.2.0"
REPORT_SCHEMA_VERSION = 1
CONCLUSION_TYPES = (
    "observed", "reported", "inferred", "corroborated", "contradicted", "unknown",
)
SUPPORTED_CONCLUSION_POLICY = {
    "observed": "Directly recorded by a configured collector.",
    "reported": "Supplied by an external report or operator.",
    "inferred": "A proposed interpretation that still needs review.",
    "corroborated": "Supported by independent evidence with traceable provenance.",
    "contradicted": "Conflicts with another recorded item.",
    "unknown": "The available evidence does not establish the claim.",
}


def new_metadata(mode=None):
    return {
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "tool_version": TOOL_VERSION,
        "run_id": secrets.token_hex(12),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "mode": mode,
        "conclusion_policy": SUPPORTED_CONCLUSION_POLICY,
    }


def prepare(report):
    if not isinstance(report, dict):
        raise TypeError("Report must be a JSON object")
    for key, value in new_metadata(report.get("mode")).items():
        report.setdefault(key, value)
    return report


def validate(report):
    if not isinstance(report, dict):
        raise ValueError("Expected a report object")
    if report.get("report_schema_version") != REPORT_SCHEMA_VERSION:
        raise ValueError("Unsupported report schema version")
    if report.get("tool") != TOOL_NAME or not isinstance(report.get("run_id"), str):
        raise ValueError("Malformed report provenance")
    policy = report.get("conclusion_policy")
    if not isinstance(policy, dict) or set(policy) != set(CONCLUSION_TYPES):
        raise ValueError("Malformed conclusion policy")
    return True
