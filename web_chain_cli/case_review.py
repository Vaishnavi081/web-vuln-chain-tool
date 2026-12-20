"""Local review of findings and explicitly supplied historical hypotheses."""
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import json
import re


def check_text(value):
    if not isinstance(value, str) or not value.strip() or not value.isprintable():
        raise ValueError("Expected nonempty, printable single-line case text")


def validate(case):
    evidence = case["evidence"]
    findings = case["findings"]
    hypotheses = case.get("hypotheses", [])
    if not isinstance(evidence, dict) or not isinstance(findings, list) or not findings or not isinstance(hypotheses, list):
        raise ValueError("Supply evidence, individual findings and optionally hypotheses")
    for ref, text in evidence.items():
        if not re.fullmatch(r"E[1-9][0-9]*", ref):
            raise ValueError("Use E1, E2, ... as evidence IDs")
        check_text(text)
    ids = set()
    for group, prefix in [(findings, "F"), (hypotheses, "H")]:
        for item in group:
            key = item["id"]
            if not re.fullmatch(prefix + r"[1-9][0-9]*", key) or key in ids:
                raise ValueError("Invalid or duplicate item ID")
            ids.add(key)
            check_text(item["claim"])
            check_text(item["limits"])
            refs = item["citations"]
            if not isinstance(refs, list) or not refs or not set(refs) <= evidence.keys():
                raise ValueError("Missing or unresolved evidence citation")
            if prefix == "H":
                members = item["findings"]
                if (not isinstance(members, list) or len(set(members)) < 2
                        or not set(members) <= {f["id"] for f in findings}):
                    raise ValueError("A hypothesis must reference at least two distinct known findings")
    return ids


def review_case(report, digest, reviewer, decide):
    case = report["review_case"]
    ids = validate(case)
    fingerprint = sha256(json.dumps(case, sort_keys=True).encode()).hexdigest()
    history = report.setdefault("review_rounds", [])
    if any(r["case_sha256"] != fingerprint for r in history):
        raise ValueError("Case changed since previous review. Start a fresh case.")
    latest = {d["id"]: d for r in history for d in r["decisions"]}
    if any(k not in ids or d["action"] not in ("accept","reject","correct","defer") for k,d in latest.items()):
        raise ValueError("Invalid decision history")
    claims = {f["id"]: f["claim"] for f in case["findings"]}
    decisions = []
    interrupted = False
    model = case.get("source") == "groq_privacy"
    print("Groq privacy proposals." if model else "Local case.", "Review only. No validation runs.")
    if case.get("source") == "incident":
        print("Historical review:", report["reasoning_status"])
        print("Event:", case["evidence"]["E1"])
        if report["reasoning_status"] == "inconsistent_decision":
            print("Model decision contradicts its relationship classification. Review findings independently.")
    if model:
        print("Compare response headers only. Absence of Set-Cookie does not rule out cookie use.")
        print("Different headers do not establish different policies, ownership or tracking.")
    if not case.get("hypotheses"):
        print("Individual findings only. No relationship available for review.")
    try:
        for group in ("findings", "hypotheses"):
            for i, item in enumerate(case.get(group, [])):
                key = item["id"]
                if latest.get(key, {}).get("action", "defer") != "defer":
                    continue
                title = "Individual finding" if group == "findings" else ("Groq privacy hypothesis" if model else "Proposed hypothesis")
                print(f"\n{key} {title} — {item['claim']}")
                members = item["findings"] if group == "hypotheses" else []
                for member in members:
                    d = latest[member]
                    print(member, d["action"], d.get("correction") or claims[member])
                    if d["action"] != "accept":
                        print("Reconcile this decision with the original claim before relying on it.")
                for ref in item["citations"]:
                    print(ref, case["evidence"][ref])
                print("Limits:", item["limits"])
                decision = dict(id=key, pointer=f"/review_case/{group}/{i}", **decide())
                decisions.append(decision)
                latest[key] = decision
    except (KeyboardInterrupt, EOFError):
        interrupted = True
    if not decisions and not interrupted:
        raise ValueError("No pending or deferred items. Use the original for an independent round.")
    history.append(dict(input_sha256=digest, case_sha256=fingerprint, reviewer=reviewer,
                        recorded_at=datetime.now(timezone.utc).isoformat(),
                        decisions=decisions, interrupted=interrupted))
    report["review_counts"] = dict(Counter(latest.get(k, {}).get("action","pending") for k in ids))
    report["review_summary"] = {group: {item["id"]: latest.get(item["id"], {}).get("action","pending")
                                       for item in case.get(group, [])}
                                for group in ("findings","hypotheses")}
    print("Review summary:", report["review_summary"])
    return interrupted
