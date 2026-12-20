"""Review a saved CTF report locally, without a scanner, model or answer key."""

import argparse
import json
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from config.settings import CHAIN_TYPES, RAW_DIR
from benchmarking.quality import grade, response


STATUSES = ("confirmed", "observed", "suspected", "inconclusive", "failed", "pending")


def retention_summary(root: Path, days: int) -> str:
    """Report old run folders without reading contents, following links or deleting data."""
    if days < 1:
        raise ValueError("Retention window must be at least one day")
    cutoff = time.time() - days * 86400
    total = old = 0
    for path in root.iterdir():
        if path.name.startswith("run-") and not path.is_symlink() and path.is_dir():
            total += 1
            old += path.stat().st_mtime < cutoff
    return f"Raw run directories: {total} | Directory timestamp older than {days} days: {old}"


def render_zap(report: dict) -> str:
    """Summarise alert groups in a saved ZAP traditional JSON report."""
    if not isinstance(report, dict) or not isinstance(report.get("site"), list):
        raise ValueError("Expected a ZAP Traditional JSON Report with a site array")
    risks = {"0": "Informational", "1": "Low", "2": "Medium", "3": "High"}
    confidence = {"0": "False positive", "1": "Low", "2": "Medium", "3": "High", "4": "Confirmed"}
    rows = ["ZAP alert groups | Risk | ZAP confidence | Reported instances"]
    if not report["site"]:
        rows.append("No sites recorded.")
    for site_index, site in enumerate(report["site"], 1):
        if not isinstance(site, dict) or not isinstance(site.get("alerts"), list):
            raise ValueError(f"Missing alert list for ZAP site {site_index}")
        rows.append(f"Site {site_index} ({len(site['alerts'])} alert groups)")
        for alert_index, alert in enumerate(site["alerts"], 1):
            if not isinstance(alert, dict):
                raise ValueError(f"Invalid alert at ZAP site {site_index}, row {alert_index}")
            title = alert.get("name") or alert.get("alert")
            if not isinstance(title, str) or not title.strip():
                raise ValueError(f"Missing alert title at ZAP site {site_index}, row {alert_index}")
            title = " ".join("".join(c if c.isprintable() else " " for c in title).split())[:160]
            count = alert.get("count")
            if count is None and isinstance(alert.get("instances"), list):
                count = len(alert["instances"])
            count = str(count)
            if not (count.isascii() and count.isdecimal()):
                count = "unknown"
            risk = risks.get(str(alert.get("riskcode")), "unknown")
            level = confidence.get(str(alert.get("confidence")), "unknown")
            rows.append(f"  {alert_index}. {title} | {risk} | {level} | {count}")
    return "\n".join(rows)


def render_har(data: dict) -> str:
    """Count browser traffic recorded in a local HTTP Archive without displaying content."""
    log = data.get("log") if isinstance(data, dict) else None
    entries = log.get("entries") if isinstance(log, dict) else None
    if not isinstance(entries, list):
        raise ValueError("Expected a HAR file containing log.entries")
    formats = Counter()
    statuses = Counter()
    for i, entry in enumerate(entries, 1):
        request = entry.get("request") if isinstance(entry, dict) else None
        response = entry.get("response") if isinstance(entry, dict) else None
        if not isinstance(request, dict) or not isinstance(response, dict):
            raise ValueError(f"Invalid HAR request or response at entry {i}")
        body = request.get("postData")
        if body is None:
            kind = "No recorded body"
        elif isinstance(body, dict) and isinstance(body.get("mimeType", ""), str):
            mime = body.get("mimeType", "").partition(";")[0].strip().lower()
            if mime == "application/json" or mime.endswith("+json"):
                kind = "JSON"
            elif mime == "application/x-www-form-urlencoded":
                kind = "Form"
            elif mime == "multipart/form-data":
                kind = "Multipart"
            else:
                kind = "Other or unspecified"
        else:
            raise ValueError(f"Invalid HAR postData at entry {i}")
        formats[kind] += 1
        status = response.get("status")
        group = f"{status // 100}xx" if type(status) is int and 100 <= status < 600 else "Unknown"
        statuses[group] += 1
    rows = [f"Browser archive | {len(entries)} recorded requests"]
    for title, counts in (("Request bodies", formats), ("Response classes", statuses)):
        rows.append(title)
        rows.extend(f"  {key}: {counts[key]}" for key in sorted(counts))
    return "\n".join(rows)


def render_review(report: dict, *, explain: bool = False) -> str:
    if not isinstance(report, dict):
        raise ValueError("Expected a JSON report object")
    metrics = report.get("metrics")
    prefix = []
    if isinstance(metrics, dict):
        quality = metrics.get("evidence_quality")
        if "hypotheses_proposed" not in report and quality is not None:
            grades = quality.get("grades") if isinstance(quality, dict) else None
            if not isinstance(grades, dict):
                raise ValueError("Invalid evidence grades")
            values = [grades.get(k) for k in ("E0", "E1", "E2")]
            values.append(quality.get("confirmations_needing_review"))
            if any(type(v) is not int or v < 0 for v in values):
                raise ValueError("Invalid evidence counts")
            prefix.append("Evidence | E0={} E1={} E2={} | Confirmations needing review={}".format(*values))
        completion = metrics.get("scanner_completion")
        if completion in ("complete", "partial", "unavailable", "unknown", "not_applicable"):
            prefix.append(f"Scanner completion: {completion}")
        if metrics.get("benchmark_omitted") == "incomplete_scanners":
            prefix.append("Benchmark omitted because selected scanners did not all complete.")
        elif metrics.get("benchmark_omitted") == "no_scanners_ran":
            prefix.append("Benchmark omitted because no scanner ran.")
        health = metrics.get("validation_health")
        if isinstance(health, dict):
            keys = ("recorded_responses", "http_429", "http_5xx", "http_503", "transport_errors")
            if any(type(health.get(k)) is not int or health[k] < 0 for k in keys):
                raise ValueError("Invalid validation health counts")
            prefix.append("Validation | " + " | ".join(f"{k}={health[k]}" for k in keys))
        if metrics.get("baseline_status") == "skipped_backpressure":
            prefix.append("Baseline skipped after HTTP 429 or 503.")
    if "hypotheses_proposed" not in report:
        metrics = report.get("metrics")
        outcomes = metrics.get("outcomes") if isinstance(metrics, dict) else None
        if not isinstance(outcomes, dict) or any(
            status not in STATUSES or type(count) is not int or count < 0
            for status, count in outcomes.items()
        ):
            raise ValueError("Expected a detailed report or a summary with outcome counts")
        summary = [
            "Summary export | individual evidence unavailable",
            *(f"{status}: {outcomes.get(status, 0)}" for status in STATUSES),
        ]
        if explain:
            limits = {
                "race_condition_to_privilege": "A sequential baseline cannot establish a race condition.",
                "ssti_to_rce": "An arithmetic result alone cannot establish command execution.",
                "insecure_deserialization_to_rce": "A parser response alone cannot establish code execution.",
            }
            if isinstance(family, str) and family in limits:
                rows.append(f"    Evidence limit: {limits[family]}")
            summary.append("Use a detailed report to inspect the evidence behind individual outcomes.")
        return "\n".join(prefix + summary)

    records = report["hypotheses_proposed"]
    if not isinstance(records, list):
        raise ValueError("Expected a list of hypotheses")
    if not records:
        return "\n".join(prefix + ["No hypotheses recorded. Challenge coverage is unknown."])
    rows = ["#   Reported status   Family   | HTTP responses | Last recorded assertion | Errors | Evidence"]
    for index, record in enumerate(records, 1):
        if not isinstance(record, dict):
            raise ValueError(f"Invalid hypothesis at row {index}")
        family = record.get("chain_type")
        status = record.get("status")
        evidence = record.get("evidence", [])
        if not isinstance(evidence, list) or any(not isinstance(e, dict) for e in evidence):
            raise ValueError(f"Invalid evidence at row {index}")
        level = grade(evidence)
        responses = sum(map(response, evidence))
        pos = next((i for i in reversed(range(len(evidence)))
                    if type(evidence[i].get("confirmation_ok")) is bool), None)
        last = evidence[pos]["confirmation_ok"] if pos is not None else None
        assertion = {True: "passed", False: "failed", None: "unrecorded"}[last]
        if status == "confirmed" and level != "E2":
            assertion += " [review]"
        errors = [kind for kind in ("transport", "dependency", "action")
                  if any(e.get("error") == kind for e in evidence)]
        rows.append(f"{index:<3} {status if status in STATUSES else 'unknown':<17} "
                    f"{family if family in CHAIN_TYPES else 'unknown'} | {responses} | "
                    f"{assertion} | {', '.join(errors) or 'none recorded'} | {level}")
        if explain:
            base = f"hypotheses_proposed[{index - 1}].evidence"
            if last is None:
                rows.append(f"    {base}: no explicit assertion result was recorded.")
            else:
                result = "matched" if last else "did not match"
                rows.append(f"    {base}[{pos}].confirmation_ok: the recorded check {result}.")
            if status == "confirmed" and level != "E2":
                rows.append("    The saved evidence does not support the reported confirmation.")
            if "transport" in errors:
                rows.append("    At least one request encountered a connection error.")
            if "dependency" in errors:
                rows.append("    At least one step was missing an input it needed.")
    return "\n".join(prefix + rows)


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("report", type=Path, nargs="?", help="Saved web-chain-tool JSON report")
    parser.add_argument("--zap", metavar="FILE", type=Path, help="Saved ZAP Traditional JSON Report")
    parser.add_argument("--explain", action="store_true", help="Explain evidence in the project report")
    parser.add_argument("--notes", type=Path, help="Read manually written notes from a local UTF-8 text file")
    parser.add_argument("--har", type=Path, help="Summarize a saved browser HAR locally")
    parser.add_argument("--retention-days", type=int, help="Count old raw run directories without deletion")
    parser.add_argument("--add-note", action="store_true", help="Append a timestamped observation to --notes")
    args = parser.parse_args(argv)
    if args.add_note and args.notes is None:
        parser.error("--add-note requires --notes FILE")
    if not any((args.report, args.zap, args.notes, args.har)) and args.retention_days is None:
        parser.error("Supply a local report, --har FILE, --zap FILE, or --notes FILE")
    if args.explain and args.report is None:
        parser.error("--explain requires a project report")
    try:
        sections = []
        if args.retention_days is not None:
            sections.append(retention_summary(Path(RAW_DIR), args.retention_days))
        if args.report is not None:
            sections.append(render_review(json.loads(args.report.read_text(encoding="utf-8-sig")),
                                          explain=args.explain))
        if args.zap is not None:
            sections.append(render_zap(json.loads(args.zap.read_text(encoding="utf-8-sig"))))
        if args.har is not None:
            sections.append(render_har(json.loads(args.har.read_text(encoding="utf-8-sig"))))
        if args.add_note:
            if args.notes.suffix.lower() not in (".txt", ".md"):
                parser.error("Choose a .txt or .md notes file")
            action = input("What did you do? ").strip()
            observation = input("What did you observe? ").strip()
            evidence = input("Evidence reference (optional): ").strip()
            if not action or not observation:
                parser.error("Both action and observation are required")
            stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
            with args.notes.open("a", encoding="utf-8") as stream:
                stream.write(f"\n## {stamp}\nAction: {action}\nObservation: {observation}\n"
                             f"Evidence: {evidence or '[missing]'}\n")
        if args.notes is not None:
            notes = args.notes.read_text(encoding="utf-8-sig")
            lines = ["".join(c if c.isprintable() else " " for c in line)
                     for line in notes.splitlines()]
            sections.append("Manual observations\n" + "\n".join(lines))
        print("\n\n".join(sections))
    except (ValueError, OSError, EOFError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
