"""Passive browser privacy review with local retrieval and optional Groq assessment."""
import argparse
from web_chain_cli.privacy_graph import Counts, TYPES, enrich, graph, mermaid, policy_rules
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import sys
import time

from web_chain_cli import privacy_review, human_review
from web_chain_cli.evidence_bundle import inventory
from web_chain_cli.evidence_schema import VERSION
from web_chain_cli.live_evidence import origin, write_report
from web_chain_cli.retrieve import retrieve

QUESTION = ("Which browser requests to other origins warrant checking against our privacy notice? "
            "Distinguish same origin activity. Resource categories alone do not prove personal "
            "data transfer, tracking, consent, ownership or legal noncompliance. Explain supplied policy "
            "comparisons. Distinguish attempted actions from observed outcomes. "
            "Suggest remediation for explicit mismatches and state evidence limits.")


def capture_categories(url, seconds):
    from playwright.sync_api import Error, sync_playwright
    scope = origin(url)
    counts = Counts()
    pending = {}

    def response_received(response):
        key = pending.pop(response.request, None)
        if key is None:
            return
        counts.responses[key] += 1
        try:
            if response.header_value("set-cookie") is not None:
                counts.cookies[key] += 1
        except Error:
            counts.unknown[key] += 1

    def observe(request):
        try:
            if page.url == "about:blank":
                if not request.is_navigation_request() or origin(request.url) != scope:
                    return
            elif origin(page.url) != scope:
                return
            relation = "same_origin" if origin(request.url) == scope else "other_origin"
        except (ValueError, Error):
            return
        kind = request.resource_type
        key = f"{relation}_{kind if kind in TYPES else 'other'}_request"
        counts[key] += 1
        pending[request] = key

    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel="chrome")
        try:
            page = browser.new_page(accept_downloads=False)
            page.on("request", observe)
            page.on("response", response_received)
            page.on("requestfailed", lambda req: pending.pop(req, None))
            print("Browse normally in Chrome. Close the tab to finish early.", flush=True)
            try:
                page.goto(url, wait_until="commit", timeout=30000)
                if origin(page.url) != scope:
                    raise ValueError("Initial redirect changed origin. Enter the final app URL.")
                end = time.monotonic() + seconds
                while not page.is_closed() and time.monotonic() < end:
                    page.wait_for_timeout(200)
            except Error:
                if not page.is_closed():
                    raise
        finally:
            if browser.is_connected():
                browser.close()
    return counts


def build_report(url, counts):
    scope = origin(url)
    events = [dict(id=f"E{i}", kind=kind, count=n)
              for i, (kind, n) in enumerate(sorted(counts.items()), 1)]
    records = inventory(dict(origin=list(scope), observations=events), scope, "current")
    bundle = dict(schema_version=VERSION, records=records, sources={"current":{"mode":"privacy"}},
                  counts={"browser":len(events)})
    report = dict(mode="passive_privacy", observations=events, evidence_bundle=bundle,
                  recorded_at=datetime.now(timezone.utc).isoformat(), validation_run=False)
    if not events:
        report["generation"] = dict(status="no_observations")
        return report
    from web_chain_cli.ranking import MODEL
    if not (Path(sys.prefix)/"models"/MODEL.split("/")[-1]).is_dir():
        report["generation"] = dict(status="local_encoder_missing")
        return report
    os.environ["HF_HUB_OFFLINE"] = "1"
    try:
        report.update(retrieve(bundle, QUESTION, 10, "hybrid"))
    except (ImportError, ValueError, OSError, RuntimeError):
        report["generation"] = dict(status="retrieval_failed")
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(prog="exploit-chain assess", description=__doc__)
    parser.add_argument("url", nargs="?")
    parser.add_argument("--policy", type=Path, help="Local category expectations JSON")
    parser.add_argument("--seconds", type=int, default=90)
    parser.add_argument("--local-only", action="store_true", help="Skip Groq and hypothesis review")
    parser.add_argument("-o", "--output", type=Path)
    args = parser.parse_args(argv)
    if not 1 <= args.seconds <= 1800:
        parser.error("Choose 1 to 1800 seconds")
    path = args.output or Path("reports/assess") / f"privacy-{secrets.token_hex(6)}.json"
    try:
        from playwright.sync_api import Error
    except ImportError:
        parser.error("Install the evidence extra and Google Chrome")
    try:
        url = (args.url or input("Enter your app URL: ")).strip()
        if not url.isascii() or "\\" in url or any(c.isspace() for c in url):
            parser.error("Use an encoded HTTP(S) URL without spaces or backslashes")
        origin(url)
        rules = policy_rules(args.policy)
        diagram = path.with_suffix(".graph.md")
        if path.exists() or path.is_symlink() or diagram.exists() or diagram.is_symlink():
            parser.error("Choose a new output file")
        path.parent.mkdir(parents=True, exist_ok=True)
        if not args.local_only:
            print("Groq receives the privacy question and ranked categories with response, Set-Cookie presence and policy summaries.")
        counts = capture_categories(url, args.seconds)
        report = build_report(url, counts)
        enrich(report, counts, rules)
        print(len(report["observations"]), "request categories recorded.")
        for hit in report.get("hits", []):
            print(hit["citation"], hit["document"])
        if "generation" not in report:
            if args.local_only:
                report["generation"] = dict(status="local_only")
            else:
                try:
                    report["generation"], case = privacy_review.propose(report)
                    if case:
                        report["review_case"] = case
                except (RuntimeError, ValueError, ImportError, OSError, TypeError, KeyError) as exc:
                    message = str(exc).lower()
                    status = ("rate_limited" if "429" in message else
                              "missing_key" if "groq_api_key" in message else "assessment_failed")
                    report["generation"] = dict(status=status)
        generation = report["generation"]
        print("Assessment:", generation["status"])
        report["evidence_graph"] = graph(report)
        interrupted = False
        if generation.get("withheld"):
            print("Unsupported comparisons withheld:", generation["withheld"])
        if report.get("review_case"):
            print("Review only. Accepting records a decision and runs no validation.")
            digest = sha256(json.dumps(report, indent=2).encode()).hexdigest()
            interrupted = human_review.review_report(report, digest, "anonymous")
            print("Decisions:", report["review_counts"])
        elif generation["status"] == "completed":
            print("No findings returned for review.")
        write_report(path, report)
        print("Private report:", path)
        fd = os.open(diagram, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as stream:
            stream.write(mermaid(report["evidence_graph"]))
        print("Evidence graph:", diagram)
        return int(interrupted or generation["status"] not in ("completed", "local_only"))
    except Error:
        parser.error("Browser capture failed. Check Chrome installation and app availability.")
    except (OSError, ValueError, EOFError) as exc:
        parser.error(str(exc))
