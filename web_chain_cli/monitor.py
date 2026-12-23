"""Capture browser evidence, review findings, check health, or evaluate reports."""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import ssl
import sys
import time
from urllib.parse import urlsplit

HEADERS = ("Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy")


def sample(url):
    parsed = urlsplit(url)
    if (parsed.scheme not in ("http", "https") or not parsed.hostname
            or parsed.username is not None or "?" in url or "#" in url
            or parsed.port == 0 or "\\" in url or not url.isascii()
            or any(ord(c) <= 32 or ord(c) == 127 for c in url)):
        raise ValueError("Supply an HTTP(S) URL without credentials, query, fragment or whitespace")
    secure = parsed.scheme == "https"
    client = http.client.HTTPSConnection if secure else http.client.HTTPConnection
    conn = client(parsed.hostname, parsed.port, timeout=8)
    result = dict(version=1, endpoint_id=hashlib.sha256(url.encode()).hexdigest(),
                  timestamp=int(time.time()), status=None, outcome="connection_error",
                  tls_days_left=None, headers_present=None)
    start = time.monotonic()
    try:
        conn.connect()
        if secure:
            expiry = conn.sock.getpeercert().get("notAfter")
            if expiry:
                result["tls_days_left"] = int((ssl.cert_time_to_seconds(expiry) - time.time()) // 86400)
        conn.request("GET", parsed.path or "/", headers={"Connection": "close"})
        with conn.getresponse() as response:
            code = response.status
            result["status"] = code
            result["outcome"] = ("ok" if 200 <= code < 300 else "redirect" if 300 <= code < 400
                                 else "rate_limited" if code == 429 else "server_error" if code >= 500
                                 else "unexpected_status")
            names = HEADERS + (("Strict-Transport-Security",) if secure else ())
            result["headers_present"] = {key: bool(response.getheader(key, "").strip()) for key in names}
    except ssl.SSLCertVerificationError:
        result["outcome"] = "certificate_error"
    except ssl.SSLError:
        result["outcome"] = "tls_error"
    except TimeoutError:
        result["outcome"] = "timeout"
    except (OSError, http.client.HTTPException):
        result["outcome"] = "connection_error"
    finally:
        result["elapsed_ms"] = round((time.monotonic() - start) * 1000, 2)
        conn.close()
    return result


def compare(old, current):
    if (not isinstance(old, dict) or old.get("version") != 1
            or old.get("endpoint_id") != current["endpoint_id"]
            or type(old.get("elapsed_ms")) not in (float, int)
            or not 0 <= old["elapsed_ms"] < float("inf")):
        raise ValueError("Expected a previous health report for this exact URL")
    before, after = old.get("headers_present"), current["headers_present"]
    changed = None
    if isinstance(before, dict) and after:
        changed = [key for key in after if before.get(key) is not after[key]]
    return {"status_changed": old.get("status") != current["status"],
            "elapsed_delta_ms": round(current["elapsed_ms"] - old["elapsed_ms"], 2),
            "changed_headers": changed}


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["packet-assess"]:
        from web_chain_cli.packet_assess import main as packet_main
        return packet_main(argv[1:])
    if argv[:1] == ["assess"]:
        from web_chain_cli.assess import main as assess_main
        return assess_main(argv[1:])
    if argv[:1] == ["review"]:
        from web_chain_cli.human_review import main as review_main
        return review_main(argv[1:])
    if argv[:1] == ["retrieve"]:
        from web_chain_cli.retrieve import main as retrieve_main
        return retrieve_main(argv[1:])
    if argv[:1] == ["bundle"]:
        from web_chain_cli.evidence_bundle import main as bundle_main
        return bundle_main(argv[1:])
    if argv[:1] == ["dependency-review"]:
        from web_chain_cli.dependency_review import main as dependency_main
        return dependency_main(argv[1:])
    if argv[:1] == ["record"]:
        from web_chain_cli.browser_recorder import main as recorder_main
        return recorder_main(argv[1:])
    if argv[:1] == ["chain"]:
        from web_chain_cli.chain_cli import main as chain_main
        return chain_main(argv[1:])
    if argv[:1] == ["e1-extract"]:
        from web_chain_cli.e1_extract import main as e1_main
        return e1_main(argv[1:])
    if argv[:1] == ["chain-to-plan"]:
        from web_chain_cli.chain_to_plan import main as plan_main
        return plan_main(argv[1:])
    if argv[:1] == ["report"]:
        from web_chain_cli.report import main as report_main
        return report_main(argv[1:])
    if argv[:1] == ["scan"]:
        from web_chain_cli.live_evidence import main as evidence_main
        return evidence_main(argv[1:], live_scan=True)
    if argv[:1] in (["observe"], ["--evidence"]):
        from web_chain_cli.live_evidence import main as evidence_main
        return evidence_main(argv[1:])
    if argv[:1] == ["--live"]:
        from main import main as live_main
        return live_main(argv[1:])
    # A positional URL means the user wants the complete research pipeline.
    # Keep the live pipeline and online health check as explicit entry points.
    if argv and not argv[0].startswith("-"):
        from main import main as live_main
        return live_main(argv)
    if argv[:1] == ["--benchmark"]:
        from benchmarking.evaluate import main as benchmark
        benchmark(argv[1:], prog="exploit-chain --benchmark")
        return 0
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
                                     formatter_class=argparse.RawDescriptionHelpFormatter,
                                     usage="%(prog)s (assess [URL] ... | review REPORT ... | retrieve INVENTORY ... | bundle REPORT ... | report RUN.json ... | record URL ... | scan URL ... | observe URL ... | --live ... | --health URL | --benchmark ...)",
                                     epilog="""Modes (place the mode first):
  assess [URL]                Review passive browser privacy metadata with Groq
  review REPORT -o FILE       Review local case packets or saved model assessments
  retrieve INVENTORY --query TEXT -o FILE   Search saved evidence and optionally summarize with Groq
  bundle REPORT ... -o FILE   Index saved reports for one origin
  dependency-review FILE      Review supplied incident excerpts
  report RUN.json -o FILE    Render a saved run as an analyst Markdown report
  record URL --principal-ref LABEL -o FILE.har  Capture sanitized same-origin browser transactions
  scan URL -o FILE     Check live response headers and review browser evidence locally
  observe URL -o FILE  Capture browser evidence and record human review (alias: --evidence)
                       Add --scanner-report FILE to correlate previously recorded findings
  --live TARGET_URL     Run scanners, reasoning and authorized chain validation
  --benchmark --help   Score saved reports against labels, compare runs or score a suite""")
    parser.add_argument("--version", action="version", version="exploit-chain 0.2.0")
    parser.add_argument("--health", "--online", required=True, metavar="URL",
                        help="One GET to your application's health endpoint without redirects or retries")
    parser.add_argument("-o", "--output", type=Path, help="Create a new private JSON file")
    parser.add_argument("--compare", type=Path, help="Previous health JSON for the same endpoint")
    args = parser.parse_args(argv)
    try:
        previous = json.loads(args.compare.read_text(encoding="utf-8")) if args.compare else None
        report = sample(args.health)
        if args.compare:
            report["comparison"] = compare(previous, report)
        data = json.dumps(report, indent=2)
        if args.output:
            with open(args.output, "x", encoding="utf-8",
                      opener=lambda path, flags: os.open(path, flags, 0o600)) as stream:
                stream.write(data + "\n")
        print(data)
        return 0 if report["outcome"] == "ok" else 1
    except (OSError, ValueError, OverflowError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    sys.exit(main())
