"""Automated Web Exploit Chain Discovery Tool.

End-to-end pipeline: recon -> normalize -> reason -> validate -> benchmark.
CLI interface supporting custom target URLs, ethical disclaimer confirmation,
authenticated recon/validation, scanner selection, and JSON report export.
"""

import argparse
import json
import os
import shlex
import shutil
import sys
import time
import tempfile
import urllib.parse
import yaml
from uuid import uuid4
from datetime import datetime, timezone

from config.settings import (
    TARGET_URL,
    LLM_CONFIDENCE_THRESHOLD,
    CHAIN_TYPES,
    LIMITED_AUTOMATED_CHAIN_TYPES,
    ENABLED_SCANNERS,
    AGENTIC_RAG_ENABLED,
)
from config.profiles import detect_profile, get_profile
from config.scope import ScopeContract, ScopeViolation
from cascade.L5_executor.oracle import LabOracle
from recon.recon_pipeline import run_recon
from recon.katana_runner import run_katana
from normalize.normalizer import normalize, deduplicate
from normalize.imported_specs import import_har, import_openapi
from normalize.profile_routes import declared_profile_routes
from normalize.interpretation import annotate_findings, promote_partial_findings, hypothesis_outcome, FINDING_CLASSES
from reasoning.chain_contracts import (
    evaluate_deterministic_contracts,
    validation_request_reserve,
)
from validation.validator import validate_all
from validation.adaptive import validate_all_adaptive
from validation.credentials import CredentialVault
from benchmarking.baseline import count_baseline, remove_baseline_artifact, run_baseline
from benchmarking.metrics import compute_metrics, load_labels, print_report, validation_health
from web_chain_cli.live_planner import build_live_planning_report
from web_chain_cli.live_review import (
    automated_approve_validation_step,
    automated_preflight_hypotheses,
)
from reasoning.guidance import retrieve_guidance
from reasoning.proposals import finding_first_proposals, attach_planner_context
from web_chain_cli.passive_har_discovery import (
    analyze_har_inputs,
    redact_har_routes_in_report,
)

DISCLAIMER_BANNER = """
======================================================================
                     LEGAL & ETHICAL DISCLAIMER
======================================================================
 This tool is designed strictly for:
   • Authorized penetration testing & defensive security verification
   • Capture The Flag (CTF) security competitions
   • Local / sandboxed security research environments

 Scanning, probing, or attacking systems without prior explicit written
 permission is ILLEGAL under computer crime legislation (e.g. the US
 Computer Fraud and Abuse Act, UK Computer Misuse Act, and equivalent
 laws globally).

 Target System:
   >> {target_url} <<

 By proceeding, you certify that you have full ownership of, or express
 written authorization from the owner to assess, the target system above.
======================================================================
"""

SUPPORTED_SCANNERS = ("katana", "ffuf", "nuclei", "arjun")


def available_scanners() -> list[str]:
    """Return supported scanner binaries available in PATH or the active virtualenv."""
    found = []
    for name in SUPPORTED_SCANNERS:
        if shutil.which(name):
            found.append(name)
        elif name == "arjun":
            from recon.arjun_runner import _find_arjun_binary
            if _find_arjun_binary():
                found.append(name)
    return found


def is_bare_url_run(argv: list[str], args) -> bool:
    """Whether the user selected the complete pipeline with only a URL."""
    return (
        len(argv) == 1
        and bool(args.target_pos)
        and not args.target_pos.startswith("-")
    )


def step_to_curl(step: dict, base_url: str) -> str:
    """Formats an executable HTTP step into a runnable copy-paste curl command."""
    if step.get("action") == "forge_jwt":
        return f"# [Local Action] Forge JWT via {step.get('strategy', 'none')} -> bind {{{{{step.get('bind', 'forged_token')}}}}}"

    method = step.get("method", "GET").upper()
    path = step.get("path", "/")
    if path.startswith("http://") or path.startswith("https://"):
        url = path
    elif path.startswith("/"):
        parsed = urllib.parse.urlsplit(base_url)
        origin = f"{parsed.scheme}://{parsed.netloc}" if parsed.scheme and parsed.netloc else base_url.rstrip("/")
        url = origin + path
    else:
        url = base_url.rstrip("/") + ("/" + path.lstrip("/"))
    parts = [f"curl -s -i -X {shlex.quote(method)} {shlex.quote(url)}"]

    headers = dict(step.get("headers") or {})
    for k, v in headers.items():
        parts.append(f"-H {shlex.quote(f'{k}: {v}')}")

    body = step.get("body")
    is_form = (
        step.get("body_format") == "form"
        or "application/x-www-form-urlencoded" in str(headers.get("Content-Type", "")).lower()
    )

    if body is not None:
        if is_form:
            if isinstance(body, dict):
                parts.append(f"--data {shlex.quote(urllib.parse.urlencode(body))}")
            else:
                parts.append(f"--data {shlex.quote(str(body))}")
        elif isinstance(body, (dict, list)):
            if not any(k.lower() == "content-type" for k in headers):
                parts.append("-H 'Content-Type: application/json'")
            parts.append(f"--data {shlex.quote(json.dumps(body))}")
        else:
            parts.append(f"--data {shlex.quote(str(body))}")

    if step.get("allow_redirects") is False:
        parts.append("--max-redirs 0")

    return " \\\n        ".join(parts)


def parse_cookie_string(cookie_str: str) -> dict:
    """Parses a cookie string (e.g. 'a=1; b=2') into a dict."""
    cookies = {}
    for part in cookie_str.split(";"):
        if "=" in part:
            k, v = part.strip().split("=", 1)
            cookies[k.strip()] = v.strip()
    return cookies


_AUTH_HEADER_NAMES = {
    "authorization", "proxy-authorization", "x-api-key", "x-auth-token",
    "x-access-token", "x-session-id", "x-session-token",
}


def has_authentication_context(cookies: dict | None = None,
                               headers: dict | None = None) -> bool:
    """Return whether the caller supplied credentials, rather than any header."""
    if cookies:
        return True
    return any(str(name).strip().lower() in _AUTH_HEADER_NAMES
               for name in (headers or {}))


def _finding_class_counts(findings: list[dict]) -> dict[str, int]:
    counts = {name: 0 for name in FINDING_CLASSES}
    for finding in findings:
        primary = finding.get("primary_class")
        if primary in counts:
            counts[primary] += 1
    return counts


def _coverage_gaps(findings: list[dict], hypotheses: list) -> list[str]:
    """Report classes with neither an observation nor an attempted family."""
    observed = {item.get("primary_class") for item in findings}
    attempted = set()
    for hypothesis in hypotheses:
        family = hypothesis.chain_type if hasattr(hypothesis, "chain_type") else hypothesis.get("chain_type")
        if family:
            attempted.add(str(family))
    # Keep this conservative: a class is covered if it has a finding or any
    # family attempt mentions that class in its configured definition.
    from config.settings import CHAIN_DEFINITIONS
    class_terms = {
        "exposure": ("exposure", "secret", "file_read"),
        "authn": ("auth", "login", "session"),
        "authz": ("idor", "authorization", "admin", "privilege"),
        "session": ("session", "jwt", "redirect", "cors"),
        "injection": ("injection", "sqli", "ssti", "ssrf", "deserialization", "pollution"),
        "data_flow": ("ssrf", "file_read", "data_theft"),
        "client_policy": ("cors", "redirect"),
        "availability": ("race",),
        "configuration": (),
    }
    gaps = []
    for class_name in FINDING_CLASSES:
        if class_name in observed:
            continue
        if any(any(term in str(CHAIN_DEFINITIONS.get(family, "")).lower()
                   for term in class_terms.get(class_name, ())) for family in attempted):
            continue
        gaps.append(class_name)
    return gaps


def prompt_authorization(target_url: str, auto_agree: bool = False) -> bool:
    """Displays the legal disclaimer and prompts the user to verify authorization."""
    print(DISCLAIMER_BANNER.format(target_url=target_url))

    if auto_agree:
        print("[✓] Authorization acknowledged via --yes flag.\n")
        return True

    # If running non-interactively (piped, CI) without --yes, abort safely
    if not sys.stdin.isatty():
        print(
            "[!] Error: Non-interactive session detected without explicit authorization.\n"
            "    Pass --yes (-y) if you are running automated authorized scans in CI/CTF.\n"
        )
        return False

    try:
        response = input("Do you confirm you have explicit authorization to test this target? [y/N]: ")
        confirmed = response.strip().lower() in ("y", "yes")
        if confirmed:
            print("[✓] Authorization confirmed by user.\n")
            return True
        else:
            print("[✗] Authorization not confirmed. Aborting scan.\n")
            return False
    except (KeyboardInterrupt, EOFError):
        print("\n[!] Execution aborted by user.\n")
        return False


def build_parser() -> argparse.ArgumentParser:
    """Builds command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="exploit-chain",
        description="Automated Web Exploit Chain Discovery Tool for CTFs & Penetration Testing.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Scan a CTF or local challenge target:
  exploit-chain http://127.0.0.1:8080

  # Authenticated scan behind login (e.g. DVWA, admin portals):
  exploit-chain http://127.0.0.1:8080 -b "PHPSESSID=abc123; security=low" -y

  # Scan with auto-confirmed disclaimer in CTF/CI:
  exploit-chain -t http://challenge.ctf:8000 -y

  # Run only Katana and Arjun with custom confidence and JSON export:
  exploit-chain http://127.0.0.1:8080 -s katana,arjun -c 0.6 -o report.json
        """,
    )

    parser.add_argument(
        "target_pos",
        nargs="?",
        metavar="TARGET_URL",
        help="Target base URL (e.g. http://127.0.0.1:8080). Overrides .env TARGET_URL.",
    )
    parser.add_argument(
        "-t",
        "--target",
        dest="target_flag",
        help="Alternative flag to set target URL.",
    )
    parser.add_argument(
        "-y",
        "--yes",
        action="store_true",
        help="Acknowledge ethical disclaimer and confirm authorization non-interactively.",
    )
    parser.add_argument(
        "-b",
        "--cookie",
        help="Cookie string for authenticated recon & validation (e.g. 'PHPSESSID=abc; security=low').",
    )
    parser.add_argument(
        "-H",
        "--header",
        action="append",
        dest="headers",
        default=[],
        help="Custom header to include in recon and validation requests (can be repeated).",
    )
    parser.add_argument(
        "--scope", metavar="FILE",
        help="Load an allowlist, denied paths, request limits, kill switch, and audit log from YAML.",
    )
    parser.add_argument(
        "--lab-oracle", metavar="FILE",
        help="Require mapped seeded-canary checks from a private local-lab oracle manifest.",
    )
    parser.add_argument(
        "--openapi", action="append", default=[], metavar="FILE",
        help="Add passive route hints from an OpenAPI JSON/YAML file. Can be repeated.",
    )
    parser.add_argument(
        "--har", action="append", default=[], metavar="FILE",
        help=("Add exact-target-origin HAR route hints and include passive value-flow candidate analysis "
              "in the report. Passive candidates are advisory and never dispatched to validation. Can be repeated."),
    )
    scanner_group = parser.add_mutually_exclusive_group()
    scanner_group.add_argument(
        "-s",
        "--scanners",
        default=None,
        help=(
            f"Comma-separated list of scanners to run (nuclei,ffuf,katana,arjun). "
            "With only a positional URL, all supported scanner binaries found in PATH are selected."
        ),
    )
    scanner_group.add_argument(
        "--aggressive", action="store_true",
        help="Run the full scanner set (Katana, FFUF, Nuclei, Arjun); runs serially by default.",
    )
    parser.add_argument(
        "-c",
        "--confidence",
        type=float,
        default=None,
        help=f"LLM confidence threshold (0.0 - 1.0). Default: {LLM_CONFIDENCE_THRESHOLD}",
    )

    rag_group = parser.add_mutually_exclusive_group()
    parser.add_argument("--knowledge-retrieval", choices=("bm25", "hybrid"), default="bm25",
                        help="Finding-first knowledge ranking; hybrid requires a locally installed model")
    rag_group.add_argument(
        "--rag",
        dest="use_rag",
        action="store_true",
        default=None,
        help="Force enable TF-IDF RAG semantic retrieval layer.",
    )
    rag_group.add_argument(
        "--no-rag",
        dest="use_rag",
        action="store_false",
        default=None,
        help="Disable RAG semantic retrieval; reason over all findings.",
    )

    parser.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help="Export final confirmed chains, findings, curl PoCs, and metrics as JSON.",
    )
    parser.add_argument(
        "--summary-only", action="store_true",
        help="Keep the final CLI summary aggregate-only; if --output is set, export aggregate JSON only.",
    )
    parser.add_argument(
        "--verbose-report", action="store_true",
        help="Show the full technical findings and validation details in the terminal.",
    )
    parser.add_argument(
        "--benchmark-labels", metavar="FILE",
        help="Read expected chain-family labels for this target for benchmark scoring.",
    )
    parser.add_argument(
        "--profile",
        default=os.getenv("APP_PROFILE", "auto"),
        metavar="NAME_OR_FILE",
        help="auto (default), a built-in profile name, or a local JSON/YAML profile file.",
    )
    parser.add_argument(
        "--reasoning-mode",
        choices=("hybrid", "fallback", "llm"),
        default=os.getenv("REASONING_MODE", "hybrid"),
        help="Set default model use for advisory proposals; executable chain plans remain deterministic.",
    )
    adaptive_group = parser.add_mutually_exclusive_group()
    adaptive_group.add_argument(
        "--adaptive", dest="adaptive", action="store_true", default=None,
        help="Execute workflows step by step and update live findings after each response.",
    )
    adaptive_group.add_argument(
        "--no-adaptive", dest="adaptive", action="store_false", default=None,
        help="Use the batch validator instead of the adaptive workflow executor.",
    )
    parser.add_argument("--continuation-policy", choices=("llm", "deterministic"), default="llm",
                        help="Request an adaptive continuation policy; the main live pipeline uses deterministic continuation.")
    for name, help_text in (
        ("generation", "Use LLM for advisory finding proposals"),
        ("repair", "Record an LLM repair request. Main live validation keeps it disabled"),
        ("continuation", "Record an LLM continuation request. Main live validation keeps it disabled"),
    ):
        parser.add_argument(f"--use-llm-{name}", action=argparse.BooleanOptionalAction,
                            default=None, help=help_text + ". Default follows the reasoning mode.")

    parser.add_argument("--baseline", action="store_true",
                        help="Explicitly request an additional Nuclei comparison run.")
    return parser


def write_private_report(path, data):
    """Replace the destination only after a private, same-directory write succeeds."""
    from web_chain_cli.report_contract import prepare
    prepare(data)
    directory = os.path.dirname(os.path.abspath(path))
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=directory,
                                     delete=False) as stream:
        try:
            json.dump(data, stream, indent=2, allow_nan=False)
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
            os.replace(stream.name, path)
        finally:
            if os.path.exists(stream.name):
                os.unlink(stream.name)


def validation_configuration(*, adaptive, repair_with_llm, continuation_with_llm,
                             continuation_policy):
    """Describe requested validation settings and the settings the live CLI uses."""
    requested = {
        "adaptive": bool(adaptive),
        "repair_with_llm": bool(repair_with_llm),
        "continuation_with_llm": bool(continuation_with_llm),
        "continuation_policy": continuation_policy,
    }
    if adaptive:
        effective = {
            "adaptive": True,
            "repair_with_llm": False,
            "continuation_with_llm": False,
            "continuation_policy": "deterministic",
        }
    else:
        effective = {
            "adaptive": False,
            "repair_with_llm": False,
            "continuation_with_llm": False,
            "continuation_policy": "batch",
        }

    overrides = []
    if requested["repair_with_llm"] and not effective["repair_with_llm"]:
        overrides.append({
            "setting": "repair_with_llm",
            "requested": True,
            "effective": False,
            "reason": "LLM validation repair is disabled in the main live pipeline.",
        })
    if requested["continuation_with_llm"] and not effective["continuation_with_llm"]:
        overrides.append({
            "setting": "continuation_with_llm",
            "requested": True,
            "effective": False,
            "reason": "LLM validation continuation is disabled in the main live pipeline.",
        })
    if adaptive and requested["continuation_policy"] != effective["continuation_policy"]:
        overrides.append({
            "setting": "continuation_policy",
            "requested": requested["continuation_policy"],
            "effective": effective["continuation_policy"],
            "reason": "Adaptive validation uses deterministic assertion-based continuation.",
        })
    elif not adaptive and requested["continuation_policy"] != effective["continuation_policy"]:
        overrides.append({
            "setting": "continuation_policy",
            "requested": requested["continuation_policy"],
            "effective": effective["continuation_policy"],
            "reason": "Continuation policy is not applied when adaptive validation is disabled.",
        })
    return {"requested": requested, "effective": effective, "overrides": overrides}


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    parser = build_parser()
    args = parser.parse_args(argv)
    # A bare URL is the convenience entry point for the complete live run.
    # Explicit flags continue to provide control for partial or deterministic runs.
    bare_url_run = is_bare_url_run(argv, args)
    if bare_url_run:
        args.reasoning_mode = "hybrid"
        args.use_rag = True
        args.adaptive = True
        args.use_llm_generation = True
        args.use_llm_repair = True
        args.use_llm_continuation = True
    if os.getenv("SKIP_RECON", "").strip().lower() in ("true", "1", "yes"):
        parser.error("SKIP_RECON blocks live runs; unset it before starting the live pipeline.")
    start = time.monotonic()
    run_id = str(uuid4())

    # Determine effective target URL (CLI positional > CLI flag > .env TARGET_URL)
    target = args.target_pos or args.target_flag or TARGET_URL
    if not target or target.strip() == "":
        parser.print_help()
        print("\n[!] Error: No target URL specified via CLI or .env TARGET_URL.")
        sys.exit(1)

    target = target.strip()
    if not target.startswith("http://") and not target.startswith("https://"):
        target = "http://" + target
    try:
        scope = ScopeContract.load(args.scope) if args.scope else ScopeContract.for_target(target)
        scope.bind_run(run_id, target)
        scope.check_url(target)
        scope.check_active()
    except (OSError, ValueError, ScopeViolation) as exc:
        parser.error(f"Invalid scope contract: {exc}")
    profile_auto = str(args.profile).casefold() == "auto"
    try:
        profile_spec = get_profile("generic" if profile_auto else args.profile)
    except (OSError, ValueError, json.JSONDecodeError, yaml.YAMLError) as exc:
        parser.error(f"Invalid application profile: {exc}")
    try:
        scope.reserve_validation_requests(max(
            scope.validation_reserve_requests,
            validation_request_reserve(LIMITED_AUTOMATED_CHAIN_TYPES),
        ))
    except ValueError as exc:
        parser.error(f"Request budget cannot reserve enough space for chain validation: {exc}")
    imported_route_hints = []
    imported_artifact_stats = []
    passive_har_candidate_discovery = None
    try:
        for artifact in args.openapi:
            imported, stats = import_openapi(artifact, target)
            imported_route_hints.extend(imported)
            imported_artifact_stats.append(("OpenAPI", artifact, stats))
        for artifact in args.har:
            imported, stats = import_har(artifact, target)
            imported_route_hints.extend(imported)
            imported_artifact_stats.append(("HAR", artifact, stats))
        if args.har:
            passive_har_candidate_discovery = analyze_har_inputs(args.har, target)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        parser.error(f"Cannot import route artifact: {exc}")
    lab_oracle = None
    if args.lab_oracle:
        try:
            lab_oracle = LabOracle.load(args.lab_oracle)
            lab_oracle.check_target(target)
            if lab_oracle.target_origin not in scope.allowed_origins:
                parser.error("Lab oracle target origin is outside the configured scope allowlist")
        except (OSError, ValueError) as exc:
            parser.error(f"Invalid lab oracle configuration: {exc}")
    try:
        labels = load_labels(args.benchmark_labels, target, CHAIN_TYPES) if args.benchmark_labels else None
    except (OSError, ValueError) as exc:
        parser.error(f"Invalid benchmark labels: {exc}")

    # Ethical disclaimer check
    if not prompt_authorization(target, auto_agree=args.yes):
        sys.exit(1)

    # Scanners selection
    if args.aggressive:
        enabled_scanners = list(SUPPORTED_SCANNERS)
    elif args.scanners is not None:
        enabled_scanners = [s.strip().lower() for s in args.scanners.split(",") if s.strip()]
    elif bare_url_run:
        enabled_scanners = available_scanners()
        if not enabled_scanners:
            parser.error("No supported scanner binaries were found in PATH")
    else:
        enabled_scanners = ENABLED_SCANNERS
    enabled_scanners = list(dict.fromkeys(enabled_scanners))
    if not enabled_scanners or set(enabled_scanners) - {"nuclei", "katana", "ffuf", "arjun"}:
        parser.error("Expected a nonempty list of supported scanners")
    try:
        scope.check_scanners(enabled_scanners)
    except ValueError as exc:
        parser.error(f"Scanner selection exceeds scope: {exc}")
    if args.baseline and "nuclei" not in enabled_scanners:
        parser.error("--baseline requires Nuclei in the selected scanners")

    # Auth headers / cookies
    cookie_str = args.cookie or os.getenv("AUTH_COOKIE")
    initial_cookies = parse_cookie_string(cookie_str) if cookie_str else {}

    custom_headers = list(args.headers)
    if os.getenv("AUTH_HEADER"):
        custom_headers.append(os.getenv("AUTH_HEADER"))

    recon_headers = list(custom_headers)
    if cookie_str:
        recon_headers.append(f"Cookie: {cookie_str}")

    initial_headers = {}
    for h in custom_headers:
        if ":" in h:
            k, v = h.split(":", 1)
            initial_headers[k.strip()] = v.strip()

    # Confidence threshold
    confidence_thresh = args.confidence if args.confidence is not None else LLM_CONFIDENCE_THRESHOLD

    # RAG toggle
    use_rag = args.use_rag if args.use_rag is not None else AGENTIC_RAG_ENABLED
    use_adaptive = args.adaptive if args.adaptive is not None else os.getenv(
        "ADAPTIVE_WORKFLOW_ENABLED", "true"
    ).lower() in ("1", "true", "yes")
    mode_llm = args.reasoning_mode != "fallback"
    use_llm = mode_llm if args.use_llm_generation is None else args.use_llm_generation
    use_llm_repair = mode_llm if args.use_llm_repair is None else args.use_llm_repair
    use_llm_continuation = mode_llm if args.use_llm_continuation is None else args.use_llm_continuation
    validation_config = validation_configuration(
        adaptive=use_adaptive,
        repair_with_llm=use_llm_repair,
        continuation_with_llm=use_llm_continuation,
        continuation_policy=args.continuation_policy,
    )
    continuation_warning = None
    if use_adaptive and args.continuation_policy == "llm":
        continuation_warning = (
            "LLM continuation is disabled in the main live pipeline; "
            "deterministic assertion-based continuation is effective."
        )
        print(f"[!] {continuation_warning}")

    print(f"\n{'='*55}")
    print("  AUTOMATED WEB EXPLOIT CHAIN DISCOVERY TOOL")
    print(f"{'='*55}\n")
    print(f"Target:                   {target}")
    print(f"Active Scanners:          {', '.join(enabled_scanners)}")
    if bare_url_run:
        missing_scanners = [name for name in SUPPORTED_SCANNERS if name not in enabled_scanners]
        if missing_scanners:
            print(f"Unavailable Scanners:     {', '.join(missing_scanners)}")
    print(f"Advisory Confidence Threshold: {confidence_thresh}")
    print(f"RAG Reasoning Layer:      {'ENABLED (TF-IDF)' if use_rag else 'DISABLED'}")
    print(f"Adaptive Workflow:        {'ENABLED' if use_adaptive else 'DISABLED'}")
    print(f"Reasoning Mode:           {args.reasoning_mode}")
    print("Chain Planning:           Deterministic evidence/profile contracts")
    print("Validation Policy:        Automated, in-scope preflight")
    scope_summary = scope.summary()
    print(f"Run-wide request limit:   {scope_summary['total_http_request_budget']} requests at "
          f"{scope_summary['requests_per_second']} req/sec; "
          f"{scope_summary['validation_request_reserve']} reserved for chain validation")
    print(f"Run bounds:               {scope_summary['max_run_seconds']}s; "
          f"{scope_summary['max_response_bytes']} bytes/response; "
          f"{scope_summary['max_total_response_bytes']} response bytes total")
    print(f"Kill switch:              {scope.kill_switch_file} "
          "(create this file to stop active work)")
    if cookie_str:
        print("Session Authentication:   Active (credentials redacted)")
    print()

    # ── Step 1: Reconnaissance ──────────────────────────────────────
    print("[1/6] Running reconnaissance against target …")
    try:
        recon_paths = run_recon(target, enabled_scanners=enabled_scanners,
                                headers=recon_headers, scope=scope, run_id=run_id)
        if lab_oracle is not None:
            lab_oracle.bind_run(recon_paths.get("run_id", run_id))
        target_url = recon_paths.get("effective_url", target)
        scanner_status = recon_paths.get("scanner_status", {})
        if scanner_status:
            print("      Scanner outcomes: " + ", ".join(
                f"{name}={status}" for name, status in scanner_status.items()
            ))
        if recon_paths.get("nuclei"):
            print(f"      ✓ Nuclei output: {recon_paths['nuclei']}")
        if recon_paths.get("ffuf"):
            print(f"      ✓ ffuf output:   {recon_paths['ffuf']}")
        if recon_paths.get("katana"):
            print(f"      ✓ Katana output: {recon_paths['katana']}")
        if recon_paths.get("arjun"):
            print(f"      ✓ Arjun output:  {recon_paths['arjun']}")
        route_queue = recon_paths.get("route_queue", [])
        if route_queue:
            print(f"      ✓ Route queue: {len(route_queue)} same-scope route(s) shared across scanners")
        for name, coverage in recon_paths.get("scanner_route_coverage", {}).items():
            if coverage.get("status") != "disabled":
                print(f"      {name}: {len(coverage.get('targets_submitted', []))} route(s) submitted, "
                      f"{len(coverage.get('targets_skipped_due_to_budget', []))} skipped by budget; "
                      f"{len(coverage.get('targets_skipped_due_to_uncertainty', []))} skipped as uncertain; "
                      f"{len(coverage.get('targets_skipped_as_spa_fallback', []))} matched the SPA shell; "
                      f"{len(coverage.get('targets_skipped_as_static_resource', []))} static resource(s) excluded; "
                      f"{len(coverage.get('targets_rejected_not_found', []))} not found; "
                      f"{coverage.get('requests_recorded', 0)} request(s) recorded; "
                      f"scanner process {coverage.get('process_status', 'unknown')}")
    except Exception as e:
        print(f"      ✗ Recon failed: {e}")
        sys.exit(1)

    # ── Step 2: Normalize ───────────────────────────────────────────
    print("\n[2/6] Normalizing findings …")
    findings = normalize(
        nuclei_path=recon_paths.get("nuclei"),
        ffuf_path=recon_paths.get("ffuf"),
        katana_path=recon_paths.get("katana"),
        arjun_path=recon_paths.get("arjun"),
    )
    verified_spa_routes = recon_paths.get("verified_spa_routes", [])
    spa_verification = recon_paths.get("spa_fallback_verification", [])

    def spa_route_key(value):
        if not isinstance(value, str) or not value.strip():
            return None
        try:
            parsed = urllib.parse.urlsplit(urllib.parse.urljoin(target_url, value.strip()))
            route = urllib.parse.urlunsplit((parsed.scheme.lower(), parsed.netloc,
                                             parsed.path or "/", "", ""))
            scope.check_url(route)
            return route
        except (ValueError, ScopeViolation):
            return None

    spa_status_by_route = {
        route: str(item.get("status"))
        for item in spa_verification if isinstance(item, dict)
        for route in [spa_route_key(item.get("url"))] if route
    }
    if verified_spa_routes:
        findings = annotate_findings(deduplicate([*findings, *verified_spa_routes]))
    for finding in findings:
        if not isinstance(finding, dict) or not finding.get("spa_fallback"):
            continue
        finding["spa_fallback_routes"] = list(dict.fromkeys(
            route for value in finding.get("spa_fallback_routes", [])
            for route in [spa_route_key(value)] if route
        ))
        detail = dict(finding.get("detail")) if isinstance(finding.get("detail"), dict) else {}
        detail["route_verification"] = {
            str(route): spa_status_by_route[str(route)]
            for route in finding.get("spa_fallback_routes", [])
            if str(route) in spa_status_by_route
        }
        group_routes = [route for route in finding.get("spa_fallback_routes", [])
                        if isinstance(route, str)]
        unresolved = (len(detail["route_verification"]) < len(group_routes)
                      or any(status in {"pending_verification", "skipped_due_to_budget"}
                             for status in detail["route_verification"].values()))
        detail["verification_status"] = (
            "pending_verification" if unresolved else "verification_complete"
        )
        finding["detail"] = detail
    if imported_route_hints:
        findings = annotate_findings(deduplicate([*findings, *imported_route_hints]))
        print(f"      ✓ Added {len(imported_route_hints)} passive route hint(s) from supplied artifacts")
    if profile_auto:
        detected_profile = detect_profile(findings)
        args.profile = detected_profile or "generic"
        profile_spec = get_profile(args.profile)
        if detected_profile:
            print(f"      ✓ Automatically selected {detected_profile} profile from matching observed routes")
        else:
            print("      ✓ No built-in profile signature matched; using generic conventions")
    for artifact_kind, artifact_path, artifact_stats in imported_artifact_stats:
        safe_path = os.path.basename(str(artifact_path))
        imported_count = artifact_stats.get("routes_imported",
                         artifact_stats.get("same_origin_entries_imported", 0))
        ignored = artifact_stats.get("entries_skipped_for_origin", 0)
        detail = f"{artifact_kind} {safe_path}: {imported_count} route hint(s)"
        if ignored:
            detail += f", {ignored} out-of-origin entry/entries ignored"
        print(f"      Artifact input: {detail}")
    profile_route_findings = declared_profile_routes(
        findings, profile_spec, target_url,
    )
    if profile_route_findings:
        findings = annotate_findings([*findings, *profile_route_findings])
        print("      ✓ Added profile-declared route(s) absent from scanner output: "
              + ", ".join(str(item.get("value", "")) for item in profile_route_findings)
              + " (operator-declared; not scanner observations)")
    verified_spa_route_urls = {
        route for item in verified_spa_routes if isinstance(item, dict)
        for route in [spa_route_key(item.get("value"))] if route
    }
    unresolved_spa_statuses = {"same_as_target_shell", "pending_verification", "skipped_due_to_budget"}
    unresolved_spa_routes = {
        route for route, status in spa_status_by_route.items() if status in unresolved_spa_statuses
    }
    spa_fallback_routes = list(dict.fromkeys(
        str(route)
        for finding in findings
        if isinstance(finding, dict) and finding.get("spa_fallback")
        for route in finding.get("spa_fallback_routes", [])
        if isinstance(route, str) and route and str(route) not in verified_spa_route_urls
        and (not spa_status_by_route or str(route) in unresolved_spa_routes)
    ))
    if spa_fallback_routes:
        print(f"      ⚠ ffuf grouped {len(spa_fallback_routes)} paths with a repeated SPA fallback signature")
    if use_rag:
        for finding in findings:
            finding["guidance_sources"] = retrieve_guidance(
                "standalone", [finding], limit=2,
            )
    credential_vault = CredentialVault()
    credential_vault.capture(recon_paths.get("katana"), findings)
    print(f"      ✓ {len(findings)} normalized findings")
    if passive_har_candidate_discovery is not None:
        print(
            "      ✓ Passive HAR candidate analysis: "
            f"{passive_har_candidate_discovery['candidate_count']} candidate(s), "
            "kept separate from validation"
        )
    if not findings:
        print("      ⚠ No findings produced. Continuing to save an empty-result report.")

    # Advisory, in-memory PDDL-style planning. It never creates HTTP steps or
    # feeds planner actions into the validator.
    planner_report = build_live_planning_report(findings, target_url)
    planner_comparison = planner_report["comparison"]
    print(
        "      ✓ In-memory planner: "
        f"graph={planner_comparison['graph_chain_count']}, "
        f"pddl={planner_comparison['pddl_chain_count']}, "
        f"overlap={len(planner_comparison['overlap'])} "
        f"(states explored={planner_comparison['states_explored']})"
    )

    # ── Step 3: Reasoning (Pass 1 — entry-level chains only) ─────────
    has_initial_auth = has_authentication_context(initial_cookies, initial_headers)
    # The executable chain set is deliberately small. Its hypotheses and
    # steps are built from deterministic contracts, never model output.
    pass1_chains = list(LIMITED_AUTOMATED_CHAIN_TYPES)

    print(f"\n[3/6] Generating candidate exploit-chain hypotheses …")
    validation_events = []
    print(f"      Deterministic contract scope: {', '.join(pass1_chains)}")
    hypotheses, chain_contract_diagnostics = evaluate_deterministic_contracts(
        findings, profile=args.profile, target_chains=pass1_chains,
    )
    for diagnostic in chain_contract_diagnostics:
        if diagnostic["state"] != "abstained":
            continue
        missing = "; ".join(diagnostic.get("missing", [])) or "required evidence"
        print(f"      ⊘ {diagnostic['family']}: could not establish {missing}")
    candidate_test_document = {
        "status": "skipped", "candidate_count": 0, "candidates": [],
        "reason": "model-generated candidate recipes are advisory only in deterministic chain mode",
    }
    print("      Model-generated recipes are not executable chain hypotheses.")
    proposals, proposal_status = finding_first_proposals(findings, enabled=use_llm, use_rag=use_rag,
                                                        knowledge_method=args.knowledge_retrieval)
    attach_planner_context(proposals, planner_report)
    for proposal in proposals:
        proposal["outcome"] = "advisory_only"
    if use_rag and use_llm:
        print(f"      Finding-first knowledge ranking requested: {args.knowledge_retrieval}")
        if args.knowledge_retrieval == "hybrid":
            print("      Hybrid uses a local embedding model when available and otherwise uses BM25.")
    print(f"      Finding-first advisory proposals: {len(proposals)} ({proposal_status})")
    credential_vault.attach(hypotheses)
    credential_vault.clear()
    print(f"      ✓ {len(hypotheses)} hypotheses proposed")
    if args.verbose_report and not args.summary_only:
        for h in hypotheses:
            source_tag = f"[{h.source}|{h.confidence:.2f}]"
            print(f"        • [{h.chain_type}] {source_tag} {h.reasoning[:70]}…")

    # Finding-first proposals remain advisory. They do not receive a human
    # judgment or trigger requests in the automated validation pipeline.
    preflight_hypotheses = list(hypotheses)
    approved_hypotheses = automated_preflight_hypotheses(
        preflight_hypotheses, target_url, validation_events, scope=scope,
    )
    print(
        f"      ✓ Automated policy approved "
        f"{len(approved_hypotheses)}/"
        f"{len(preflight_hypotheses)} hypotheses"
    )

    def approve_step(hypothesis, index, step):
        return automated_approve_validation_step(
            hypothesis, index, step, target_url, validation_events, scope=scope,
        )

    # ── Step 4: Validation (Pass 1) ─────────────────────────────────
    print(f"\n[4/6] Validating automatically approved in-scope plans against ({target_url}) …")
    validate_fn = validate_all_adaptive if use_adaptive else validate_all
    validation_options = {
        "initial_headers": initial_headers,
        "initial_cookies": initial_cookies,
        "scope": scope,
        "approve_step": approve_step,
        "spa_fallback_routes": spa_fallback_routes,
    }
    if lab_oracle is not None:
        validation_options["lab_oracle"] = lab_oracle
    if use_adaptive:
        validation_options.update({
            "repair_with_llm": False,
            "continuation_with_llm": False,
            "profile": args.profile,
            "continuation_policy": "deterministic",
        })
    confirmed = validate_fn(approved_hypotheses, target_url, **validation_options)
    # Adaptive validation can reveal live routes, response markers, and
    # authentication hints that were not present in scanner output. Feed those
    # observations into the next reasoning pass.
    known_finding_keys = {
        (str(item.get("source")), str(item.get("value")), str(item.get("detail")))
        for item in findings
    }
    live_observations = []
    for hypothesis in hypotheses:
        for observation in hypothesis.findings_used:
            if observation.get("source") != "adaptive_validator":
                continue
            key = (str(observation.get("source")), str(observation.get("value")),
                   str(observation.get("detail")))
            if key not in known_finding_keys:
                live_observations.append(observation)
                known_finding_keys.add(key)
    if live_observations:
        findings.extend(live_observations)
        findings = annotate_findings(findings)
        print(f"      ✓ Added {len(live_observations)} live observations to the finding set")
    print(f"\n      ✓ {len(confirmed)} chains confirmed in Pass 1")
    if args.verbose_report and not args.summary_only:
        for c in confirmed:
            print(
                f"        • [{c.chain_type}] via {c.source} steps "
                f"(confidence={c.confidence:.2f})"
            )

    # ── Step 4.5: One-Shot Loop (post-exploitation authenticated re-scan) ──
    # If Pass 1 confirmed an auth bypass and captured a token/cookie,
    # run Katana once more *behind* that credential to discover protected
    # endpoints, then reason + validate post-auth chains (IDOR, JWT priv-esc).
    _AUTH_KEYS = {"token", "session_id", "sess", "PHPSESSID", "auth_token",
                  "access_token", "jwt", "cookie", "session"}

    # Keep each successful chain's credentials together. Combining tokens and
    # cookies from unrelated hypotheses can create an invalid hybrid session.
    acquired_candidates = []
    for c in confirmed:
        chain_context = {}
        principal_context = {
            key: value for key, value in (c.principal_context or {}).items()
            if key in {"principal_role", "principal_id"}
            and isinstance(value, (str, int)) and not isinstance(value, bool)
        }
        for key, val in c.extracted_context.items():
            if key.lower() in {k.lower() for k in _AUTH_KEYS} or "token" in key.lower() or "sess" in key.lower():
                chain_context[key] = val
        if chain_context:
            principal_context["available_session_variables"] = sorted(chain_context)
            acquired_candidates.append((c.confidence, c.chain_type, chain_context,
                                        principal_context))

    acquired_context = {}
    acquired_source = None
    acquired_principal_context = {}
    if acquired_candidates:
        _, acquired_source, acquired_context, acquired_principal_context = max(
            acquired_candidates,
            key=lambda item: (
                bool(item[3].get("principal_role") or item[3].get("principal_id")),
                item[0],
            ),
        )

    if acquired_context and not has_initial_auth and "katana" in enabled_scanners:
        print(f"\n      ┌─────────────────────────────────────────────────┐")
        print(f"      │  🔓 ONE-SHOT LOOP: Auth context confirmed!      │")
        print(f"      │  Running authenticated crawl + Pass 2 …         │")
        print(f"      └─────────────────────────────────────────────────┘")
        print(f"      Acquired credentials from {acquired_source}: {list(acquired_context.keys())}")

        # Build auth headers for the incremental crawl
        loop_headers = dict(initial_headers)
        loop_cookies = dict(initial_cookies)
        for key, val in acquired_context.items():
            if "token" in key.lower() or "jwt" in key.lower() or "auth" in key.lower():
                loop_headers["Authorization"] = f"Bearer {val}"
            else:
                loop_cookies[key] = str(val)

        # Incremental Katana crawl behind the captured cookie/token
        crawl_headers = []
        if loop_cookies:
            cookie_str_loop = "; ".join(f"{k}={v}" for k, v in loop_cookies.items())
            crawl_headers.append(f"Cookie: {cookie_str_loop}")
        for k, v in loop_headers.items():
            crawl_headers.append(f"{k}: {v}")

        incremental_output = os.path.join(
            recon_paths["run_dir"],
            "katana_pass2.jsonl",
        )
        print(f"      [loop] Running authenticated Katana crawl …")
        katana_result = run_katana(target_url, output_path=incremental_output,
                                  headers=crawl_headers, scope=scope)

        all_findings = list(findings)
        if katana_result:
            # Normalize new findings and merge (deduplicate by value)
            new_findings = normalize(katana_path=katana_result)
            existing_values = {f.get("value") for f in findings}
            novel = [f for f in new_findings if f.get("value") not in existing_values]
            print(f"      [loop] ✓ {len(new_findings)} findings from auth crawl, "
                  f"{len(novel)} are new")
            if novel:
                all_findings.extend(novel)
                findings = all_findings
        else:
            print(f"      [loop] ℹ Authenticated Katana crawl returned no results/skipped; evaluating existing findings")

        # Re-evaluate only contracts that Pass 1 could not bind. This keeps
        # the same chain from being proposed twice and keeps later findings
        # useful for contracts requiring authenticated discovery.
        existing_families = {hypothesis.chain_type for hypothesis in hypotheses}
        pass2_families = [family for family in LIMITED_AUTOMATED_CHAIN_TYPES
                          if family not in existing_families]
        print(f"      [loop] Rechecking remaining deterministic contracts: {pass2_families}")
        pass2_hypotheses, pass2_diagnostics = evaluate_deterministic_contracts(
            all_findings, profile=args.profile, target_chains=pass2_families,
        )
        chain_contract_diagnostics.extend(pass2_diagnostics)
        for diagnostic in pass2_diagnostics:
            if diagnostic["state"] == "abstained":
                missing = "; ".join(diagnostic.get("missing", [])) or "required evidence"
                print(f"      ⊘ {diagnostic['family']}: could not establish {missing}")
        for hypothesis in pass2_hypotheses:
            hypothesis.runtime_secrets.update(acquired_context)
        print(f"      [loop] ✓ {len(pass2_hypotheses)} Pass 2 hypotheses")
        hypotheses.extend(pass2_hypotheses)
        pass2_approved = automated_preflight_hypotheses(
            pass2_hypotheses, target_url, validation_events, scope=scope,
        )
        print(f"      [loop] ✓ Automated policy approved {len(pass2_approved)}/{len(pass2_hypotheses)} Pass 2 hypotheses")

        # Pass 2 validation with acquired session
        if pass2_approved:
            print(f"      [loop] Validating Pass 2 against {target_url} …")
            pass2_options = {
                "initial_headers": loop_headers,
                "initial_cookies": loop_cookies,
                "scope": scope,
                "approve_step": approve_step,
                "spa_fallback_routes": spa_fallback_routes,
            }
            if lab_oracle is not None:
                pass2_options["lab_oracle"] = lab_oracle
            if use_adaptive:
                pass2_options.update({
                    "repair_with_llm": False,
                    "continuation_with_llm": False,
                    "profile": args.profile,
                    "continuation_policy": "deterministic",
                })
            pass2_confirmed = validate_fn(pass2_approved, target_url, **pass2_options)
            print(f"      [loop] ✓ {len(pass2_confirmed)} Pass 2 chains confirmed")

            # Merge into main confirmed list (avoid duplicates)
            confirmed_types = {c.chain_type for c in confirmed}
            for c2 in pass2_confirmed:
                if c2.chain_type not in confirmed_types:
                    confirmed.append(c2)
                    confirmed_types.add(c2.chain_type)
                    if args.verbose_report and not args.summary_only:
                        print(f"        • [{c2.chain_type}] via {c2.source} "
                              f"(confidence={c2.confidence:.2f}) — NEW from Pass 2")
    elif acquired_context and has_initial_auth:
        print(f"\n      [loop] ℹ Auth context acquired but initial auth was provided — "
              f"skipping one-shot loop (post-auth chains already in Pass 1)")

    # Promote verified intermediate effects into the same finding stream as
    # scanner observations. This keeps a failed final assertion from hiding a
    # useful partial result and does not invent routes or challenge-specific
    # facts.
    findings = promote_partial_findings(
        annotate_findings(findings),
        [hypothesis.to_dict() for hypothesis in hypotheses],
    )
    if use_rag:
        for finding in findings:
            if not finding.get("guidance_sources"):
                finding["guidance_sources"] = retrieve_guidance(
                    "standalone", [finding], limit=2,
                )
    partial_count = sum(
        1 for hypothesis in hypotheses
        if hypothesis_outcome(hypothesis) == "partial"
    )

    finding_class_counts = _finding_class_counts(findings)
    coverage_gaps = _coverage_gaps(findings, hypotheses)

    print(f"\n      ✓ Total confirmed chains: {len(confirmed)}")

    if args.verbose_report and not args.summary_only:
        for hypothesis in hypotheses:
            if hypothesis.status != "confirmed":
                print(f"      [{hypothesis.status}] {hypothesis.chain_type}: {hypothesis.validation_reason}")

    # ── Step 5: Baseline ────────────────────────────────────────────
    baseline_count = None
    baseline_status = "disabled"
    health = validation_health(hypotheses)
    if args.baseline and (health["http_429"] or health["http_503"]):
        baseline_status = "skipped_backpressure"
        print("\n[5/6] Skipping comparison after an HTTP 429 or 503 response.")
    elif args.baseline:
        nuclei_status = scanner_status.get("nuclei")
        if nuclei_status in {"timed_out", "failed", "unavailable", "empty"}:
            baseline_status = "skipped_main_nuclei_incomplete"
            print("\n[5/6] Skipping baseline because the main Nuclei scan did not complete.")
        else:
            print("\n[5/6] Running requested baseline comparison …")
            baseline_path = None
            try:
                baseline_path = run_baseline(target_url, scope=scope)
                baseline_count = count_baseline(baseline_path)
                baseline_status = "completed"
            except Exception as exc:
                baseline_status = "failed"
                print(f"      Baseline failed ({type(exc).__name__})")
            finally:
                try:
                    remove_baseline_artifact(baseline_path)
                except OSError:
                    print("      Temporary baseline cleanup incomplete.")
    else:
        print("\n[5/6] Baseline comparison disabled.")

    # ── Step 6: Metrics & Reproducible PoC ───────────────────────────
    print("\n[6/6] Computing benchmark metrics …")
    if labels is not None and target_url != target:
        print("      Effective target differs from the labelled target. Benchmark scores omitted.")
        labels = None
    metrics = compute_metrics(hypotheses, labels, scanner_status)
    metrics["validation_health"] = health
    metrics["baseline_findings_count"] = baseline_count
    metrics["baseline_status"] = baseline_status
    metrics["partial_chains"] = partial_count
    metrics["finding_class_counts"] = finding_class_counts
    metrics["coverage_gaps"] = coverage_gaps
    metrics["scope"] = scope.summary()
    metrics["lab_oracle_enabled"] = lab_oracle is not None
    metrics["planner"] = planner_report["comparison"]
    metrics["validation_mode"] = "automated"
    metrics["validation_control_counts"] = {
        "hypotheses_approved": sum(
            item.get("kind") == "hypothesis" and item.get("action") == "auto_approve"
            for item in validation_events
        ),
        "hypotheses_held": sum(
            item.get("kind") == "hypothesis" and item.get("action") == "hold"
            for item in validation_events
        ),
        "steps_approved": sum(
            item.get("kind") == "validation_step" and item.get("action") == "auto_approve"
            for item in validation_events
        ),
        "steps_blocked": sum(
            item.get("kind") == "validation_step" and item.get("action") == "blocked_scope"
            for item in validation_events
        ),
    }
    # Keep the reasoning path visible in the terminal summary and JSON
    # metadata.  A reader can now tell whether a run used retrieval, an LLM,
    # or the deterministic fallback without inferring it from log lines.
    metrics["rag_enabled"] = use_rag
    metrics["llm_enabled"] = use_llm
    metrics["reasoning_mode"] = args.reasoning_mode
    metrics["chain_hypothesis_generation"] = "deterministic_contracts"
    metrics["automated_chain_families"] = list(LIMITED_AUTOMATED_CHAIN_TYPES)
    metrics["chain_contract_diagnostics"] = chain_contract_diagnostics
    metrics["continuation_policy"] = validation_config["effective"]["continuation_policy"]
    metrics["validation_configuration"] = validation_config
    metrics["finding_first_status"] = proposal_status
    metrics["spa_fallback_route_count"] = len(spa_fallback_routes)
    metrics["llm_controls"] = {
        "chain_hypothesis_generation": False,
        "candidate_recipe_execution": False,
        "finding_first_advisory": use_llm,
        "validation_repair": False,
        "validation_continuation": False,
        "requested_validation_repair": use_llm_repair,
        "requested_validation_continuation": use_llm_continuation,
    }
    metrics["continuation_warning"] = continuation_warning
    metrics["finding_first_proposals"] = len(proposals)
    if lab_oracle is not None:
        metrics["lab_oracle_target_id"] = lab_oracle.target_id
    from cascade.L2_belief import build_belief_state
    belief_state = build_belief_state(findings, hypotheses, scanner_status)
    metrics["belief_truth_counts"] = belief_state["truth_counts"]
    if args.verbose_report:
        print_report(metrics, baseline_count)

    # Print Proof-of-Concept curl commands for confirmed chains
    if confirmed and args.verbose_report and not args.summary_only:
        print("\n" + "=" * 55)
        print("  REPRODUCIBLE PROOF-OF-CONCEPT (PoC) CHAINS")
        print("=" * 55)
        for i, c in enumerate(confirmed, 1):
            print(f"\n[{i}] Chain: {c.chain_type} (source: {c.source}, confidence: {c.confidence:.2f})")
            print(f"    Reasoning: {c.reasoning}")
            print(f"    Reproducible Exploit Sequence:")
            for s_idx, s in enumerate(c.steps, 1):
                curl_cmd = step_to_curl(s, target_url)
                print(f"      Step {s_idx}: {s.get('note', '')}")
                print(f"        {curl_cmd}\n")

    from web_chain_cli.terminal_summary import render_summary
    print(render_summary(
        len(findings), scanner_status, metrics,
        [h.to_dict().get("outcome") or h.status for h in hypotheses],
        findings=findings, hypotheses=hypotheses, target=target_url,
        duration_seconds=time.monotonic() - start,
        summary_only=args.summary_only,
        belief_state=belief_state,
        planner_report=planner_report,
        validation_control_events=validation_events,
        proposals=proposals,
        color=sys.stdout.isatty() and "NO_COLOR" not in os.environ,
        verbose=args.verbose_report,
        report_file=args.output,
    ))

    # Optional export to JSON
    if args.output:
        # The startup snapshot only describes configured limits. Export the
        # final counter state so top-level scope agrees with metrics.scope.
        scope_summary = scope.summary()
        report_data = {
            "mode": "automated_live_pipeline",
            "schema_version": 3,
            "run_id": recon_paths.get("run_id", run_id),
            "duration_seconds": round(time.monotonic() - start, 2),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "scanner_status": scanner_status,
            "rag_enabled": use_rag,
            "adaptive_enabled": use_adaptive,
            "reasoning_mode": args.reasoning_mode,
            "chain_hypothesis_generation": "deterministic_contracts",
            "automated_chain_families": list(LIMITED_AUTOMATED_CHAIN_TYPES),
            "continuation_policy": metrics["continuation_policy"],
            "finding_first_status": proposal_status,
            "spa_fallback_route_count": len(spa_fallback_routes),
            "route_discovery": {
                "queued_route_count": len(recon_paths.get("route_queue", [])),
                "verified_spa_route_count": len(verified_spa_routes),
                "unverified_spa_route_count": len(spa_fallback_routes),
                "scanner_coverage": {
                    name: {
                        "status": details.get("status", "unknown"),
                        "process_status": details.get("process_status", "unknown"),
                        "targets_submitted_count": len(details.get("targets_submitted", [])),
                        "routes_submitted_count": len(details.get("targets_submitted", [])),
                        "targets_skipped_due_to_budget_count": len(
                            details.get("targets_skipped_due_to_budget", [])),
                        "skipped_due_to_budget_count": len(
                            details.get("targets_skipped_due_to_budget", [])),
                        "targets_skipped_due_to_uncertainty_count": len(
                            details.get("targets_skipped_due_to_uncertainty", [])),
                        "targets_skipped_as_spa_fallback_count": len(
                            details.get("targets_skipped_as_spa_fallback", [])),
                        "targets_rejected_not_found_count": len(
                            details.get("targets_rejected_not_found", [])),
                        "targets_skipped_as_static_resource_count": len(
                            details.get("targets_skipped_as_static_resource", [])),
                        "requests_recorded": details.get("requests_recorded", 0),
                        "per_route_scan_confirmation_available": details.get(
                            "per_route_scan_confirmation_available", False),
                        **({
                            "routes_submitted": details.get("targets_submitted", []),
                            "skipped_due_to_budget": details.get(
                                "targets_skipped_due_to_budget", []),
                            "skipped_due_to_uncertainty": details.get(
                                "targets_skipped_due_to_uncertainty", []),
                            "targets_submitted": details.get("targets_submitted", []),
                            "targets_skipped_due_to_budget": details.get(
                                "targets_skipped_due_to_budget", []),
                            "targets_skipped_due_to_uncertainty": details.get(
                                "targets_skipped_due_to_uncertainty", []),
                            "targets_skipped_as_spa_fallback": details.get(
                                "targets_skipped_as_spa_fallback", []),
                            "targets_rejected_not_found": details.get(
                                "targets_rejected_not_found", []),
                            "targets_skipped_as_static_resource": details.get(
                                "targets_skipped_as_static_resource", []),
                        } if not args.summary_only else {}),
                    }
                    for name, details in recon_paths.get("scanner_route_coverage", {}).items()
                },
                **({
                    "route_queue": recon_paths.get("route_queue", []),
                    "spa_fallback_verification": spa_verification,
                } if not args.summary_only else {}),
            },
            "validation_control": {
                "mode": "automated_scope_preflight",
                "events": validation_events,
            },
            "authenticated": has_initial_auth,
            "profile": args.profile,
            "profile_adapter": get_profile(args.profile).get("adapter", "generic"),
            "profile_fields_used": sorted(
                key for key, value in get_profile(args.profile).items()
                if key not in {"adapter", "route_aliases"} and value
            ),
            "observed_evidence": {
                "finding_count": len(findings),
                "sources": sorted({str(item.get("source", "unknown")) for item in findings}),
            },
            "findings_count": len(findings),
            "metrics": metrics,
            "scope": scope_summary,
            "planner": (
                planner_report if not args.summary_only else {
                    "schema_version": planner_report["schema_version"],
                    "status": planner_report["status"],
                    "objective": planner_report["objective"],
                    "semantics": planner_report["semantics"],
                    "comparison": planner_report["comparison"],
                    "invariants": planner_report["invariants"],
                }
            ),
            "belief_state": ({
                "schema_version": belief_state["schema_version"],
                "truth_counts": belief_state["truth_counts"],
                "hypothesis_count": len(belief_state["hypotheses"]),
            } if args.summary_only else belief_state),
        }
        if passive_har_candidate_discovery is not None:
            if args.summary_only:
                report_data["passive_har_candidate_discovery"] = {
                    key: passive_har_candidate_discovery[key]
                    for key in (
                        "schema_version", "status", "source", "profile_used",
                        "candidate_count", "incomplete_candidate_count",
                        "validation_eligible_candidate_count",
                        "validation_requests_dispatched", "validation_boundary",
                    )
                }
                report_data["passive_har_candidate_discovery"]["artifacts"] = [
                    {
                        key: artifact[key]
                        for key in ("artifact_name", "input_sha256", "observation_count",
                                    "operation_count", "resource_identity_evidence_count")
                    }
                    for artifact in passive_har_candidate_discovery["artifacts"]
                ]
            else:
                report_data["passive_har_candidate_discovery"] = passive_har_candidate_discovery
        if not args.summary_only:
            report_data.update({
                "target": target_url,
                "artifact_directory": recon_paths.get("run_dir"),
                "scanners_used": enabled_scanners,
                "authentication_context": {
                    "cookies": sorted(initial_cookies),
                    "headers": sorted(k for k in initial_headers if k.lower() in _AUTH_HEADER_NAMES),
                },
                "findings": findings,
                "finding_first_proposals": proposals,
                "hypotheses_proposed": [h.to_dict() for h in hypotheses],
                "search_candidate_generation": candidate_test_document,
                "chains_confirmed": [
                    {**c.to_dict(), "curl_pocs": [step_to_curl(s, target_url) for s in c.steps]}
                    for c in confirmed
                ],
            })
        if passive_har_candidate_discovery is not None:
            report_data = redact_har_routes_in_report(
                report_data, imported_route_hints, passive_har_candidate_discovery
            )
        try:
            write_private_report(args.output, report_data)
            print(f"\n[✓] Exported JSON report to: {args.output}")
        except Exception as e:
            print(f"\n[⚠] Failed to write report to {args.output}: {e}", file=sys.stderr)
            raise SystemExit(1) from None

    return confirmed, metrics


if __name__ == "__main__":
    main()
