"""Runs recon tools in a bounded worker pool and returns their output paths.
This is the single entry point main.py calls for the recon stage."""

import concurrent.futures
import hashlib
import os
import subprocess
import tempfile
import uuid
from urllib.parse import urljoin, urlsplit, urlunsplit
import requests
from config.scope import (
    RequestBudgetExhausted,
    ResponseLimitExceeded,
    ScopeDeadlineExceeded,
    ScannerRequestBudgetExhausted,
    ScopeContract,
    ScopeViolation,
    scoped_session,
)
from recon.nuclei_runner import run_nuclei
from recon.ffuf_runner import run_ffuf
from recon.katana_runner import run_katana
from recon.arjun_runner import run_arjun
from config.settings import (
    RAW_DIR,
    NUCLEI_OUTPUT,
    FFUF_OUTPUT,
    KATANA_OUTPUT,
    ARJUN_OUTPUT,
    ENABLED_SCANNERS,
)
from normalize.normalizer import normalize_ffuf, normalize_katana, normalize_nuclei


def _request_headers(headers: list[str] | dict | None) -> dict[str, str]:
    if isinstance(headers, dict):
        return {str(key): str(value) for key, value in headers.items()}
    parsed = {}
    for item in headers or []:
        if ":" in str(item):
            name, value = str(item).split(":", 1)
            parsed[name.strip()] = value.strip()
    return parsed


def _canonical_route(value: object, base_url: str, scope: ScopeContract) -> str | None:
    """Return a same-scope route with query values and fragments removed."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        joined = urljoin(base_url, value.strip())
        parsed = urlsplit(joined)
        if (parsed.scheme not in {"http", "https"} or not parsed.hostname
                or parsed.username is not None or parsed.password is not None
                or "{" in parsed.path or "}" in parsed.path):
            return None
        route = urlunsplit((parsed.scheme.lower(), parsed.netloc, parsed.path or "/", "", ""))
        scope.check_url(route)
        return route
    except (ValueError, ScopeViolation):
        return None


def _build_route_queue(target_url: str, findings: list[dict],
                       scope: ScopeContract) -> tuple[list[dict], list[str]]:
    """Build a deterministic same-origin route queue and SPA verification list."""
    routes: dict[str, dict] = {}
    pending_spa = set()

    def add(value, source, evidence, method="GET", reference_kind=None, media_type=None):
        route = _canonical_route(value, target_url, scope)
        if route is None:
            return
        entry = routes.setdefault(route, {
            "url": route, "methods": set(), "sources": set(), "evidence": set(),
            "reference_kinds": set(), "media_types": set(),
        })
        if isinstance(method, str) and method.upper() in {
                "GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}:
            entry["methods"].add(method.upper())
        entry["sources"].add(str(source))
        entry["evidence"].add(str(evidence))
        if isinstance(reference_kind, str) and reference_kind:
            entry["reference_kinds"].add(reference_kind.casefold())
        if isinstance(media_type, str) and media_type:
            entry["media_types"].add(media_type.split(";", 1)[0].strip().casefold())

    add(target_url, "supplied_target", "operator_supplied_target")
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        if finding.get("spa_fallback") or finding.get("type") == "spa_fallback_group":
            for value in finding.get("spa_fallback_routes", []):
                route = _canonical_route(value, target_url, scope)
                if route:
                    pending_spa.add(route)
            continue
        context = finding.get("response_context")
        if (finding.get("source") == "ffuf" and isinstance(context, dict)
                and context.get("status") == 200
                and str(context.get("media_type") or "").casefold() == "text/html"):
            route = _canonical_route(finding.get("value"), target_url, scope)
            if route:
                pending_spa.add(route)
            continue
        if (finding.get("type") not in {"endpoint", "discovered_endpoint", "hidden_endpoint"}
                and finding.get("source") != "nuclei"):
            continue
        detail = finding.get("detail") if isinstance(finding.get("detail"), dict) else {}
        source = str(finding.get("source", "unknown"))
        if source == "nuclei":
            evidence = "scanner_match"
        elif finding.get("type") == "discovered_endpoint":
            evidence = "route_reference"
        elif detail.get("verification") == "response differs from target shell":
            evidence = "response_differs_from_target_shell"
        else:
            evidence = "response_observed"
        add(
            finding.get("value"), source, evidence, detail.get("method", "GET"),
            reference_kind=detail.get("reference_kind"),
            media_type=context.get("media_type") if isinstance(context, dict) else None,
        )

    ordered = []
    for route in sorted(routes, key=lambda value: (value.casefold(), value)):
        entry = routes[route]
        ordered.append({"url": route, "methods": sorted(entry["methods"]),
                        "sources": sorted(entry["sources"]),
                        "evidence": sorted(entry["evidence"]),
                        "reference_kinds": sorted(entry["reference_kinds"]),
                        "media_types": sorted(entry["media_types"])})
    return ordered, sorted(pending_spa, key=lambda value: (value.casefold(), value))


_STATIC_REFERENCE_KINDS = frozenset({"script", "stylesheet"})
_STATIC_APPLICATION_SUBTYPES = frozenset({
    "javascript", "x-javascript", "ecmascript", "wasm",
})


def _is_static_resource_route(route: dict) -> bool:
    """Use observed resource semantics to omit non-endpoints from Arjun input.

    Unknown resource types stay eligible. This avoids route-name and extension
    guesses, and mixed evidence keeps the route eligible for parameter checks.
    """
    kinds = set(route.get("reference_kinds") or [])
    media_types = set(route.get("media_types") or [])
    static_kind_evidence = bool(kinds) and kinds.issubset(_STATIC_REFERENCE_KINDS)
    known_media = [value for value in media_types if "/" in value]
    static_media_evidence = bool(known_media) and all(
        value.split("/", 1)[0] in {"image", "audio", "video", "font"}
        or value == "text/css"
        or (value.split("/", 1)[0] == "application"
            and value.split("/", 1)[1] in _STATIC_APPLICATION_SUBTYPES)
        for value in known_media
    )
    conflicting_kind = bool(kinds) and not static_kind_evidence
    conflicting_media = bool(known_media) and not static_media_evidence
    has_static_evidence = static_kind_evidence or static_media_evidence
    return has_static_evidence and not conflicting_kind and not conflicting_media


def _available_scanner_targets(scope: ScopeContract) -> int:
    if scope.max_total_http_requests is None:
        return 0
    return max(0, scope.max_total_http_requests - scope.request_count()
               - scope.validation_reserve_requests)


def _verify_spa_routes(routes: list[str], target_url: str,
                       headers: list[str] | dict | None,
                       scope: ScopeContract) -> tuple[list[dict], list[dict]]:
    """Compare suspected ffuf fallbacks with the target shell using bounded GETs."""
    if not routes:
        return [], []
    report = []
    verified = []
    # One request establishes the target shell baseline; each candidate needs
    # one additional request. Leave the configured validation reserve intact.
    target_cap = max(0, _available_scanner_targets(scope) - 1)
    selected, budget_skipped = routes[:target_cap], routes[target_cap:]
    report.extend({"url": route, "status": "skipped_due_to_budget"} for route in budget_skipped)
    if not selected:
        return verified, report

    def signature(response):
        body = response.content
        media = str(response.headers.get("Content-Type") or "").split(";", 1)[0].strip().casefold()
        return response.status_code, media, hashlib.sha256(body).hexdigest()

    with scoped_session(scope, "scanner:route_verification") as session:
        try:
            baseline_response = session.get(
                target_url, headers=_request_headers(headers), timeout=8,
                verify=True, allow_redirects=False,
            )
            baseline = signature(baseline_response)
        except RequestBudgetExhausted:
            report.extend({"url": route, "status": "skipped_due_to_budget"} for route in selected)
            return verified, report
        except ResponseLimitExceeded:
            report.extend({"url": route, "status": "pending_verification"} for route in selected)
            return verified, report
        except ScopeViolation:
            raise
        except requests.RequestException:
            report.extend({"url": route, "status": "pending_verification"} for route in selected)
            return verified, report
        for index, route in enumerate(selected):
            try:
                response = session.get(
                    route, headers=_request_headers(headers), timeout=8,
                    verify=True, allow_redirects=False,
                )
                observed = signature(response)
                status_code, media_type, body_hash = observed
                if status_code in {404, 410}:
                    state = "not_found"
                elif observed == baseline:
                    state = "same_as_target_shell"
                elif 200 <= status_code < 400 or status_code in {401, 403, 405}:
                    state = "verified_response"
                    verified.append({
                        "type": "endpoint", "value": route,
                        "source": "ffuf_route_verification",
                        "severity": "info",
                        "response_context": {"status": status_code, "media_type": media_type},
                        "detail": {"method": "GET", "verification": "response differs from target shell",
                                   "response_body_sha256": body_hash},
                    })
                else:
                    state = "pending_verification"
                report.append({"url": route, "status": state,
                               "response_status": status_code, "media_type": media_type})
            except RequestBudgetExhausted:
                report.extend({"url": item, "status": "skipped_due_to_budget"}
                              for item in selected[index:])
                break
            except ResponseLimitExceeded:
                report.append({"url": route, "status": "pending_verification"})
            except ScopeViolation:
                raise
            except (requests.RequestException, OSError, ValueError):
                report.append({"url": route, "status": "pending_verification"})
    return verified, report


def ensure_reachable_url(target_url: str, headers: list[str] | dict | None = None,
                         scope: ScopeContract | None = None) -> str:
    """Probe the supplied URL once. An explicit HTTPS target must pass TLS verification."""
    if not target_url.startswith("http://") and not target_url.startswith("https://"):
        target_url = "http://" + target_url
    scope = scope or ScopeContract.for_target(target_url)
    scope.check_url(target_url)

    request_headers = {}
    if isinstance(headers, dict):
        request_headers.update(headers)
    elif isinstance(headers, list):
        for item in headers:
            if ":" in str(item):
                name, value = str(item).split(":", 1)
                request_headers[name.strip()] = value.strip()

    try:
        with scoped_session(scope, "preflight") as session:
            response = session.get(target_url, timeout=5, verify=True, headers=request_headers,
                                   allow_redirects=False)
    except ScopeViolation:
        raise RuntimeError("Preflight request was blocked by the scope contract") from None
    except requests.RequestException:
        if target_url.startswith("https://"):
            raise RuntimeError("HTTPS preflight failed. Check the hostname, certificate trust "
                               "and connectivity before retrying.") from None
        return target_url

    if response.status_code in (301, 302, 303, 307, 308) and response.headers.get("Location"):
        target = urlsplit(target_url)
        destination = urlsplit(urljoin(target_url, response.headers["Location"]))
        default_port = 443 if target.scheme == "https" else 80
        target_port = default_port if target.port is None else target.port
        destination_port = default_port if destination.port is None else destination.port
        if (destination.scheme != target.scheme or destination.hostname != target.hostname
                or destination_port != target_port
                or destination.username is not None):
            raise RuntimeError("Preflight returned a redirect outside the requested origin. "
                               "Check the intended URL before retrying.")

    return target_url


def run_recon(target_url: str, enabled_scanners: list[str] | None = None,
              headers: list[str] | dict | None = None,
              scope: ScopeContract | None = None,
              run_id: str | None = None) -> dict:
    """Runs all enabled reconnaissance tools against target_url.

    Returns a dict mapping tool names to their raw output file paths
    (or None if a tool was skipped / unavailable).
    """
    active_scanners = [
        s.strip().lower()
        for s in (enabled_scanners if enabled_scanners is not None else ENABLED_SCANNERS)
    ]
    scope = scope or ScopeContract.for_target(target_url)
    scope.check_url(target_url)
    scope.check_scanners(active_scanners)
    os.makedirs(RAW_DIR, exist_ok=True)
    target_url = ensure_reachable_url(target_url, headers=headers, scope=scope)

    run_id = str(run_id or uuid.uuid4().hex)
    run_dir = tempfile.mkdtemp(prefix=f"run-{run_id}-", dir=RAW_DIR)
    output_paths = {
        "nuclei": os.path.join(run_dir, os.path.basename(NUCLEI_OUTPUT)),
        "ffuf": os.path.join(run_dir, os.path.basename(FFUF_OUTPUT)),
        "katana": os.path.join(run_dir, os.path.basename(KATANA_OUTPUT)),
        "arjun": os.path.join(run_dir, os.path.basename(ARJUN_OUTPUT)),
    }

    if os.getenv("SKIP_RECON", "false").lower() in ("true", "1"):
        out = {"effective_url": target_url, "run_id": run_id, "run_dir": run_dir,
               "scanner_status": {name: "not_run" for name in output_paths}}
        out.update({name: None for name in output_paths})
        print("      (SKIP_RECON is set; no run-scoped input artifacts were provided)")
        return out
    out = {"effective_url": target_url, "run_id": run_id, "run_dir": run_dir,
           "scanner_status": {}, **{name: None for name in output_paths}}

    # Preserve the requested order when running serially. The default worker
    # count is one; operators may explicitly raise RECON_CONCURRENCY.
    runner_by_name = {
        "katana": lambda: run_katana(target_url, output_path=output_paths["katana"],
                                     headers=headers, raise_errors=True, scope=scope),
        "ffuf": lambda: run_ffuf(target_url, output_path=output_paths["ffuf"],
                                  headers=headers, allow_partial=False, scope=scope),
    }
    arjun_selected = "arjun" in active_scanners
    nuclei_selected = "nuclei" in active_scanners
    runners = {name: runner_by_name[name] for name in ("katana", "ffuf")
               if name in active_scanners}

    def run_scanner(name, runner, scan_target=None):
        scan_target = scan_target or target_url
        scope.scanner_event("scanner_started", name, scan_target)
        try:
            result = runner()
        except Exception as exc:
            scope.scanner_event("scanner_finished", name, scan_target,
                                outcome=type(exc).__name__)
            raise
        scope.scanner_event("scanner_finished", name, scan_target,
                            outcome="output_available" if result else "unavailable")
        return result

    for name in output_paths:
        selected = name in runners or (name == "arjun" and arjun_selected) or (
            name == "nuclei" and nuclei_selected)
        out["scanner_status"][name] = "pending" if selected else "disabled"

    def record_result(scanner_name, result):
        if result:
            out[scanner_name] = result
            if not os.path.isfile(result):
                out["scanner_status"][scanner_name] = "missing_output"
            else:
                out["scanner_status"][scanner_name] = (
                    "completed" if os.path.getsize(result) else "empty"
                )
        else:
            out["scanner_status"][scanner_name] = "unavailable"

    if runners:
        max_workers = min(len(runners), max(1, int(os.getenv("RECON_CONCURRENCY", "1"))))
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_scanner = {
                executor.submit(run_scanner, name, fn): name for name, fn in runners.items()
            }
            for future in concurrent.futures.as_completed(future_to_scanner):
                scanner_name = future_to_scanner[future]
                try:
                    result = future.result()
                    record_result(scanner_name, result)
                except ScannerRequestBudgetExhausted:
                    out["scanner_status"][scanner_name] = "scanner_budget_exhausted"
                    print(f"      [{scanner_name}] stopped at the scanner request cap; "
                          "validation budget remains")
                except RequestBudgetExhausted:
                    out["scanner_status"][scanner_name] = "budget_exhausted"
                    print(f"      [{scanner_name}] stopped at the shared HTTP request budget")
                except subprocess.TimeoutExpired:
                    out["scanner_status"][scanner_name] = "timed_out"
                    print(f"      [{scanner_name}] timed out")
                except Exception as e:
                    out["scanner_status"][scanner_name] = (
                        "unavailable" if isinstance(e, (FileNotFoundError, RuntimeError))
                        and "not found" in str(e).lower() else "failed"
                    )
                    print(f"      [{scanner_name}] error ({type(e).__name__})")

    # Normalize the first discovery wave before routing endpoint evidence to
    # Nuclei and Arjun. Suspected ffuf SPA fallbacks are checked against the
    # target shell and only differing responses enter the executable queue.
    first_wave_findings = []
    if out.get("katana"):
        first_wave_findings.extend(normalize_katana(out["katana"]))
    if out.get("ffuf"):
        first_wave_findings.extend(normalize_ffuf(out["ffuf"]))
    route_queue, suspected_spa_routes = _build_route_queue(
        target_url, first_wave_findings, scope,
    )
    verified_spa_routes, spa_verification = _verify_spa_routes(
        suspected_spa_routes, target_url, headers, scope,
    )
    route_queue, _ = _build_route_queue(
        target_url, [*first_wave_findings, *verified_spa_routes], scope,
    )
    out["route_queue"] = route_queue
    out["verified_spa_routes"] = verified_spa_routes
    out["spa_fallback_verification"] = spa_verification
    out["scanner_route_coverage"] = {
        "nuclei": {"status": "disabled", "targets_submitted": [],
                   "targets_skipped_due_to_budget": [], "targets_skipped_due_to_uncertainty": [],
                   "targets_skipped_as_spa_fallback": [], "targets_rejected_not_found": [],
                   "targets_skipped_as_static_resource": [],
                   "requests_recorded": 0, "process_status": "not_run",
                   "per_route_scan_confirmation_available": False},
        "arjun": {"status": "disabled", "targets_submitted": [],
                  "targets_skipped_due_to_budget": [], "targets_skipped_due_to_uncertainty": [],
                  "targets_skipped_as_spa_fallback": [], "targets_rejected_not_found": [],
                  "targets_skipped_as_static_resource": [],
                  "requests_recorded": 0, "process_status": "not_run",
                  "per_route_scan_confirmation_available": False},
    }

    uncertain_spa_routes = [
        item["url"] for item in spa_verification
        if item.get("status") == "pending_verification"
    ]
    spa_fallback_routes = [
        item["url"] for item in spa_verification
        if item.get("status") == "same_as_target_shell"
    ]
    not_found_spa_routes = [
        item["url"] for item in spa_verification
        if item.get("status") == "not_found"
    ]
    budget_skipped_spa_routes = [
        item["url"] for item in spa_verification
        if item.get("status") == "skipped_due_to_budget"
    ]

    def candidate_routes(queue):
        available = _available_scanner_targets(scope)
        selected = queue[:available]
        skipped = queue[available:]
        return [item["url"] for item in selected], [item["url"] for item in skipped]

    def record_route_scanner_error(name, exc):
        if isinstance(exc, ScannerRequestBudgetExhausted):
            out["scanner_status"][name] = "scanner_budget_exhausted"
            print(f"      [{name}] stopped at the scanner request cap; validation budget remains")
        elif isinstance(exc, RequestBudgetExhausted):
            out["scanner_status"][name] = "budget_exhausted"
            print(f"      [{name}] stopped at the shared HTTP request budget")
        elif isinstance(exc, ScopeDeadlineExceeded):
            out["scanner_status"][name] = "run_deadline_exceeded"
            print(f"      [{name}] stopped at the run time limit")
        elif isinstance(exc, subprocess.TimeoutExpired):
            out["scanner_status"][name] = "timed_out"
            print(f"      [{name}] timed out")
        else:
            out["scanner_status"][name] = (
                "unavailable" if isinstance(exc, (FileNotFoundError, RuntimeError))
                and "not found" in str(exc).lower() else "failed"
            )
            print(f"      [{name}] error ({type(exc).__name__})")

    if nuclei_selected:
        submitted, skipped = candidate_routes(route_queue)
        coverage = out["scanner_route_coverage"]["nuclei"]
        coverage.update({"status": "skipped_due_to_budget" if not submitted else "pending",
                         "targets_submitted": submitted,
                         "targets_skipped_due_to_budget": sorted(set(skipped + budget_skipped_spa_routes)),
                         "targets_skipped_due_to_uncertainty": uncertain_spa_routes,
                         "targets_skipped_as_spa_fallback": spa_fallback_routes,
                         "targets_rejected_not_found": not_found_spa_routes,
                         "process_status": "not_started"})
        if submitted:
            requests_before = scope.request_count("scanner:nuclei")
            scope.scanner_event("scanner_started", "nuclei", target_url)
            try:
                result = run_nuclei(
                    target_url, output_paths["nuclei"], headers=headers,
                    allow_partial=False, target_urls=submitted, scope=scope,
                )
                scope.scanner_event("scanner_finished", "nuclei", target_url,
                                    outcome="output_available" if result else "unavailable")
                record_result("nuclei", result)
                coverage.update({"status": out["scanner_status"]["nuclei"],
                                 "requests_recorded": scope.request_count("scanner:nuclei") - requests_before,
                                 "process_status": "completed" if result else "unavailable"})
            except Exception as exc:
                scope.scanner_event("scanner_finished", "nuclei", target_url,
                                    outcome=type(exc).__name__)
                record_route_scanner_error("nuclei", exc)
                coverage["status"] = out["scanner_status"]["nuclei"]
                coverage["process_status"] = out["scanner_status"]["nuclei"]
                coverage["requests_recorded"] = scope.request_count("scanner:nuclei") - requests_before
        else:
            scope.scanner_event("scanner_skipped", "nuclei", target_url,
                                outcome="no_scanner_budget")
            out["scanner_status"]["nuclei"] = "skipped_due_to_budget"

    nuclei_findings = []
    if out.get("nuclei") and os.path.isfile(out["nuclei"]):
        nuclei_findings = normalize_nuclei(out["nuclei"])
    if nuclei_findings:
        route_queue, _ = _build_route_queue(
            target_url, [*first_wave_findings, *verified_spa_routes, *nuclei_findings], scope,
        )
        out["route_queue"] = route_queue

    if arjun_selected:
        static_resource_routes = [
            item["url"] for item in route_queue if _is_static_resource_route(item)
        ]
        arjun_queue = [
            item for item in route_queue if not _is_static_resource_route(item)
        ]
        submitted, skipped = candidate_routes(arjun_queue)
        coverage = out["scanner_route_coverage"]["arjun"]
        coverage.update({"status": "skipped_due_to_budget" if not submitted else "pending",
                         "targets_submitted": submitted,
                         "targets_skipped_due_to_budget": sorted(set(skipped + budget_skipped_spa_routes)),
                         "targets_skipped_due_to_uncertainty": uncertain_spa_routes,
                         "targets_skipped_as_spa_fallback": spa_fallback_routes,
                         "targets_rejected_not_found": not_found_spa_routes,
                         "targets_skipped_as_static_resource": static_resource_routes,
                         "process_status": "not_started"})
        if submitted:
            requests_before = scope.request_count("scanner:arjun")
            try:
                arjun_runner = lambda: run_arjun(
                    target_url, output_path=output_paths["arjun"], headers=headers,
                    raise_errors=True, target_urls=submitted, scope=scope,
                )
                result = run_scanner("arjun", arjun_runner, target_url)
                record_result("arjun", result)
                coverage.update({"status": out["scanner_status"]["arjun"],
                                 "requests_recorded": scope.request_count("scanner:arjun") - requests_before,
                                 "process_status": "completed" if result else "unavailable"})
            except Exception as exc:
                record_route_scanner_error("arjun", exc)
                coverage["status"] = out["scanner_status"]["arjun"]
                coverage["process_status"] = out["scanner_status"]["arjun"]
                coverage["requests_recorded"] = scope.request_count("scanner:arjun") - requests_before
        else:
            scope.scanner_event("scanner_skipped", "arjun", target_url,
                                outcome="no_scanner_budget")
            out["scanner_status"]["arjun"] = "skipped_due_to_budget"

    if scope.kill_switch_file is not None and scope.kill_switch_file.exists():
        raise ScopeViolation("Scope kill switch stopped the live run")

    return out


if __name__ == "__main__":
    from config.settings import TARGET_URL
    result = run_recon(TARGET_URL)
    print(f"Recon complete: {result}")
