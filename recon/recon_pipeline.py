"""Runs recon tools in a bounded worker pool and returns their output paths.
This is the single entry point main.py calls for the recon stage."""

import concurrent.futures
import json
import os
import subprocess
import tempfile
import uuid
from urllib.parse import parse_qsl, urljoin, urlsplit
import requests
from config.scope import ScopeContract, ScopeViolation, scoped_session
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


def _first_parameterized_url(target_url: str, output_paths: dict[str, str]) -> str | None:
    """Find one query-bearing URL from in-scope scanner output without logging it."""
    def has_query(value) -> bool:
        if not isinstance(value, str) or not value:
            return False
        try:
            return bool(parse_qsl(urlsplit(value).query, keep_blank_values=True))
        except ValueError:
            return False

    if has_query(target_url):
        return target_url
    for scanner in ("katana", "nuclei"):
        path = output_paths.get(scanner)
        if not path or not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8") as records:
                for line in records:
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    request = record.get("request") if isinstance(record, dict) else None
                    candidates = [
                        request.get("endpoint") if isinstance(request, dict) else None,
                        request.get("url") if isinstance(request, dict) else None,
                        record.get("endpoint") if isinstance(record, dict) else None,
                        record.get("url") if isinstance(record, dict) else None,
                        record.get("matched-at") if isinstance(record, dict) else None,
                    ]
                    candidate = next((value for value in candidates if has_query(value)), None)
                    if candidate:
                        return candidate
        except OSError:
            continue
    ffuf_path = output_paths.get("ffuf")
    if ffuf_path and os.path.isfile(ffuf_path):
        try:
            with open(ffuf_path, encoding="utf-8") as source:
                report = json.load(source)
            results = report.get("results", []) if isinstance(report, dict) else []
            candidate = next((item.get("url") for item in results
                              if isinstance(item, dict) and has_query(item.get("url"))), None)
            if candidate:
                return candidate
        except (OSError, json.JSONDecodeError):
            pass
    return None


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
              scope: ScopeContract | None = None) -> dict:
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

    run_id = uuid.uuid4().hex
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
        "nuclei": lambda: run_nuclei(target_url, output_paths["nuclei"],
                                     headers=headers, allow_partial=False, scope=scope),
        "arjun": lambda: run_arjun(target_url, output_path=output_paths["arjun"],
                                    headers=headers, raise_errors=True, scope=scope),
    }
    arjun_selected = "arjun" in active_scanners
    runners = {name: runner_by_name[name] for name in active_scanners
               if name in runner_by_name and name != "arjun"}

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
        out["scanner_status"][name] = (
            "pending" if name in runners or (name == "arjun" and arjun_selected) else "disabled"
        )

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
                except subprocess.TimeoutExpired:
                    out["scanner_status"][scanner_name] = "timed_out"
                    print(f"      [{scanner_name}] timed out")
                except Exception as e:
                    out["scanner_status"][scanner_name] = (
                        "unavailable" if isinstance(e, (FileNotFoundError, RuntimeError))
                        and "not found" in str(e).lower() else "failed"
                    )
                    print(f"      [{scanner_name}] error ({type(e).__name__})")

    if arjun_selected:
        if scope.kill_switch_active:
            raise ScopeViolation("Scope kill switch stopped the live run")
        arjun_target = _first_parameterized_url(target_url, output_paths)
        if arjun_target:
            try:
                arjun_runner = lambda: run_arjun(
                    arjun_target, output_path=output_paths["arjun"],
                    headers=headers, raise_errors=True, scope=scope,
                )
                record_result("arjun", run_scanner("arjun", arjun_runner, arjun_target))
            except subprocess.TimeoutExpired:
                out["scanner_status"]["arjun"] = "timed_out"
                print("      [arjun] timed out")
            except Exception as exc:
                out["scanner_status"]["arjun"] = (
                    "unavailable" if isinstance(exc, (FileNotFoundError, RuntimeError))
                    and "not found" in str(exc).lower() else "failed"
                )
                print(f"      [arjun] error ({type(exc).__name__})")
        else:
            out["scanner_status"]["arjun"] = "skipped_no_query_params"
            scope.scanner_event("scanner_skipped", "arjun", target_url,
                                outcome="no_query_parameters")
            print("      [arjun] skipped: no query-parameterized URL was observed")

    if scope.kill_switch_file is not None and scope.kill_switch_file.exists():
        raise ScopeViolation("Scope kill switch stopped the live run")

    return out


if __name__ == "__main__":
    from config.settings import TARGET_URL
    result = run_recon(TARGET_URL)
    print(f"Recon complete: {result}")
