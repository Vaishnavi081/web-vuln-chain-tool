"""Declarative scope checks and content-free audit events for live runs.

Python clients and scanner subprocesses share one request counter and rate
limiter. Scanners send requests through a local request-aware proxy.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import posixpath
import re
import secrets
import signal
import subprocess
import threading
import time
from urllib.parse import unquote, urlsplit
from uuid import uuid4

import yaml
from requests.adapters import HTTPAdapter
from requests import Session
from requests.exceptions import RequestException


SUPPORTED_SCANNERS = {"katana", "ffuf", "nuclei", "arjun"}
DEFAULT_SCANNER_RATES = {"katana": 5, "ffuf": 5, "nuclei": 20, "arjun": 5}
DEFAULT_TOTAL_HTTP_BUDGET = 300
DEFAULT_TOTAL_REQUESTS_PER_SECOND = 5.0
DEFAULT_MAX_RUN_SECONDS = 1800
DEFAULT_MAX_RESPONSE_BYTES = 8 * 1024 * 1024
DEFAULT_MAX_TOTAL_RESPONSE_BYTES = 64 * 1024 * 1024


class ScopeViolation(RequestException):
    """A request or scanner selection violates the active run scope."""


class RequestBudgetExhausted(ScopeViolation):
    """The shared run-wide HTTP request budget has been exhausted."""


class ScannerRequestBudgetExhausted(RequestBudgetExhausted):
    """Scanner traffic reached its cap while validation reserve remains."""


class ScopeDeadlineExceeded(ScopeViolation):
    """The configured wall-clock limit for this run was reached."""


class ResponseLimitExceeded(ScopeViolation):
    """A response exceeded a configured per-response or run-wide byte limit."""


def _origin(url: str) -> str:
    parsed = urlsplit(str(url))
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Scope URLs must use HTTP or HTTPS and include a hostname")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Credentials in target URLs are not allowed in scope contracts")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Scope URL contains an invalid port") from exc
    default_port = 443 if parsed.scheme == "https" else 80
    port = default_port if port is None else port
    host = parsed.hostname.encode("idna").decode("ascii").lower()
    if ":" in host:
        host = f"[{host}]"
    return f"{parsed.scheme.lower()}://{host}:{port}"


def _path(url: str) -> str:
    raw = urlsplit(url).path or "/"
    for _ in range(4):
        decoded = unquote(raw)
        if decoded == raw:
            break
        raw = decoded
    raw = raw.replace("\\", "/")
    normalized = posixpath.normpath("/" + raw.lstrip("/"))
    return normalized if normalized.startswith("/") else f"/{normalized}"


@dataclass
class ScopeContract:
    allowed_origins: frozenset[str]
    denied_paths: tuple[str, ...] = ()
    allowed_scanners: frozenset[str] | None = None
    scanner_rates: dict[str, int] = field(default_factory=lambda: dict(DEFAULT_SCANNER_RATES))
    max_total_http_requests: int | None = None
    requests_per_second: float | None = None
    validation_reserve_requests: int = 0
    max_run_seconds: int = DEFAULT_MAX_RUN_SECONDS
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES
    max_total_response_bytes: int = DEFAULT_MAX_TOTAL_RESPONSE_BYTES
    # Legacy aliases remain accepted by callers and version 1 scope files.
    max_python_http_requests: int | None = None
    python_requests_per_second: float | None = None
    kill_switch_file: Path | None = None
    audit_log_file: Path | None = None
    target_ca_bundle: Path | None = None
    run_id: str = field(default_factory=lambda: str(uuid4()))
    target_fingerprint: str | None = None
    _request_count: int = 0
    _response_bytes: int = 0
    _run_started_at: float = field(default_factory=time.monotonic, repr=False)
    _request_counts_by_component: dict[str, int] = field(default_factory=dict, repr=False)
    _request_ledger: list[dict] = field(default_factory=list, repr=False)
    _scanner_child_pids: dict[str, int] = field(default_factory=dict, repr=False)
    _next_request_at: float = 0.0
    _scanner_runs: list[dict] = field(default_factory=list, repr=False)
    _previous_hash: str = "0" * 64
    _audit_salt: bytes = field(default_factory=secrets.token_bytes, repr=False)
    _lock: threading.RLock = field(default_factory=threading.RLock, repr=False)
    _scanner_proxies: dict[str, object] = field(default_factory=dict, repr=False)
    _budget_exhausted: bool = False
    _scanner_budget_exhausted: bool = False

    def __post_init__(self):
        if self.target_fingerprint is None:
            scope_identity = "\n".join(sorted(self.allowed_origins))
            self.target_fingerprint = hashlib.sha256(scope_identity.encode()).hexdigest()[:16]
        if self.max_total_http_requests is None:
            self.max_total_http_requests = self.max_python_http_requests
        if self.max_python_http_requests is None:
            self.max_python_http_requests = self.max_total_http_requests
        if (self.max_total_http_requests is not None
                and self.max_python_http_requests is not None
                and self.max_total_http_requests != self.max_python_http_requests):
            raise ValueError("Legacy Python and total HTTP request budgets must match")
        if self.requests_per_second is None:
            self.requests_per_second = self.python_requests_per_second
        if self.python_requests_per_second is None:
            self.python_requests_per_second = self.requests_per_second
        if (self.requests_per_second is not None
                and self.python_requests_per_second is not None
                and self.requests_per_second != self.python_requests_per_second):
            raise ValueError("Legacy Python and total request rates must match")
        if type(self.max_run_seconds) is not int or self.max_run_seconds < 1:
            raise ValueError("max_run_seconds must be a positive integer")
        if type(self.max_response_bytes) is not int or self.max_response_bytes < 1:
            raise ValueError("max_response_bytes must be a positive integer")
        if (type(self.max_total_response_bytes) is not int
                or self.max_total_response_bytes < self.max_response_bytes):
            raise ValueError("max_total_response_bytes must be at least max_response_bytes")

    def bind_run(self, run_id: str, target: str) -> None:
        """Bind reports and request events to the concrete scoped target."""
        self.check_url(target)
        self.run_id = str(run_id)
        self.target_fingerprint = hashlib.sha256(_origin(target).encode()).hexdigest()[:16]

    @classmethod
    def for_target(cls, target: str) -> "ScopeContract":
        """Create a bounded default contract for exactly the CLI target origin.

        The kill-switch path is watched even while no file exists. Creating the
        file stops subsequent Python requests and terminates active scanner
        subprocesses at their next poll.
        """
        project_root = Path(__file__).resolve().parents[1]
        kill_value = os.environ.get("WEB_CHAIN_KILL_SWITCH_FILE")
        kill_path = Path(kill_value).expanduser().resolve() if kill_value else (
            project_root / "data" / "STOP_SCAN"
        )
        return cls(
            allowed_origins=frozenset({_origin(target)}),
            max_total_http_requests=DEFAULT_TOTAL_HTTP_BUDGET,
            requests_per_second=DEFAULT_TOTAL_REQUESTS_PER_SECOND,
            kill_switch_file=kill_path,
        )

    @classmethod
    def load(cls, filename: str | os.PathLike) -> "ScopeContract":
        path = Path(filename).expanduser().resolve()
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            raise ValueError(f"Could not read scope contract: {type(exc).__name__}") from None
        if not isinstance(data, dict) or data.get("version") != 1:
            raise ValueError("Scope contract must be a mapping with version: 1")
        origins = data.get("allowed_origins")
        if not isinstance(origins, list) or not origins or any(not isinstance(item, str) for item in origins):
            raise ValueError("Scope contract requires a nonempty allowed_origins list")
        for item in origins:
            parsed = urlsplit(item)
            if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
                raise ValueError("allowed_origins entries must be origins without paths or queries")
        allowed = frozenset(_origin(item) for item in origins)
        denied = data.get("denied_paths", [])
        if not isinstance(denied, list) or any(not isinstance(item, str) or not item.startswith("/")
                                               for item in denied):
            raise ValueError("denied_paths must be a list of absolute URL paths")
        for item in denied:
            parsed = urlsplit(f"http://scope.invalid{item}")
            if parsed.query or parsed.fragment:
                raise ValueError("denied_paths entries must not contain a query or fragment")
        scanners = data.get("allowed_scanners")
        if scanners is not None and (not isinstance(scanners, list)
                                     or any(not isinstance(item, str)
                                            or item not in SUPPORTED_SCANNERS for item in scanners)):
            raise ValueError("allowed_scanners contains an unsupported scanner")
        scanner_limits = data.get("scanner_limits", {})
        if not isinstance(scanner_limits, dict) or set(scanner_limits) - SUPPORTED_SCANNERS:
            raise ValueError("scanner_limits must map supported scanner names to limits")
        scanner_rates = dict(DEFAULT_SCANNER_RATES)
        for scanner, values in scanner_limits.items():
            if not isinstance(values, dict) or set(values) - {"requests_per_second"}:
                raise ValueError(f"scanner_limits.{scanner} supports only requests_per_second")
            rate = values.get("requests_per_second")
            if rate is not None and (type(rate) is not int or not 1 <= rate <= 1000):
                raise ValueError(f"scanner_limits.{scanner}.requests_per_second must be 1..1000")
            if rate is not None:
                scanner_rates[scanner] = rate
        limits = data.get("limits", {})
        if not isinstance(limits, dict):
            raise ValueError("limits must be a mapping")
        legacy_budget = limits.get("python_http_requests")
        budget = limits.get("total_http_requests", legacy_budget if legacy_budget is not None
                            else DEFAULT_TOTAL_HTTP_BUDGET)
        legacy_rate = limits.get("python_requests_per_second")
        rate = limits.get("requests_per_second", legacy_rate if legacy_rate is not None
                          else DEFAULT_TOTAL_REQUESTS_PER_SECOND)
        if "total_http_requests" in limits and legacy_budget is not None and budget != legacy_budget:
            raise ValueError("limits.total_http_requests and legacy python_http_requests must match")
        if "requests_per_second" in limits and legacy_rate is not None and rate != legacy_rate:
            raise ValueError("limits.requests_per_second and legacy python_requests_per_second must match")
        reserve = limits.get("validation_reserve_requests", 0)
        max_run_seconds = limits.get("max_run_seconds", DEFAULT_MAX_RUN_SECONDS)
        max_response_bytes = limits.get("max_response_bytes", DEFAULT_MAX_RESPONSE_BYTES)
        max_total_response_bytes = limits.get(
            "max_total_response_bytes", DEFAULT_MAX_TOTAL_RESPONSE_BYTES,
        )
        if type(budget) is not int or budget < 1:
            raise ValueError("limits.total_http_requests must be a positive integer")
        if type(rate) not in (float, int) or not 0 < rate <= 100:
            raise ValueError("limits.requests_per_second must be between 0 and 100")
        if type(reserve) is not int or reserve < 0 or reserve >= budget:
            raise ValueError("limits.validation_reserve_requests must be >= 0 and smaller than the total budget")
        if type(max_run_seconds) is not int or max_run_seconds < 1:
            raise ValueError("limits.max_run_seconds must be a positive integer")
        if type(max_response_bytes) is not int or max_response_bytes < 1:
            raise ValueError("limits.max_response_bytes must be a positive integer")
        if (type(max_total_response_bytes) is not int
                or max_total_response_bytes < max_response_bytes):
            raise ValueError("limits.max_total_response_bytes must be at least max_response_bytes")
        default_kill_switch = Path(__file__).resolve().parents[1] / "data" / "STOP_SCAN"
        kill_value = data.get("kill_switch_file", str(default_kill_switch))
        audit_value = data.get("audit_log_file")
        ca_value = data.get("target_ca_bundle")
        if kill_value is not None and (not isinstance(kill_value, str) or not kill_value.strip()):
            raise ValueError("kill_switch_file must be a nonempty path")
        if audit_value is not None and (not isinstance(audit_value, str) or not audit_value.strip()):
            raise ValueError("audit_log_file must be a nonempty path")
        if ca_value is not None and (not isinstance(ca_value, str) or not ca_value.strip()):
            raise ValueError("target_ca_bundle must be a nonempty path")
        base = path.parent
        kill_path = (base / kill_value).resolve() if isinstance(kill_value, str) else None
        audit_path = (base / audit_value).resolve() if isinstance(audit_value, str) else None
        ca_path = (base / ca_value).resolve() if isinstance(ca_value, str) else None
        if ca_path is not None and not ca_path.is_file():
            raise ValueError("target_ca_bundle must name a readable CA certificate file")
        if (path in {kill_path, audit_path, ca_path}
                or (kill_path and kill_path == audit_path)
                or (ca_path and ca_path in {kill_path, audit_path})):
            raise ValueError("Scope, audit, and kill-switch files must be distinct paths")
        contract = cls(
            allowed_origins=allowed,
            denied_paths=tuple(_path(f"http://scope.invalid{item}") for item in denied),
            allowed_scanners=frozenset(scanners) if scanners is not None else None,
            scanner_rates=scanner_rates,
            max_total_http_requests=budget,
            requests_per_second=float(rate) if rate is not None else None,
            validation_reserve_requests=reserve,
            max_run_seconds=max_run_seconds,
            max_response_bytes=max_response_bytes,
            max_total_response_bytes=max_total_response_bytes,
            kill_switch_file=kill_path,
            audit_log_file=audit_path,
            target_ca_bundle=ca_path,
        )
        contract._load_audit_head()
        return contract

    def _load_audit_head(self):
        if self.audit_log_file is None or not self.audit_log_file.exists():
            return
        try:
            rows = [json.loads(line) for line in self.audit_log_file.read_text(encoding="utf-8").splitlines()]
        except (OSError, json.JSONDecodeError):
            raise ValueError("Existing scope audit log is unreadable") from None
        previous = "0" * 64
        for row in rows:
            stored = row.get("event_hash") if isinstance(row, dict) else None
            payload = {key: value for key, value in row.items() if key != "event_hash"} if isinstance(row, dict) else None
            if not isinstance(payload, dict) or row.get("previous_hash") != previous:
                raise ValueError("Existing scope audit log has a broken hash chain")
            digest = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            if stored != digest:
                raise ValueError("Existing scope audit log has a broken hash chain")
            previous = digest
        self._previous_hash = previous

    def _audit(self, event: str, **fields):
        if self.audit_log_file is None:
            return
        with self._lock:
            payload = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event": event,
                **fields,
                "previous_hash": self._previous_hash,
            }
            digest = hashlib.sha256(json.dumps(payload, sort_keys=True,
                                               separators=(",", ":")).encode()).hexdigest()
            row = {**payload, "event_hash": digest}
            self.audit_log_file.parent.mkdir(parents=True, exist_ok=True)
            descriptor = os.open(self.audit_log_file, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "a", encoding="utf-8") as stream:
                stream.write(json.dumps(row, sort_keys=True) + "\n")
            self._previous_hash = digest

    @staticmethod
    def _path_id(url: str, salt: bytes) -> str:
        """Per-run opaque path reference for private audit events."""
        return hmac.new(salt, _path(url).encode("utf-8"), hashlib.sha256).hexdigest()[:16]

    def check_url(self, url: str) -> None:
        origin = _origin(url)
        if origin not in self.allowed_origins:
            self._audit("scope_denied", origin=origin,
                        path_id=self._path_id(url, self._audit_salt), reason="origin")
            raise ScopeViolation("Request origin is outside the configured scope")
        path = _path(url)
        if any(denied == "/" or path == denied or path.startswith(denied.rstrip("/") + "/")
               for denied in self.denied_paths):
            self._audit("scope_denied", origin=origin,
                        path_id=self._path_id(url, self._audit_salt), reason="denied_path")
            raise ScopeViolation("Request path is denied by the configured scope")

    def check_scanners(self, scanners: list[str]) -> None:
        if self.allowed_scanners is not None and not set(scanners).issubset(self.allowed_scanners):
            raise ValueError("Selected scanners exceed the configured scanner allowlist")

    @property
    def kill_switch_active(self) -> bool:
        return self.kill_switch_file is not None and self.kill_switch_file.exists()

    def check_active(self) -> None:
        if self.kill_switch_active:
            self._audit("kill_switch", component="pipeline")
            raise ScopeViolation("Scope kill switch is active")
        if time.monotonic() - self._run_started_at >= self.max_run_seconds:
            self._audit("run_deadline_exceeded", component="pipeline")
            raise ScopeDeadlineExceeded("Run wall-clock deadline exceeded")

    def record_response_bytes(self, count: int, response_bytes: int, component: str) -> None:
        """Account received response bytes and fail closed at either byte cap."""
        if type(count) is not int or count < 0 or type(response_bytes) is not int:
            raise ValueError("Response byte counts must be integers")
        with self._lock:
            self._response_bytes += count
            response_exceeded = response_bytes > self.max_response_bytes
            run_exceeded = self._response_bytes > self.max_total_response_bytes
            if response_exceeded or run_exceeded:
                reason = "per_response" if response_exceeded else "run_total"
                self._audit("response_byte_limit_exceeded", component=component,
                            reason=reason, response_bytes=response_bytes,
                            total_response_bytes=self._response_bytes)
                raise ResponseLimitExceeded(f"Response byte limit exceeded ({reason})")

    @staticmethod
    def _origin_pattern(origin: str) -> str:
        parsed = urlsplit(origin)
        default_port = 443 if parsed.scheme == "https" else 80
        host = parsed.hostname or ""
        if ":" in host:
            host = f"[{host}]"
        port = parsed.port
        host_part = re.escape(f"{parsed.scheme}://{host}")
        if port == default_port:
            host_part += f"(:{default_port})?"
        else:
            host_part += re.escape(f":{port}")
        return host_part + r"(/|$)"

    @staticmethod
    def _denied_path_pattern(path: str) -> str:
        fragments = []
        for char in path.rstrip("/"):
            if char == "/":
                fragments.append(r"(/|\\|%2f|%252f|%5c|%255c)")
                continue
            encoded = "".join(f"%{byte:02x}" for byte in char.encode("utf-8"))
            doubly_encoded = encoded.replace("%", "%25")
            if char.isspace():
                fragments.append(f"({encoded}|{doubly_encoded})")
            else:
                fragments.append(f"({re.escape(char)}|{encoded}|{doubly_encoded})")
        return "".join(fragments)

    def _denied_patterns(self) -> list[str]:
        return [
            (r"(?i)^" + self._origin_pattern(origin)[:-len(r"(/|$)")]
             + (r"(/.*|$)" if path == "/" else
                self._denied_path_pattern(path) + r"(/|\\|%2f|%252f|%5c|%255c|$)"))
            for origin in sorted(self.allowed_origins)
            for path in self.denied_paths
        ]

    def scanner_args(self, scanner: str, target: str) -> list[str]:
        """Return tool flags for the shared rate, meter, and URL-scope controls."""
        self.check_url(target)
        if scanner not in SUPPORTED_SCANNERS:
            raise ValueError(f"Unsupported scanner: {scanner}")
        proxy = self.scanner_proxy_url(scanner)
        args = []
        rate = self.scanner_rates.get(scanner)
        if rate is not None:
            rate_flag = {"katana": "-rl", "ffuf": "-rate",
                         "nuclei": "-rate-limit", "arjun": "--rate-limit"}[scanner]
            args.extend([rate_flag, str(rate)])
        if scanner == "katana":
            args.extend(["-proxy", proxy])
            args.extend(["-duc", "-dr", "-ns"])
            args.extend([item for origin in sorted(self.allowed_origins)
                         for item in ("-cs", self._origin_pattern(origin))])
            args.extend([item for pattern in self._denied_patterns()
                         for item in ("-cos", pattern)])
        elif scanner == "nuclei":
            args.extend(["-p", proxy, "-pi", "-pt", "http"])
            # The default template runner does not crawl. Keep redirect following off.
            args.extend([
                "-dr", "-duc",
                # Keep the default pass bounded to high-signal families that
                # have corresponding chain logic.  The previous broad tag
                # union selected nearly the entire catalog and routinely hit
                # RECON_TIMEOUT before producing useful results.
                "-severity", "critical,high",
                "-tags", "sqli,ssrf,xxe,idor,bola,authz,cors,csrf,jwt,redirect,auth,bypass,exposure,ssti,upload",
            ])
        elif scanner == "arjun":
            args.append("--disable-redirects")
        elif scanner == "ffuf":
            args.extend(["-x", proxy])
        return args

    def scanner_proxy_url(self, scanner: str) -> str:
        """Start or return the request-aware local proxy for one scanner."""
        if scanner not in SUPPORTED_SCANNERS:
            raise ValueError(f"Unsupported scanner: {scanner}")
        if self.max_total_http_requests is None:
            raise ScopeViolation(
                "External scanners require a finite total_http_requests budget"
            )
        if self.requests_per_second is None or self.requests_per_second <= 0:
            raise ScopeViolation("External scanners require a finite requests_per_second limit")
        with self._lock:
            proxy = self._scanner_proxies.get(scanner)
            if proxy is None:
                from web_chain_cli.metered_proxy import MeteredRequestProxy
                proxy = MeteredRequestProxy(self, f"scanner:{scanner}")
                self._scanner_proxies[scanner] = proxy
            return proxy.url

    def scanner_proxy_environment(self, scanner: str) -> dict[str, str]:
        """Environment used by scanner HTTP libraries for proxy and CA trust."""
        self.scanner_proxy_url(scanner)
        with self._lock:
            proxy = self._scanner_proxies[scanner]
            return proxy.environment()

    def close_scanner_proxies(self):
        with self._lock:
            proxies = list(self._scanner_proxies.values())
            self._scanner_proxies.clear()
        for proxy in proxies:
            proxy.close()

    def close_scanner_proxy(self, scanner: str):
        with self._lock:
            proxy = self._scanner_proxies.pop(scanner, None)
        if proxy is not None:
            proxy.close()

    @property
    def budget_exhausted(self) -> bool:
        return self._budget_exhausted

    @property
    def scanner_budget_exhausted(self) -> bool:
        return self._scanner_budget_exhausted

    def reserve_validation_requests(self, count: int):
        if type(count) is not int or count < 0:
            raise ValueError("Validation request reserve must be a nonnegative integer")
        if (self.max_total_http_requests is None
                or count + 1 >= self.max_total_http_requests):
            raise ValueError(
                "Total HTTP budget must cover preflight, scanner discovery, and the validation reserve"
            )
        with self._lock:
            if self._request_count:
                raise ValueError("Validation request reserve must be set before network activity")
            self.validation_reserve_requests = count

    def mark_budget_exhausted(self):
        with self._lock:
            if not self._budget_exhausted:
                self._budget_exhausted = True
                self._audit("budget_exhausted", component="run")

    def request_count(self, component: str | None = None) -> int:
        with self._lock:
            if component is None:
                return self._request_count
            return self._request_counts_by_component.get(component, 0)

    def run_scanner_process(self, command: list[str], *, scanner: str, target: str,
                            timeout: float | None, check: bool = True):
        """Run a child scanner while polling the kill switch and wall timeout."""
        self.check_active()
        self.scanner_event("scanner_process_started", scanner, target)
        started = time.monotonic()
        try:
            environment = os.environ.copy()
            environment.update(self.scanner_proxy_environment(scanner))
            process = subprocess.Popen(command, start_new_session=(os.name == "posix"),
                                       env=environment)
        except OSError as exc:
            elapsed = round(time.monotonic() - started, 3)
            with self._lock:
                self._scanner_runs.append({
                    "scanner": scanner, "outcome": type(exc).__name__,
                    "elapsed_seconds": elapsed,
                })
            self._audit("scanner_process_finished", scanner=scanner,
                        outcome=type(exc).__name__)
            self.close_scanner_proxy(scanner)
            raise

        with self._lock:
            self._scanner_child_pids[scanner] = process.pid

        def stop_process():
            try:
                if os.name == "posix":
                    os.killpg(process.pid, signal.SIGTERM)
                else:
                    process.terminate()
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                if os.name == "posix":
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except PermissionError:
                        process.kill()
                else:
                    process.kill()
                process.wait()
            except (ProcessLookupError, PermissionError):
                if process.poll() is None:
                    try:
                        process.terminate()
                        process.wait(timeout=2)
                    except (OSError, subprocess.TimeoutExpired):
                        process.kill()
                        process.wait()

        try:
            while process.poll() is None:
                if self.budget_exhausted:
                    self._audit("scanner_terminated", scanner=scanner,
                                reason="request_budget_exhausted")
                    stop_process()
                    raise RequestBudgetExhausted("Total HTTP request budget exhausted")
                if self.scanner_budget_exhausted:
                    self._audit("scanner_terminated", scanner=scanner,
                                reason="scanner_request_budget_exhausted")
                    stop_process()
                    raise ScannerRequestBudgetExhausted(
                        "Scanner request budget exhausted; validation reserve remains"
                    )
                if self.kill_switch_active:
                    self._audit("scanner_terminated", scanner=scanner, reason="kill_switch")
                    stop_process()
                    raise ScopeViolation("Scope kill switch terminated the active scanner")
                if time.monotonic() - self._run_started_at >= self.max_run_seconds:
                    self._audit("scanner_terminated", scanner=scanner,
                                reason="run_deadline_exceeded")
                    stop_process()
                    raise ScopeDeadlineExceeded("Run wall-clock deadline exceeded")
                if timeout is not None and time.monotonic() - started >= timeout:
                    stop_process()
                    raise subprocess.TimeoutExpired(command, timeout)
                time.sleep(0.2)
        except Exception as exc:
            elapsed = round(time.monotonic() - started, 3)
            with self._lock:
                self._scanner_runs.append({
                    "scanner": scanner,
                    "outcome": type(exc).__name__,
                    "elapsed_seconds": elapsed,
                })
            self._audit("scanner_process_finished", scanner=scanner,
                        outcome=type(exc).__name__)
            raise
        finally:
            return_code = process.poll()
            if return_code is None:
                stop_process()
            with self._lock:
                self._scanner_child_pids.pop(scanner, None)
            self.close_scanner_proxy(scanner)

        elapsed = round(time.monotonic() - started, 3)
        result = subprocess.CompletedProcess(command, process.returncode)
        if self.budget_exhausted:
            raise RequestBudgetExhausted("Total HTTP request budget exhausted")
        if self.scanner_budget_exhausted:
            raise ScannerRequestBudgetExhausted(
                "Scanner request budget exhausted; validation reserve remains"
            )
        outcome = "completed" if not result.returncode else "exit_nonzero"
        with self._lock:
            self._scanner_runs.append({
                "scanner": scanner,
                "outcome": outcome,
                "return_code": result.returncode,
                "elapsed_seconds": elapsed,
            })
        self._audit("scanner_process_finished", scanner=scanner,
                    outcome=outcome,
                    return_code=result.returncode)
        if check and result.returncode:
            raise subprocess.CalledProcessError(result.returncode, command)
        return result

    def _sleep_interruptible(self, delay: float, component: str) -> None:
        deadline = time.monotonic() + delay
        while True:
            if self.kill_switch_active:
                self._audit("kill_switch", component=component)
                raise ScopeViolation("Scope kill switch is active")
            if time.monotonic() - self._run_started_at >= self.max_run_seconds:
                self._audit("run_deadline_exceeded", component=component)
                raise ScopeDeadlineExceeded("Run wall-clock deadline exceeded")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            time.sleep(min(0.2, remaining))

    @staticmethod
    def _request_failure_outcome(exc: Exception) -> str:
        if isinstance(exc, RequestBudgetExhausted):
            return "budget_stop"
        if isinstance(exc, ScopeViolation):
            message = str(exc).casefold()
            if "outside" in message or "denied" in message:
                return "scope_denied"
            return "cancelled"
        if isinstance(exc, ScopeDeadlineExceeded):
            return "cancelled"
        return "error"

    def _request_event(self, request_id: str, event: str, method: str, url: str,
                       component: str, *, outcome: str, bytes_in: int = 0,
                       bytes_out: int = 0, status_code: int | None = None,
                       error: str | None = None):
        actor = component if component.startswith("scanner:") else "python"
        fields = {
            "run_id": self.run_id,
            "target_fingerprint": self.target_fingerprint,
            "request_id": request_id,
            "event": event,
            "lifecycle": {
                "request_attempted": "attempted",
                "request_dispatched": "dispatched",
                "request_completed": "completed",
            }.get(event),
            "actor": actor,
            "component": component,
            "method": method.upper(),
            "url_or_route": f"{_origin(url)}{_path(url)}",
            "outcome": outcome,
            "bytes_in": bytes_in,
            "bytes_out": bytes_out,
            "counts_toward_budget": event == "request_dispatched",
            "ts": datetime.now(timezone.utc).isoformat(),
        }
        if component.startswith("scanner:"):
            child_pid = self._scanner_child_pids.get(component.split(":", 1)[1])
            if child_pid is not None:
                fields["scanner_child_pid"] = child_pid
        if status_code is not None:
            fields["status_code"] = status_code
        if error is not None:
            fields["error"] = error
        with self._lock:
            if event == "request_blocked":
                for previous in reversed(self._request_ledger):
                    if (previous["request_id"] == request_id
                            and previous["lifecycle"] == "attempted"):
                        previous["outcome"] = outcome
                        previous["error"] = error or "request_blocked"
                        previous["blocked_ts"] = fields["ts"]
                        break
            else:
                self._request_ledger.append(fields)
        self._audit(event, request_id=request_id, actor=actor, component=component,
                    method=method.upper(), origin=_origin(url),
                    path_id=self._path_id(url, self._audit_salt), outcome=outcome,
                    bytes_in=bytes_in, bytes_out=bytes_out,
                    **({"status_code": status_code} if status_code is not None else {}),
                    **({"error": error} if error is not None else {}))

    def _before_request(self, method: str, url: str, component: str,
                        request_bytes: int = 0) -> str:
        request_id = str(uuid4())
        self._request_event(request_id, "request_attempted", method, url, component,
                            outcome="ok", bytes_out=request_bytes)
        try:
            self._admit_request(method, url, component, request_id, request_bytes)
        except Exception as exc:
            self._request_event(request_id, "request_blocked", method, url, component,
                                outcome=self._request_failure_outcome(exc),
                                bytes_out=request_bytes, error=type(exc).__name__)
            raise
        return request_id

    def _admit_request(self, method: str, url: str, component: str,
                       request_id: str, request_bytes: int):
        self.check_url(url)
        with self._lock:
            if self.kill_switch_active:
                self._audit("kill_switch", component=component)
                raise ScopeViolation("Scope kill switch is active")
            if time.monotonic() - self._run_started_at >= self.max_run_seconds:
                self._audit("run_deadline_exceeded", component=component)
                raise ScopeDeadlineExceeded("Run wall-clock deadline exceeded")
            if self._budget_exhausted:
                raise RequestBudgetExhausted("Total HTTP request budget exhausted")
            if (self.max_total_http_requests is not None
                    and self._request_count >= self.max_total_http_requests):
                self._budget_exhausted = True
                self._audit("budget_exhausted", component=component)
                raise RequestBudgetExhausted("Total HTTP request budget exhausted")
            if (component.startswith("scanner:")
                    and self.max_total_http_requests is not None
                    and self._request_count >= self.max_total_http_requests
                    - self.validation_reserve_requests):
                self._scanner_budget_exhausted = True
                self._audit("scanner_budget_exhausted", component=component,
                            reserve=self.validation_reserve_requests)
                raise ScannerRequestBudgetExhausted(
                    "Scanner request budget exhausted; validation reserve remains"
                )
            interval = (1.0 / self.requests_per_second if self.requests_per_second else 0.0)
        # Claim each start slot only after its wait completes. If a waiting
        # thread wakes late, the next caller recalculates from the actual start
        # time instead of inheriting a stale slot and creating a burst.
        while True:
            with self._lock:
                now = time.monotonic()
                delay = max(0.0, self._next_request_at - now)
                if delay <= 0:
                    self._next_request_at = now + interval
                    break
            self._sleep_interruptible(delay, component)
        with self._lock:
            if self.kill_switch_active:
                self._audit("kill_switch", component=component)
                raise ScopeViolation("Scope kill switch is active")
            if time.monotonic() - self._run_started_at >= self.max_run_seconds:
                self._audit("run_deadline_exceeded", component=component)
                raise ScopeDeadlineExceeded("Run wall-clock deadline exceeded")
            if self._budget_exhausted:
                raise RequestBudgetExhausted("Total HTTP request budget exhausted")
            if (self.max_total_http_requests is not None
                    and self._request_count >= self.max_total_http_requests):
                self._budget_exhausted = True
                self._audit("budget_exhausted", component=component)
                raise RequestBudgetExhausted("Total HTTP request budget exhausted")
            if (component.startswith("scanner:")
                    and self.max_total_http_requests is not None
                    and self._request_count >= self.max_total_http_requests
                    - self.validation_reserve_requests):
                self._scanner_budget_exhausted = True
                self._audit("scanner_budget_exhausted", component=component,
                            reserve=self.validation_reserve_requests)
                raise ScannerRequestBudgetExhausted(
                    "Scanner request budget exhausted; validation reserve remains"
                )
            self._request_count += 1
            self._request_counts_by_component[component] = (
                self._request_counts_by_component.get(component, 0) + 1
            )
            request_number = self._request_count
        origin = _origin(url)
        self._audit("request_started", component=component, method=method.upper(),
                    origin=origin, path_id=self._path_id(url, self._audit_salt),
                    request_number=request_number, request_id=request_id)
        self._request_event(request_id, "request_dispatched", method, url, component,
                            outcome="ok", bytes_out=request_bytes)

    def _after_request(self, request_id: str, component: str, url: str, method: str,
                       status_code: int | None = None, error: str | None = None,
                       bytes_in: int = 0, bytes_out: int = 0,
                       outcome: str | None = None):
        fields = {"component": component, "origin": _origin(url),
                  "path_id": self._path_id(url, self._audit_salt)}
        if status_code is not None:
            fields["status_code"] = status_code
        if error is not None:
            fields["error"] = error
        fields["request_id"] = request_id
        self._audit("request_finished", **fields)
        if outcome is None:
            outcome = "ok" if error is None else "error"
        self._request_event(request_id, "request_completed", method, url, component,
                            outcome=outcome, bytes_in=bytes_in, bytes_out=bytes_out,
                            status_code=status_code, error=error)

    def scanner_event(self, event: str, scanner: str, target: str, outcome: str | None = None):
        self.check_url(target)
        if event.endswith("started") and self.kill_switch_active:
            raise ScopeViolation("Scope kill switch is active")
        fields = {"scanner": scanner, "origin": _origin(target),
                  "path_id": self._path_id(target, self._audit_salt)}
        if outcome is not None:
            fields["outcome"] = outcome
        self._audit(event, **fields)

    def summary(self) -> dict:
        with self._lock:
            ledger_events = [dict(event) for event in self._request_ledger]
        request_phases: dict[str, set[str]] = {}
        for event in ledger_events:
            request_phases.setdefault(event["request_id"], set()).add(event["event"])
        event_by_request = {
            event["request_id"]: event for event in ledger_events
            if event["lifecycle"] == "attempted"
        }
        terminal_attempt_outcomes = {"scope_denied", "budget_stop", "rate_limited",
                                     "error", "cancelled"}
        ledger_complete = all(
            "request_attempted" in phases
            and (("request_dispatched" in phases and "request_completed" in phases)
                 or event_by_request.get(request_id, {}).get("outcome")
                 in terminal_attempt_outcomes)
            for request_id, phases in request_phases.items()
        )
        return {
            "allowed_origin_count": len(self.allowed_origins),
            "denied_path_count": len(self.denied_paths),
            "allowed_scanners": sorted(self.allowed_scanners) if self.allowed_scanners is not None else "all selected",
            "scanner_requests_per_second": dict(sorted(self.scanner_rates.items())),
            "total_http_requests": self._request_count,
            "total_http_request_budget": self.max_total_http_requests,
            "validation_request_reserve": self.validation_reserve_requests,
            "budget_exhausted": self._budget_exhausted,
            "scanner_budget_exhausted": self._scanner_budget_exhausted,
            "requests_per_second": self.requests_per_second,
            "max_run_seconds": self.max_run_seconds,
            "max_response_bytes": self.max_response_bytes,
            "max_total_response_bytes": self.max_total_response_bytes,
            "total_response_bytes": self._response_bytes,
            "request_counts_by_component": dict(sorted(self._request_counts_by_component.items())),
            "run_id": self.run_id,
            "target_fingerprint": self.target_fingerprint,
            "request_ledger_schema_version": 1,
            "request_ledger_status": "complete" if ledger_complete else "incomplete",
            "request_ledger_events": ledger_events,
            # Legacy report keys remain for consumers of version 1 reports.
            "python_http_requests": sum(
                count for component, count in self._request_counts_by_component.items()
                if not component.startswith("scanner:")
            ),
            "python_http_request_budget": self.max_total_http_requests,
            "python_requests_per_second": self.requests_per_second,
            "audit_log_enabled": self.audit_log_file is not None,
            "kill_switch_enabled": self.kill_switch_file is not None,
            "kill_switch_active": self.kill_switch_active,
            "scanner_runs": list(self._scanner_runs),
            "scanner_request_counts": {
                scanner: self._request_counts_by_component.get(f"scanner:{scanner}", 0)
                for scanner in sorted(SUPPORTED_SCANNERS)
            },
        }


class _BoundedResponseRaw:
    """Transparent raw-response adapter that accounts bytes as callers read."""

    def __init__(self, raw, policy: ScopeContract, component: str,
                 request_id: str, method: str, url: str, status_code: int,
                 bytes_out: int):
        self._raw = raw
        self._policy = policy
        self._component = component
        self._request_id = request_id
        self._method = method
        self._url = url
        self._status_code = status_code
        self._bytes_out = bytes_out
        self._response_bytes = 0
        self._completed = False

    def _finish(self, *, error: str | None = None, outcome: str | None = None):
        if self._completed:
            return
        self._completed = True
        self._policy._after_request(
            self._request_id, self._component, self._url, self._method,
            status_code=self._status_code, error=error,
            bytes_in=self._response_bytes, bytes_out=self._bytes_out,
            outcome=outcome,
        )

    def __getattr__(self, name):
        return getattr(self._raw, name)

    def stream(self, amt=65536, decode_content=None, **kwargs):
        try:
            for chunk in self._raw.stream(
                    amt=amt, decode_content=decode_content, **kwargs):
                self._response_bytes += len(chunk)
                self._policy.record_response_bytes(
                    len(chunk), self._response_bytes, self._component,
                )
                yield chunk
        except BaseException as exc:
            error = type(exc).__name__
            outcome = "cancelled" if isinstance(exc, GeneratorExit) else "error"
            self._finish(error=error, outcome=outcome)
            raise
        else:
            self._finish()

    def close(self):
        try:
            self._raw.close()
        finally:
            if not self._completed:
                self._finish(error="ResponseBodyNotFullyConsumed", outcome="cancelled")


class _ScopedAdapter(HTTPAdapter):
    def __init__(self, policy: ScopeContract, component: str):
        super().__init__(max_retries=0)
        self.policy = policy
        self.component = component

    def send(self, request, **kwargs):
        body = request.body
        if isinstance(body, str):
            request_bytes = len(body.encode("utf-8"))
        elif isinstance(body, (bytes, bytearray, memoryview)):
            request_bytes = len(body)
        else:
            request_bytes = 0
        request_id = self.policy._before_request(
            request.method, request.url, self.component, request_bytes=request_bytes,
        )
        try:
            response = super().send(request, **kwargs)
        except RequestException as exc:
            self.policy._after_request(
                request_id, self.component, request.url, request.method,
                error=type(exc).__name__, bytes_out=request_bytes,
            )
            raise
        bounded_raw = _BoundedResponseRaw(
            response.raw, self.policy, self.component, request_id, request.method,
            request.url, response.status_code, request_bytes,
        )
        response.raw = bounded_raw
        if self.policy.kill_switch_active:
            self.policy._audit("kill_switch", component=self.component)
            bounded_raw._finish(error="in_flight_kill_switch", outcome="cancelled")
            response.close()
            raise ScopeViolation("Scope kill switch activated during in-flight request")
        if request.method.upper() == "HEAD" or response.status_code in {204, 304}:
            bounded_raw._finish()
        return response


def scoped_session(policy: ScopeContract, component: str) -> Session:
    session = Session()
    if policy.target_ca_bundle is not None:
        session.verify = str(policy.target_ca_bundle)
    adapter = _ScopedAdapter(policy, component)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session
