"""Wraps the Nuclei CLI. Nuclei checks the target against thousands of
pre-written vulnerability/misconfiguration templates."""

import subprocess
import shutil
import os
import shlex
import tempfile
from config.settings import NUCLEI_OUTPUT, RECON_TIMEOUT
from config.scope import ScopeContract


def _nuclei_options() -> dict:
    """Parse a deliberately small, bounded subset of Nuclei's CLI flags."""
    raw = os.getenv(
        "NUCLEI_FLAGS",
        "-no-interactsh -severity critical,high,medium -rate-limit 10 -timeout 5 -retries 0",
    )
    tokens = shlex.split(raw)
    options = {"no_interactsh": True, "severity": "critical,high,medium",
               "rate_limit": "10", "timeout": "5", "retries": "0"}
    index = 0
    while index < len(tokens):
        flag = tokens[index]
        if flag == "-no-interactsh":
            index += 1
            continue
        if flag not in {"-severity", "-rate-limit", "-timeout", "-retries"} or index + 1 >= len(tokens):
            raise ValueError(f"Unsupported NUCLEI_FLAGS option: {flag}")
        value = tokens[index + 1]
        if flag == "-severity":
            levels = {part.strip().lower() for part in value.split(",")}
            if not levels or not levels.issubset({"info", "low", "medium", "high", "critical"}):
                raise ValueError("NUCLEI_FLAGS severity must use info, low, medium, high, critical")
            options["severity"] = ",".join(part.strip().lower() for part in value.split(","))
        else:
            minimum = 0 if flag == "-retries" else 1
            maximum = 3 if flag == "-retries" else (1000 if flag == "-rate-limit" else 30)
            if not value.isdigit() or not minimum <= int(value) <= maximum:
                raise ValueError(f"NUCLEI_FLAGS {flag} is outside its allowed range")
            option_name = {
                "-rate-limit": "rate_limit", "-timeout": "timeout", "-retries": "retries",
            }[flag]
            options[option_name] = value
        index += 2
    return options


def run_nuclei(target_url: str, output_path: str = NUCLEI_OUTPUT,
               headers: list[str] | dict | None = None, *, allow_partial: bool = True,
               target_urls: list[str] | None = None,
               scope: ScopeContract | None = None) -> str:
    """Runs Nuclei against target_url and writes JSON-lines output.

    Returns the output file path. Raises subprocess.CalledProcessError
    if Nuclei itself fails to run (not found on PATH, etc).
    """
    # Ensure the nuclei binary is available
    if not shutil.which("nuclei"):
        raise RuntimeError("'nuclei' executable not found in PATH. Install it via 'brew install nuclei'.")
    # Ensure the output directory exists
    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    
    # Keep default matching focused on common web vulnerability categories.
    # Template/tag counts vary by installed Nuclei release; this is not a
    # promised request count or proof of complete coverage.
    tags = os.getenv(
        "NUCLEI_TAGS",
        "sqli,ssrf,xxe,idor,bola,authz,cors,csrf,jwt,redirect,auth,bypass,exposure,ssti,upload",
    )
    options = _nuclei_options()
    if scope is not None:
        options["rate_limit"] = str(scope.scanner_rates.get("nuclei", int(options["rate_limit"])))
    concurrency = os.getenv("NUCLEI_CONCURRENCY", "3")
    target_file = None
    targets = list(dict.fromkeys(target_urls or []))
    if targets and scope is None:
        raise ValueError("Nuclei target lists require an active scope contract")
    for target in targets:
        scope.check_url(target)

    if targets:
        with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", prefix="nuclei-targets-", suffix=".txt",
                dir=os.path.dirname(output_path) or None, delete=False) as handle:
            target_file = handle.name
            handle.write("\n".join(targets) + "\n")

    target_args = ["-list", target_file] if target_file else ["-u", target_url]
    cmd = ["nuclei", *target_args, "-c", concurrency,
           "-retries", options["retries"], "-timeout", options["timeout"],
           "-no-interactsh", "-jsonl", "-o", output_path]
    try:
        if scope is not None:
            scope_args = scope.scanner_args("nuclei", target_url)
            # Scope policy is authoritative for rate, severity, and tags. Do not
            # append NUCLEI_TAGS as a second -tags flag: Nuclei unions duplicate
            # tag filters, undoing the bounded scope selection.
            cmd.extend(scope_args)
        else:
            cmd.extend(["-rate-limit", options["rate_limit"], "-severity", options["severity"]])
            if tags and tags.lower() != "all":
                cmd.extend(["-tags", tags])

        # Append custom headers/cookies.
        if headers:
            if isinstance(headers, dict):
                for k, v in headers.items():
                    cmd.extend(["-H", f"{k}: {v}"])
            elif isinstance(headers, list):
                for h in headers:
                    cmd.extend(["-H", str(h)])

        if scope is None:
            subprocess.run(cmd, check=True, timeout=RECON_TIMEOUT)
        else:
            scope.run_scanner_process(cmd, scanner="nuclei", target=target_url,
                                      timeout=RECON_TIMEOUT)
    except subprocess.TimeoutExpired:
        if not allow_partial:
            raise
        print(f"      [nuclei] ⚠ Nuclei scan timed out after {RECON_TIMEOUT}s — using partial findings if written.")
    finally:
        if target_file:
            try:
                os.unlink(target_file)
            except OSError:
                pass
    return output_path


if __name__ == "__main__":
    # Quick manual test: `python -m recon.nuclei_runner`
    from config.settings import TARGET_URL
    path = run_nuclei(TARGET_URL)
    print(f"Nuclei output written to {path}")
