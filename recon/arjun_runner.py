"""Wraps the Arjun parameter discovery CLI.
Arjun finds hidden GET/POST HTTP query parameters on endpoints (e.g. ?id=, ?role=,
?debug=, ?file=, ?url=), directly uncovering building blocks for IDOR, SSRF, and
path traversal chains.
"""

import os
import shutil
import subprocess
import sys
import shlex
from config.settings import ARJUN_OUTPUT, ARJUN_TIMEOUT
from config.scope import ScopeContract


def _find_arjun_binary() -> str | None:
    """Finds arjun CLI in system PATH or current virtualenv."""
    candidate = shutil.which("arjun")
    if candidate:
        return candidate

    venv_candidate = os.path.join(sys.prefix, "bin", "arjun")
    if os.path.isfile(venv_candidate) and os.access(venv_candidate, os.X_OK):
        return venv_candidate

    return None


def run_arjun(target_url: str, output_path: str = ARJUN_OUTPUT,
              headers: list[str] | dict | None = None, *,
              raise_errors: bool = False,
              scope: ScopeContract | None = None) -> str | None:
    """Runs Arjun against target_url and writes JSON output.

    Returns output_path if executed successfully, or None if arjun is not installed.
    """
    arjun_bin = _find_arjun_binary()
    if not arjun_bin:
        print("      [arjun] ℹ 'arjun' CLI not found. Install via 'pip install arjun' to enable parameter discovery.")
        return None

    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    threads = os.getenv("ARJUN_THREADS", "5")
    arjun_flags = shlex.split(os.getenv("ARJUN_FLAGS", "--stable"))
    if any(flag != "--stable" for flag in arjun_flags):
        raise ValueError("ARJUN_FLAGS currently supports only --stable")
    cmd = [
        arjun_bin,
        "-u", target_url,
        "-t", threads,
        "-oJ", output_path,
        *arjun_flags,
    ]
    if scope is not None:
        cmd.extend(scope.scanner_args("arjun", target_url))

    # Append custom headers/cookies
    if headers:
        header_lines = []
        if isinstance(headers, dict):
            for k, v in headers.items():
                header_lines.append(f"{k}: {v}")
        elif isinstance(headers, list):
            header_lines.extend(str(h) for h in headers)
        if header_lines:
            cmd.extend(["--headers", "\n".join(header_lines)])

    try:
        if scope is None:
            subprocess.run(cmd, check=True, timeout=ARJUN_TIMEOUT)
        else:
            scope.run_scanner_process(cmd, scanner="arjun", target=target_url,
                                      timeout=ARJUN_TIMEOUT)
        return output_path
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
        if raise_errors:
            raise
        print(f"      [arjun] error ({type(e).__name__})")
        return None


if __name__ == "__main__":
    from config.settings import TARGET_URL
    res = run_arjun(TARGET_URL)
    print(f"Arjun output: {res}")

