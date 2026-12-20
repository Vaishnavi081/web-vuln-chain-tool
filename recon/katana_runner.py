"""Wraps the Katana web crawler CLI (ProjectDiscovery).
Katana crawls web links, parses HTML forms, and deeply parses JavaScript (.js)
bundles for API endpoints and hidden URLs.
"""

import os
import shutil
import subprocess
from config.settings import KATANA_OUTPUT, RECON_TIMEOUT
from config.scope import ScopeContract


def run_katana(target_url: str, output_path: str = KATANA_OUTPUT,
               headers: list[str] | dict | None = None, *,
               raise_errors: bool = False,
               scope: ScopeContract | None = None) -> str | None:
    """Runs Katana against target_url and writes JSON-lines output.

    Returns output_path if executed successfully, or None if katana is not installed.
    """
    katana_bin = shutil.which("katana")
    if not katana_bin:
        print("      [katana] ℹ 'katana' CLI not found on PATH. Install via 'brew install katana' to enable JS/crawler discovery.")
        return None

    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    depth = os.getenv("KATANA_DEPTH", "3")
    concurrency = os.getenv("KATANA_CONCURRENCY", "2")
    cmd = [
        katana_bin,
        "-u", target_url,
        "-d", depth,
        "-c", concurrency,
        "-jc",          # crawl and extract endpoints from JS files
        "-silent",
        "-jsonl",
        "-o", output_path,
    ]
    if scope is not None:
        cmd.extend(scope.scanner_args("katana", target_url))

    # Append custom headers/cookies
    if headers:
        if isinstance(headers, dict):
            for k, v in headers.items():
                cmd.extend(["-H", f"{k}: {v}"])
        elif isinstance(headers, list):
            for h in headers:
                cmd.extend(["-H", str(h)])

    try:
        if scope is None:
            subprocess.run(cmd, check=True, timeout=RECON_TIMEOUT)
        else:
            scope.run_scanner_process(cmd, scanner="katana", target=target_url,
                                      timeout=RECON_TIMEOUT)
        return output_path
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
        if raise_errors:
            raise
        print(f"      [katana] error ({type(e).__name__})")
        return None


if __name__ == "__main__":
    from config.settings import TARGET_URL
    res = run_katana(TARGET_URL)
    print(f"Katana output: {res}")

