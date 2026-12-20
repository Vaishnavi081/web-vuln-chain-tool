"""Wraps the ffuf CLI. ffuf discovers hidden/undocumented endpoints by
trying thousands of candidate paths from a wordlist."""

import subprocess
import shutil
import os
from config.settings import FFUF_OUTPUT, FFUF_WORDLIST, RECON_TIMEOUT
from config.scope import ScopeContract


def run_ffuf(target_url: str, wordlist: str = FFUF_WORDLIST,
             output_path: str = FFUF_OUTPUT,
             headers: list[str] | dict | None = None, *, allow_partial: bool = True,
             scope: ScopeContract | None = None) -> str:
    """Runs ffuf against target_url/FUZZ and writes JSON output.

    Returns the output file path.
    """
    # Ensure ffuf binary is available
    if not shutil.which("ffuf"):
        raise RuntimeError(
            "'ffuf' executable not found in PATH. "
            "Install it via 'brew install ffuf'."
        )
    # Ensure the wordlist exists
    if not os.path.isfile(wordlist):
        raise FileNotFoundError(
            f"Wordlist not found at {wordlist}. "
            "Install SecLists via 'brew install seclists' or update "
            "FFUF_WORDLIST in config/settings.py."
        )
    # Ensure the output directory exists
    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    fuzz_url = f"{target_url.rstrip('/')}/FUZZ"
    threads = os.getenv("FFUF_THREADS", "5")
    cmd = [
        "ffuf", "-u", fuzz_url, "-w", wordlist,
        "-t", threads,
        "-timeout", "8",
        "-o", output_path, "-of", "json",
        "-mc", "200,301,302,401,403",  # only keep interesting status codes
    ]
    if scope is not None:
        cmd.extend(scope.scanner_args("ffuf", target_url))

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
            scope.run_scanner_process(cmd, scanner="ffuf", target=target_url,
                                      timeout=RECON_TIMEOUT)
    except subprocess.TimeoutExpired:
        if not allow_partial:
            raise
        print(f"      [ffuf] ⚠ ffuf scan timed out after {RECON_TIMEOUT}s — using partial findings if written.")
    return output_path


if __name__ == "__main__":
    from config.settings import TARGET_URL
    path = run_ffuf(TARGET_URL)
    print(f"ffuf output written to {path}")
