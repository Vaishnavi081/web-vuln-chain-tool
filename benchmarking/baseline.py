"""Runs a plain Nuclei-only scan (no reasoning layer) to serve as the
baseline your proposed system is compared against."""

import json
from pathlib import Path
from tempfile import mkdtemp
import shutil

from recon.nuclei_runner import run_nuclei
from config.settings import BASELINE_OUTPUT
from config.scope import ScopeContract


def run_baseline(target_url: str, scope: ScopeContract | None = None) -> str:
    """Runs a standalone Nuclei scan, independent of the main pipeline.
    Returns the output path."""
    base = Path(BASELINE_OUTPUT)
    base.parent.mkdir(parents=True, exist_ok=True)
    run_dir = Path(mkdtemp(prefix="baseline-", dir=base.parent))
    try:
        return run_nuclei(target_url, output_path=str(run_dir / base.name),
                           allow_partial=False, scope=scope)
    except Exception:
        shutil.rmtree(run_dir, ignore_errors=True)
        raise


def count_baseline(path: str) -> int:
    count = 0
    with open(path, encoding="utf-8") as records:
        for line in records:
            if line.strip():
                record = json.loads(line)
                if not isinstance(record, dict) or not record.get("template-id"):
                    raise ValueError("Invalid baseline Nuclei finding")
                count += 1
    return count


def remove_baseline_artifact(path: str | None) -> None:
    """Remove the temporary baseline file and its dedicated directory."""
    if not path:
        return
    artifact = Path(path)
    if artifact.parent.name.startswith("baseline-"):
        artifact.unlink(missing_ok=True)
        artifact.parent.rmdir()


if __name__ == "__main__":
    from config.settings import TARGET_URL
    path = run_baseline(TARGET_URL)
    print(f"Baseline output written to {path}")
