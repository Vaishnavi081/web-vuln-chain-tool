"""Run each packet independently. Only the packets directory is an input."""
import argparse
from pathlib import Path
import secrets
import subprocess

QUERY = "observed incident dependency attribution"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    packets = list(Path(__file__).with_name("packets").glob("*.json"))
    if len(packets) != 12:
        parser.error("Expected twelve packets")
    secrets.SystemRandom().shuffle(packets)
    args.output.mkdir(parents=True, exist_ok=False)
    failures = 0
    for packet in packets:
        result = subprocess.run(["exploit-chain", "dependency-review", str(packet),
                                 "--query", QUERY, "-o", str(args.output / packet.name)])
        failures += int(result.returncode != 0)
    return int(failures > 0)


if __name__ == "__main__":
    raise SystemExit(main())
