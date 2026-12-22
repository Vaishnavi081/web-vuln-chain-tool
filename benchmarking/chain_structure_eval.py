"""Evaluate saved graph-rule cases supplied through a JSON manifest."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from web_chain_cli.chain_graph import build_graph


def evaluate(manifest_path: Path) -> dict:
    raw = manifest_path.read_bytes()
    manifest = json.loads(raw.decode("utf-8-sig"))
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
        raise ValueError("Manifest must be an object with schema_version 1")
    cases = manifest.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValueError("Manifest requires a nonempty cases list")

    results = []
    seen = set()
    for index, case in enumerate(cases, 1):
        if not isinstance(case, dict):
            raise ValueError(f"Case {index} must be an object")
        case_id = case.get("id")
        findings = case.get("findings")
        expected = case.get("expected_edge_types")
        rules = case.get("progression_rules", [])
        if not isinstance(case_id, str) or not case_id.strip() or case_id in seen:
            raise ValueError(f"Case {index} requires a unique nonempty id")
        seen.add(case_id)
        if not isinstance(findings, list) or not findings:
            raise ValueError(f"Case {case_id!r} requires a nonempty findings list")
        if (not isinstance(expected, list)
                or any(not isinstance(item, str) or not item.strip() for item in expected)):
            raise ValueError(f"Case {case_id!r} requires expected_edge_types as string values")
        if not isinstance(rules, list):
            raise ValueError(f"Case {case_id!r} progression_rules must be a list")

        graph = build_graph(findings, progression_rules=rules)
        actual = sorted(edge["type"] for edge in graph["edges"])
        expected_sorted = sorted(expected)
        results.append({
            "id": case_id,
            "finding_count": len(graph["nodes"]),
            "edge_count": len(graph["edges"]),
            "expected_edge_types": expected_sorted,
            "actual_edge_types": actual,
            "passed": actual == expected_sorted,
        })

    return {
        "schema_version": 1,
        "manifest_sha256": hashlib.sha256(raw).hexdigest(),
        "case_count": len(results),
        "passed_count": sum(item["passed"] for item in results),
        "failed_count": sum(not item["passed"] for item in results),
        "passed": all(item["passed"] for item in results),
        "cases": results,
        "interpretation": (
            "This checks graph outputs against manifest expectations. It is a "
            "rule-conformance result, not ranking calibration or target discovery."
        ),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("-o", "--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        result = evaluate(args.manifest)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(result, stream, indent=2)
            stream.write("\n")
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps({"status": "passed" if result["passed"] else "failed",
                      "case_count": result["case_count"],
                      "output": str(args.output)}))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
