"""Local, versioned evidence inventory for saved reports and browser captures."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from web_chain_cli.evidence_schema import VERSION, record
from web_chain_cli.live_evidence import origin, write_report


def report_origin(report):
    if not isinstance(report, dict):
        raise ValueError("Expected a JSON report object")
    if "observations" in report:
        scope = report.get("origin")
        if not isinstance(scope, list) or len(scope) != 3:
            raise ValueError("Missing browser origin")
        scheme, host, port = scope
        if not isinstance(host, str) or type(port) is not int:
            raise ValueError("Malformed browser origin")
        authority = f"[{host}]" if ":" in host else host
        parsed = origin(f"{scheme}://{authority}:{port}")
        if parsed != (scheme, host.lower(), port):
            raise ValueError("Invalid browser origin")
        return parsed
    if isinstance(report.get("target"), str) and "findings" in report:
        return origin(report["target"])
    raise ValueError("Expected a detailed scanner report or browser capture")


def inventory(report, scope, source_id):
    if report_origin(report) != scope:
        raise ValueError("Report origins differ")
    scanner = report.get("scanner_review", {})
    if not isinstance(scanner, dict):
        raise ValueError("Malformed scanner_review")
    groups = [
        ("scanner", "/findings", report.get("findings", [])),
        ("scanner", "/scanner_review/findings", scanner.get("findings", [])),
        ("browser", "/observations", report.get("observations", [])),
        ("page", "/pages", report.get("pages", [])),
        ("human_review", "/reviews", report.get("reviews", [])),
    ]
    records = []
    for kind, pointer, rows in groups:
        if not isinstance(rows, list):
            raise ValueError(f"Expected an array at {pointer}")
        for index, row in enumerate(rows):
            location = f"{pointer}/{index}"
            if not isinstance(row, dict):
                raise ValueError(f"Invalid entry at {location}")
            if kind == "scanner":
                if not isinstance(row.get("type"), str) or not isinstance(row.get("source"), str):
                    raise ValueError(f"Missing scanner type or source at {location}")
                keys = ("type", "source", "severity", "rule", "matcher", "route_id")
            elif kind == "human_review":
                keys = ("verdict", "evidence")
            elif kind == "page":
                keys = ("status", "structure")
            else:
                if not isinstance(row.get("kind"), str):
                    raise ValueError(f"Missing observation kind at {location}")
                keys = ("kind", "route_id", "method", "status", "referer_state", "match_type")
            metadata = {key: row[key] for key in keys if key in row}
            if kind == "scanner" and "response_context" in row:
                from web_chain_cli.evidence_fusion import review_fields
                metadata.update(review_fields(row))
            records.append(record(source_id, location, kind, row, metadata))
    return records


def bundle(paths, scope=None, exports=()):
    records = []
    sources = {}
    for path in paths:
        raw = path.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        if digest in sources:
            continue
        report = json.loads(raw.decode("utf-8-sig"))
        if scope is None:
            scope = report_origin(report)
        records.extend(inventory(report, scope, digest))
        sources[digest] = dict(filename=path.name, sha256=digest, mode=report.get("mode", "detailed_report"),
                               scanner_status=report.get("scanner_status"),
                               capture_status=report.get("capture_status"))
    from web_chain_cli.raw_reports import read_export
    for tool, path in exports:
        raw = path.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        source_id = f"{tool}:{digest}"
        if source_id in sources:
            continue
        findings, locations, skipped = read_export(tool, raw, scope)
        rows = inventory(dict(origin=list(scope), observations=[], findings=findings), scope, source_id)
        for row, location in zip(rows, locations):
            row["raw_location"] = location
        records.extend(rows)
        sources[source_id] = dict(filename=path.name, mode=tool, sha256=digest, skipped=skipped,
                               pointer_basis="normalized findings", imported=len(rows))
    return dict(schema_version=VERSION, origin=scope, sources=sources, records=records,
                counts=dict(Counter(row["category"] for row in records)))


def main(argv=None):
    parser = argparse.ArgumentParser(prog="exploit-chain bundle",
                                     description="Index saved same-origin reports for local human review")
    from web_chain_cli.raw_reports import add_report_options, report_paths
    add_report_options(parser)
    parser.add_argument("reports", type=Path, nargs="+")
    parser.add_argument("-o", "--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        result = bundle(args.reports, exports=report_paths(args))
        write_report(args.output, result)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(len(result["sources"]), "sources", result["counts"], args.output)
    return 0
