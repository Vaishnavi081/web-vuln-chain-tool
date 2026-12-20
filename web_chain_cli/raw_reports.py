"""Import saved scanner exports for a scoped, local evidence inventory."""
import json
from pathlib import Path

from normalize import normalizer
from web_chain_cli.live_evidence import origin

PARSERS = {
    "nuclei": normalizer.nuclei_records,
    "ffuf": normalizer.ffuf_records,
    "arjun": normalizer.arjun_records,
    "katana": normalizer.katana_records,
}


def add_report_options(parser):
    for tool in PARSERS:
        parser.add_argument(f"--{tool}-report", type=Path, action="append", default=[],
                            help=f"Include a saved {tool} export in the local inventory (repeatable)")


def report_paths(args):
    return [(tool, path) for tool in PARSERS for path in getattr(args, f"{tool}_report")]


def batches(tool, text):
    if tool in ("nuclei", "katana"):
        for number, line in enumerate(text.splitlines(), 1):
            if line.strip():
                try:
                    yield f"line {number}", [json.loads(line)]
                except json.JSONDecodeError as exc:
                    raise ValueError(f"Invalid {tool} JSON at line {number}") from exc
        return
    data = json.loads(text)
    if tool == "ffuf":
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            raise ValueError("Expected ffuf JSON with a results array")
        for index, row in enumerate(data["results"]):
            yield f"/results/{index}", {"results": [row]}
    elif isinstance(data, dict):
        for index, (url, params) in enumerate(data.items()):
            if isinstance(params, dict):
                params = params.get("params", params.get("parameters"))
                if isinstance(params, dict):
                    params = list(params)
            if not isinstance(params, (list, str)):
                raise ValueError(f"Invalid Arjun parameters at entry {index}")
            yield f"entry {index}", {url: params}
    elif isinstance(data, list):
        for index, row in enumerate(data):
            if not isinstance(row, dict) or not any(k in row for k in ("params", "parameters")):
                raise ValueError(f"Invalid Arjun record at /{index}")
            yield f"/{index}", [row]
    else:
        raise ValueError("Expected Arjun JSON mapping or array")


def read_export(tool, raw, scope):
    findings = []
    locations = []
    skipped = 0
    for location, batch in batches(tool, raw.decode("utf-8-sig")):
        try:
            rows = PARSERS[tool](batch)
        except (TypeError, AttributeError, KeyError) as exc:
            raise ValueError(f"Invalid {tool} record at {location}") from exc
        if not rows:
            skipped += 1
        for row in rows:
            value = row["value"]
            if not isinstance(value, str) or not value.startswith(("https://", "http://")):
                skipped += 1
                continue
            if origin(value) != scope:
                raise ValueError(f"{tool} origin differs at {location}")
            findings.append(row)
            locations.append(location)
    return findings, locations, skipped
