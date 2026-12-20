"""Extract bounded, reviewable E1 packets from saved scanner exports.

This module is deliberately offline. It never probes a target and never decides
whether an evidence span proves a relationship; it only makes a packet for a
human or ``packet-assess`` to review.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


def _rows(tool: str, path: Path):
    text = path.read_text(encoding="utf-8-sig")
    if tool in {"nuclei", "katana"}:
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    return [json.loads(text)]


def _response(row):
    for key in ("response", "matched-response", "matched_response", "body"):
        value = row.get(key)
        if isinstance(value, str) and value.strip():
            return value
    response = row.get("response")
    if isinstance(response, dict):
        for key in ("body", "text", "raw"):
            value = response.get(key)
            if isinstance(value, str) and value.strip():
                return value
    return None


def _bounded(value: str, limit: int = 800) -> str:
    value = value.replace("\x00", "")
    return value if len(value) <= limit else value[:limit] + "…"


def index_raw_exports(raw_exports: dict[str, Path]):
    indexed = {}
    for tool, path in raw_exports.items():
        for index, row in enumerate(_rows(tool, path), 1):
            indexed[(tool, index)] = row
    return indexed


def extract_e1(edge: dict, nodes: dict, raw: dict) -> dict | None:
    """Return a packet plus provenance, or ``None`` when no response is saved."""
    left, right = nodes.get(edge.get("from")), nodes.get(edge.get("to"))
    if not left or not right:
        return None
    left_row = raw.get((left.get("source_tool"), left.get("source_index")), {})
    right_row = raw.get((right.get("source_tool"), right.get("source_index")), {})
    response = _response(left_row) or _response(right_row)
    if not response:
        return None
    bounded = _bounded(response)
    packet = {
        "F1": str(left.get("detail", "")) or left.get("finding_id", ""),
        "F2": str(right.get("detail", "")) or right.get("finding_id", ""),
        "E1": bounded,
    }
    return {
        "packet": packet,
        "edge": edge,
        "provenance": {
            "E1_source": "F1.response" if _response(left_row) else "F2.response",
            "source_tools": [left.get("source_tool"), right.get("source_tool")],
            "response_sha256": hashlib.sha256(response.encode()).hexdigest(),
            "start_offset": 0,
            "end_offset": len(bounded.encode()),
            "span_is_contiguous": response.startswith(bounded.rstrip("…")),
            "edge_type": edge.get("type"),
            "status": "e1_available",
            "semantic_support": "pending_human_review",
        },
    }


def extract_chain(graph: dict, chain: dict, raw_exports: dict[str, Path]):
    nodes = {node["finding_id"]: node for node in graph.get("nodes", [])}
    raw = index_raw_exports(raw_exports)
    results = []
    for index, edge in enumerate(chain.get("edges", []), 1):
        item = extract_e1(edge, nodes, raw)
        if item is None:
            item = {"edge": edge, "provenance": {"status": "e1_unavailable",
                    "semantic_support": "pending_human_review"}}
        item["edge_index"] = index
        item["packet_id"] = f"{chain.get('chain_id', 'chain')}-edge-{index}"
        results.append(item)
    return results


def main(argv=None):
    parser = argparse.ArgumentParser(prog="exploit-chain e1-extract")
    parser.add_argument("--graph", type=Path, required=True)
    parser.add_argument("--chains", type=Path, required=True)
    parser.add_argument("--nuclei-report", type=Path)
    parser.add_argument("--katana-report", type=Path)
    parser.add_argument("--ffuf-report", type=Path)
    parser.add_argument("--arjun-report", type=Path)
    parser.add_argument("-o", "--output", type=Path, required=True)
    args = parser.parse_args(argv)
    raw = {tool: path for tool in ("nuclei", "katana", "ffuf", "arjun")
           if (path := getattr(args, f"{tool}_report"))}
    graph = json.loads(args.graph.read_text())
    chains = json.loads(args.chains.read_text()).get("chains", [])
    result = {"schema_version": 1, "status": "e1_extracted",
              "chains": [{"chain_id": chain.get("chain_id"),
                          "packets": extract_chain(graph, chain, raw)} for chain in chains]}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as handle:
        json.dump(result, handle, indent=2)
        handle.write("\n")
    print(json.dumps({"status": result["status"], "chains": len(result["chains"]),
                      "output": str(args.output)}))
    return 0
