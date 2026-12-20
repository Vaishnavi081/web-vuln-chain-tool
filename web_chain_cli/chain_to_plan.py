"""Convert explicitly human-reviewed candidate chains into plan artifacts.

The output is plan-only. This module never executes HTTP requests and rejects
chains whose edges do not carry an explicit accepted human decision.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


POSITIVE = {"enables", "preconditions", "amplifies"}


def _accepted(edge, review=None):
    review = review or edge.get("adjudication") or edge.get("review") or {}
    return (review.get("status") == "accepted"
            and review.get("relationship", edge.get("relationship")) in POSITIVE)


def _review_for_edge(edge, reports, packet_records=None):
    expected_id = edge.get("packet_id")
    expected_hash = None
    if packet_records and expected_id in packet_records:
        expected_hash = packet_records[expected_id].get("packet_sha256")
    for report in reports or []:
        if expected_id and report.get("packet_id") == expected_id:
            if expected_hash and report.get("packet_sha256") != expected_hash:
                continue
            assessment = report.get("assessment", {})
            action = (report.get("review_summary", {}).get("hypotheses", {}).get("H1")
                      or report.get("review_summary", {}).get("H1"))
            return {"status": "accepted" if action == "accept" else action or "pending",
                    "relationship": assessment.get("relationship"),
                    "report_sha256": report.get("input_sha256"),
                    "packet_id": expected_id, "packet_sha256": report.get("packet_sha256")}
        context = report.get("context", {})
        if not expected_id and (context.get("F1") == edge.get("f1_text")
                and context.get("F2") == edge.get("f2_text")):
            assessment = report.get("assessment", {})
            action = (report.get("review_summary", {}).get("hypotheses", {}).get("H1")
                      or report.get("review_summary", {}).get("H1"))
            return {"status": "accepted" if action == "accept" else action or "pending",
                    "relationship": assessment.get("relationship"),
                    "report_sha256": report.get("input_sha256"),
                    "packet_sha256": report.get("packet_sha256")}
    return None


def compute_audit_hash(chain_id, audited_edges, steps, final_effect):
    return hashlib.sha256(json.dumps({"chain_id": chain_id, "edges": audited_edges,
                                      "steps": steps, "final_effect": final_effect},
                                     sort_keys=True).encode()).hexdigest()


def convert_chain(chain: dict, nodes: dict, review_reports=None, packet_records=None):
    edges = chain.get("edges", [])
    if review_reports is not None:
        for edge in edges:
            node_left, node_right = nodes.get(edge.get("from"), {}), nodes.get(edge.get("to"), {})
            edge["f1_text"] = node_left.get("detail", "")
            edge["f2_text"] = node_right.get("detail", "")
        reviews = [_review_for_edge(edge, review_reports, packet_records) for edge in edges]
    else:
        reviews = [edge.get("adjudication") or edge.get("review") for edge in edges]
    if not edges or not all(_accepted(edge, review) for edge, review in zip(edges, reviews)):
        raise ValueError("Every chain edge needs an accepted human review with a positive relationship")
    steps = []
    for edge in edges:
        node = nodes.get(edge["to"], {})
        asset = node.get("asset", {})
        path = asset.get("path") or "/"
        response = node.get("response_context") or {}
        expect = {"status": response["status"]} if isinstance(response.get("status"), int) else {}
        steps.append({"method": "GET", "path": path, "expect": expect,
                      "source_finding": edge["to"],
                      "review_status": "accepted"})
    final_effect = {"objective": chain.get("objective", "security-impact")}
    audited_edges = [{"from": edge.get("from"), "to": edge.get("to"),
                      "type": edge.get("type"), "relationship": (review or {}).get("relationship"),
                      "review_report_sha256": (review or {}).get("report_sha256")}
                     for edge, review in zip(edges, reviews)]
    audit_hash = compute_audit_hash(chain.get("chain_id"), audited_edges, steps, final_effect)
    return {"schema_version": 1, "chain_id": chain.get("chain_id"),
            "status": "plan_pending_execution_approval", "steps": steps,
            "final_effect": final_effect, "audited_edges": audited_edges,
            "audit_sha256": audit_hash,
            "execution": {"approved": False, "executed": False,
                           "approved_against_sha256": None}}


def main(argv=None):
    parser = argparse.ArgumentParser(prog="exploit-chain chain-to-plan")
    parser.add_argument("--graph", type=Path, required=True)
    parser.add_argument("--chains", type=Path, required=True)
    parser.add_argument("--chain-id", required=True)
    parser.add_argument("--reviews", type=Path, required=True,
                        help="Directory containing packet-assess review reports")
    parser.add_argument("--packets", type=Path,
                        help="Directory containing extractor packet records for packet-id/hash binding")
    parser.add_argument("-o", "--output", type=Path, required=True)
    args = parser.parse_args(argv)
    graph = json.loads(args.graph.read_text())
    chains = json.loads(args.chains.read_text()).get("chains", [])
    chain = next((item for item in chains if item.get("chain_id") == args.chain_id), None)
    if chain is None:
        parser.error("Unknown chain id")
    try:
        reviews = [json.loads(path.read_text()) for path in sorted(args.reviews.glob("*.json"))]
        packet_records = {}
        if args.packets:
            for path in sorted(args.packets.glob("*.json")):
                record = json.loads(path.read_text())
                if record.get("packet_id") and record.get("packet"):
                    packet_records[record["packet_id"]] = {
                        "packet_sha256": hashlib.sha256(json.dumps(record["packet"], sort_keys=True).encode()).hexdigest()
                    }
        plan = convert_chain(chain, {node["finding_id"]: node for node in graph.get("nodes", [])},
                            reviews, packet_records or None)
    except ValueError as exc:
        parser.error(str(exc))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as handle:
        json.dump(plan, handle, indent=2)
        handle.write("\n")
    print(json.dumps({"status": plan["status"], "chain_id": args.chain_id,
                      "steps": len(plan["steps"]), "output": str(args.output)}))
    return 0
