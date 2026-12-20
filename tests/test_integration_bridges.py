import json

import pytest

from web_chain_cli.chain_to_plan import compute_audit_hash, convert_chain
from web_chain_cli.e1_extract import extract_chain


def _graph():
    return {"nodes": [
        {"finding_id": "F-001", "source_tool": "nuclei", "source_index": 1,
         "detail": "JWT exposure", "asset": {"path": "/static/app.js"}},
        {"finding_id": "F-002", "source_tool": "nuclei", "source_index": 2,
         "detail": "Admin profile", "asset": {"path": "/api/profile"},
         "response_context": {"status": 200}},
    ]}


def test_e1_extracts_bounded_packet_from_saved_response(tmp_path):
    raw = tmp_path / "nuclei.jsonl"
    raw.write_text(json.dumps({"response": "prefix token=abc suffix"}) + "\n" +
                   json.dumps({"response": "profile response"}) + "\n")
    chain = {"edges": [{"from": "F-001", "to": "F-002", "type": "capability_transfer"}]}
    result = extract_chain(_graph(), chain, {"nuclei": raw})
    assert result[0]["provenance"]["status"] == "e1_available"
    assert result[0]["packet"]["E1"] == "prefix token=abc suffix"
    assert result[0]["provenance"]["start_offset"] == 0
    assert result[0]["provenance"]["end_offset"] == len("prefix token=abc suffix".encode())
    assert result[0]["provenance"]["span_is_contiguous"] is True
    raw_bytes = raw.read_bytes()
    assert raw_bytes.splitlines()[0].decode().find(result[0]["packet"]["E1"]) >= 0
    assert result[0]["provenance"]["semantic_support"] == "pending_human_review"


def test_e1_marks_missing_response_unavailable(tmp_path):
    raw = tmp_path / "nuclei.jsonl"
    raw.write_text(json.dumps({"info": {"name": "no body"}}) + "\n")
    chain = {"edges": [{"from": "F-001", "to": "F-002", "type": "candidate_precondition"}]}
    result = extract_chain(_graph(), chain, {"nuclei": raw})
    assert result[0]["provenance"]["status"] == "e1_unavailable"
    assert "packet" not in result[0]


def test_chain_to_plan_requires_accepted_human_positive_edges():
    chain = {"chain_id": "C-001", "objective": "security-impact", "edges": [
        {"from": "F-001", "to": "F-002", "relationship": "hypothesis",
         "adjudication": {"status": "accepted", "relationship": "preconditions"}}
    ]}
    plan = convert_chain(chain, {node["finding_id"]: node for node in _graph()["nodes"]})
    assert plan["status"] == "plan_pending_execution_approval"
    assert plan["execution"] == {"approved": False, "executed": False,
                                  "approved_against_sha256": None}
    assert plan["steps"][0]["path"] == "/api/profile"


def test_chain_to_plan_rejects_unreviewed_edges():
    chain = {"chain_id": "C-001", "edges": [{"from": "F-001", "to": "F-002",
                                               "relationship": "hypothesis"}]}
    with pytest.raises(ValueError, match="accepted human review"):
        convert_chain(chain, {node["finding_id"]: node for node in _graph()["nodes"]})


def test_chain_to_plan_reads_packet_assess_review_report():
    chain = {"chain_id": "C-001", "edges": [
        {"from": "F-001", "to": "F-002", "relationship": "hypothesis"}
    ]}
    report = {"context": {"F1": "JWT exposure", "F2": "Admin profile"},
              "assessment": {"relationship": "enables"},
              "review_summary": {"hypotheses": {"H1": "accept"}},
              "input_sha256": "abc123"}
    plan = convert_chain(chain, {node["finding_id"]: node for node in _graph()["nodes"]}, [report])
    assert plan["audited_edges"][0]["relationship"] == "enables"
    assert len(plan["audit_sha256"]) == 64


def test_packet_id_and_hash_bind_review_to_current_packet():
    chain = {"chain_id": "C-001", "edges": [{"from": "F-001", "to": "F-002",
                                               "relationship": "hypothesis",
                                               "packet_id": "C-001-edge-1"}]}
    packet = {"F1": "JWT exposure", "F2": "Admin profile", "E1": "token evidence"}
    import hashlib
    packet_hash = hashlib.sha256(json.dumps(packet, sort_keys=True).encode()).hexdigest()
    report = {"packet_id": "C-001-edge-1", "packet_sha256": packet_hash,
              "context": packet, "assessment": {"relationship": "enables"},
              "review_summary": {"hypotheses": {"H1": "accept"}},
              "input_sha256": "report-hash"}
    plan = convert_chain(chain, {node["finding_id"]: node for node in _graph()["nodes"]},
                         [report], {"C-001-edge-1": {"packet_sha256": packet_hash}})
    assert plan["audited_edges"][0]["review_report_sha256"] == "report-hash"
    stale = dict(report, packet_sha256="0" * 64)
    with pytest.raises(ValueError, match="accepted human review"):
        convert_chain(chain, {node["finding_id"]: node for node in _graph()["nodes"]},
                      [stale], {"C-001-edge-1": {"packet_sha256": packet_hash}})


def test_audit_hash_changes_when_approved_step_changes():
    edges = [{"from": "F-001", "to": "F-002", "type": "capability_transfer",
              "relationship": "enables", "review_report_sha256": "r"}]
    steps = [{"method": "GET", "path": "/api/profile", "expect": {"status": 200}}]
    goal = {"objective": "security-impact"}
    first = compute_audit_hash("C-001", edges, steps, goal)
    changed = [dict(steps[0], path="/api/admin")]
    assert first != compute_audit_hash("C-001", edges, changed, goal)


def test_audit_hash_changes_when_final_effect_changes():
    edges = [{"from": "F-001", "to": "F-002", "type": "capability_transfer",
              "relationship": "enables", "review_report_sha256": "r"}]
    steps = [{"method": "GET", "path": "/api/profile", "expect": {"status": 200}}]
    first = compute_audit_hash("C-001", edges, steps, {"admin": True})
    assert first != compute_audit_hash("C-001", edges, steps, {"admin": False})
