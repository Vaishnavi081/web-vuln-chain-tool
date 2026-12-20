import hashlib
import json

from web_chain_cli.chain_to_plan import convert_chain
from web_chain_cli.e1_extract import extract_chain
from web_chain_cli.packet_assess import validate_answer


def test_offline_loop_from_graph_to_review_bound_plan(tmp_path):
    graph = {"nodes": [
        {"finding_id": "F-001", "source_tool": "nuclei", "source_index": 1,
         "detail": "Public token-bearing script", "primary_class": "exposure",
         "asset": {"url": "https://fixture.test/app.js", "host": "fixture.test", "path": "/app.js"},
         "capabilities": [{"object_type": "token", "identity": "user", "name": "jwt"}]},
        {"finding_id": "F-002", "source_tool": "nuclei", "source_index": 2,
         "detail": "Privileged profile access", "primary_class": "authz",
         "asset": {"url": "https://fixture.test/profile", "host": "fixture.test", "path": "/profile"},
         "response_context": {"status": 200},
         "preconditions": [{"object_type": "token", "identity": "user", "name": "jwt"}]},
    ]}
    raw = tmp_path / "nuclei.jsonl"
    raw.write_text(json.dumps({"response": "const token = 'eyJ.fixture';"}) + "\n" +
                   json.dumps({"response": "admin profile response"}) + "\n")
    chain = {"chain_id": "C-loop", "objective": "security-impact", "edges": [
        {"from": "F-001", "to": "F-002", "type": "capability_transfer",
         "relationship": "hypothesis", "packet_id": "C-loop-edge-1"}
    ]}
    extracted = extract_chain(graph, chain, {"nuclei": raw})[0]
    packet = extracted["packet"]
    answer = {"relationship": "enables", "reasoning": "The token is shown in the response.",
              "missing_evidence": "Execution remains unverified.",
              "alternative": "The token may be inert.",
              "citations": [{"id": key, "quote": value} for key, value in packet.items()]}
    validate_answer(answer, packet)
    packet_hash = hashlib.sha256(json.dumps(packet, sort_keys=True).encode()).hexdigest()
    review = {"packet_id": extracted["packet_id"], "packet_sha256": packet_hash,
              "context": packet, "assessment": answer,
              "review_summary": {"hypotheses": {"H1": "accept"}},
              "input_sha256": "synthetic-review"}
    plan = convert_chain(chain, {node["finding_id"]: node for node in graph["nodes"]},
                         [review], {extracted["packet_id"]: {"packet_sha256": packet_hash}})
    assert plan["status"] == "plan_pending_execution_approval"
    assert plan["execution"]["approved"] is False
    assert plan["execution"]["executed"] is False
