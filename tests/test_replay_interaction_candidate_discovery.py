from hashlib import sha256

from benchmarking.replay_interaction_candidate_discovery import (
    CAPTURE_PATH,
    DISCOVERY_PATH,
    replay_frozen,
)


def test_generic_interaction_capture_replays_to_an_incomplete_value_flow_candidate(tmp_path):
    input_hashes = {
        path: sha256(path.read_bytes()).hexdigest()
        for path in (CAPTURE_PATH, DISCOVERY_PATH)
    }
    result = replay_frozen(output_path=tmp_path / "candidate-replay.json")

    assert result["replayed_same_frozen_capture"] is True
    assert result["input_discovery_sha256"] == input_hashes[DISCOVERY_PATH]
    assert result["input_interaction_capture_sha256"] == input_hashes[CAPTURE_PATH]
    assert result["candidate_count"] == 1
    assert result["matched_count"] == 1
    assert result["false_positive_count"] == 0
    assert result["validation_requests_dispatched"] == 0
    candidate = result["candidates"][0]
    assert candidate["status"] == "incomplete"
    assert candidate["validation_eligible"] is False
    assert candidate["reason_codes"][0] == "OBSERVED_CROSS_PRINCIPAL_VALUE_FLOW"
    assert candidate["lifecycle"]["semantic_assessment"] == "unknown"
    assert candidate["resource_relationship"]["status"] == "unknown"
    assert "relationship.resource_identity" in candidate["missing_prerequisites"]
    assert result["diagnostics"]["resource_identity_evidence_count"] == 0
    assert result["diagnostics"]["observed_value_flow_count"] == 1

    assert input_hashes == {
        path: sha256(path.read_bytes()).hexdigest() for path in input_hashes
    }
