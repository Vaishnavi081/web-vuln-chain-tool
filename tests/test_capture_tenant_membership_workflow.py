import json
from hashlib import sha256
from pathlib import Path

from benchmarking.capture_tenant_membership_workflow import run_capture


ROOT = Path(__file__).resolve().parents[1]


def test_bounded_membership_interaction_capture_is_private_and_profile_free(tmp_path):
    output_dir = tmp_path / "tenant-membership-interaction"
    fixture_path = ROOT / "fixtures/phase12/tenant_membership_idor.py"
    profile_path = ROOT / "fixtures/phase12/tenant-membership-profile.yaml"
    scanner_path = (
        ROOT
        / "data/live_candidate_discovery_v2/runs"
        / "tenant-membership-live-01/discovery-frozen.json"
    )
    frozen_hashes = {
        path: sha256(path.read_bytes()).hexdigest()
        for path in (fixture_path, profile_path, scanner_path)
    }

    result = run_capture(output_dir)

    capture = json.loads((output_dir / "interaction-capture.json").read_text())
    discovery = json.loads((output_dir / "discovery-frozen.json").read_text())
    assert result["earliest_failure_stage"] is None
    assert result["discovery"]["observable_relationship_count"] == 1
    assert result["discovery"]["matched_count"] == 1
    assert result["discovery"]["candidate_count"] == 1
    assert result["discovery"]["false_positive_count"] == 0
    assert result["request_budget"] == {
        "limit": 6,
        "used": 6,
        "ledger_status": "complete",
    }
    assert capture["request_ledger"]["dispatched_count"] == 6
    assert capture["request_ledger"]["completed_count"] == 6
    assert all(capture["effect_checks"].values())
    assert (
        capture["interaction_derivation_diagnostics"][
            "derived_response_to_path_link_count"
        ]
        == 1
    )
    assert len(capture["value_occurrences"]) > 0
    assert len(capture["interaction_links"]) == 1
    assert capture["profile_loaded"] is False
    assert capture["validation_after_capture"] is False
    assert (
        capture["scanner_capture_comparison"][
            "interaction_observations_added_to_scanner_inventory"
        ]
        is False
    )
    assert discovery["resource_relationships"]["evidence"] == []
    assert discovery["analysis"]["proposals"][0]["resource_relationship"]["status"] == "unknown"
    assert discovery["analysis"]["proposals"][0]["validation_eligible"] is False
    assert (
        discovery["analysis"]["proposals"][0]["reason_codes"][0]
        == "OBSERVED_CROSS_PRINCIPAL_VALUE_FLOW"
    )
    assert discovery["analysis"]["proposals"][0]["lifecycle"]["semantic_assessment"] == "unknown"
    assert "observed_value_flow" in {
        signal["kind"] for signal in discovery["analysis"]["proposals"][0]["trigger_signals"]
    }

    artifacts = "\n".join(path.read_text() for path in output_dir.glob("*.json"))
    for prohibited in (
        "http://127.0.0.1",
        "phase12-owner-",
        "phase12-actor-",
        "phase12-record-",
        "Session ",
    ):
        assert prohibited not in artifacts
    assert "/vault/records/{record_key}" in artifacts
    assert "/vault/records/R-1" not in artifacts

    assert frozen_hashes == {
        path: sha256(path.read_bytes()).hexdigest() for path in frozen_hashes
    }
