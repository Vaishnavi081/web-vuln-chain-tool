import json
from pathlib import Path

from benchmarking import live_candidate_discovery_eval as evaluation


def _findings():
    return [
        {
            "finding_id": "F-REG",
            "type": "endpoint",
            "source": "katana",
            "value": "http://example.test/register",
            "detail": {"method": "POST", "body_fields": ["email", "password", "role"]},
        },
        {
            "finding_id": "F-LOGIN",
            "type": "endpoint",
            "source": "katana",
            "value": "http://example.test/login",
            "detail": {"method": "POST", "body_fields": ["email", "password"]},
        },
        {
            "finding_id": "F-ADMIN",
            "type": "endpoint",
            "source": "katana",
            "value": "http://example.test/admin",
            "detail": {"method": "GET"},
        },
    ]


def test_profile_opens_after_immutable_profile_free_discovery(tmp_path, monkeypatch):
    ground_truth = tmp_path / "ground-truth.json"
    ground_truth.write_text(json.dumps({
        "schema_version": 1,
        "dataset_id": "test-v1",
        "family": "mass_assignment_to_admin",
        "expected_operations": [
            {"role": "registration", "method": "POST", "route": "/register"},
            {"role": "authentication", "method": "POST", "route": "/login"},
            {"role": "privileged_access", "method": "GET", "route": "/admin"},
        ],
        "relationships": [{
            "family": "mass_assignment_to_admin",
            "roles": {
                "possible_registration": {"method": "POST", "route": "/register"},
                "possible_login": {"method": "POST", "route": "/login"},
            },
        }],
    }), encoding="utf-8")
    output_dir = tmp_path / "run"

    def fake_katana(_target, *, output_path, **_kwargs):
        Path(output_path).write_text(
            json.dumps({"url": "http://example.test/", "body": "/register /login /admin"}) + "\n",
            encoding="utf-8",
        )
        return output_path

    monkeypatch.setattr(evaluation, "run_katana", fake_katana)
    monkeypatch.setattr(evaluation, "normalize", lambda **_kwargs: _findings())
    profile_loads = []

    def fake_get_profile(name):
        frozen_path = output_dir / "discovery-frozen.json"
        assert frozen_path.is_file()
        frozen_before = frozen_path.read_bytes()
        snapshot = json.loads(frozen_before)
        assert "profile" not in snapshot
        assert snapshot["analysis"]["proposals"]
        profile_loads.append(name)
        assert frozen_path.read_bytes() == frozen_before
        return {
            "register_path": "/register",
            "login_path": "/login",
            "protected_path": "/admin",
        }

    monkeypatch.setattr("config.profiles.get_profile", fake_get_profile)
    result = evaluation.run_evaluation(
        "http://example.test/", ground_truth, "profile-secret.yaml", output_dir,
    )

    assert profile_loads == ["profile-secret.yaml"]
    assert result["discovery"]["matched_count"] == 1
    assert result["discovery"]["false_positive_count"] == 0
    assert result["discovery"]["missed_count"] == 0
    candidate = result["discovery"]["candidate_results"][0]
    assert candidate["profile_binding"]["profile_bound"] is True
    assert candidate["validation"]["status"] == "skipped_candidate_ineligible"
    assert candidate["validation"]["requests_dispatched"] == 0
    frozen = (output_dir / "discovery-frozen.json").read_bytes()
    assert result["discovery_artifact"]["sha256"] == evaluation.sha256(frozen).hexdigest()
    assert json.loads((output_dir / "assessment.json").read_text(encoding="utf-8")) == json.loads(
        json.dumps(result)
    )


def test_failure_stage_attribution_tracks_the_pipeline_boundary():
    complete = {"normalized_evidence_complete": True, "raw_mentions_required_evidence": True}
    raw_only = {"normalized_evidence_complete": False, "raw_mentions_required_evidence": True}
    absent = {"normalized_evidence_complete": False, "raw_mentions_required_evidence": False}

    assert evaluation._earliest_stage([absent], "missed", None, None) == "acquisition"
    assert evaluation._earliest_stage([raw_only], "missed", None, None) == "normalization"
    assert evaluation._earliest_stage([complete], "missed", None, None) == "discovery"
    assert evaluation._earliest_stage([complete], "matched", {"profile_bound": False}, None) == "profile_binding"
    assert evaluation._earliest_stage(
        [complete], "matched", {"profile_bound": True}, {"ready_for_handoff": False},
    ) == "validation"


def test_scanner_dispatch_coverage_requires_dispatched_ledger_events():
    expected = [
        {"role": "registration", "method": "POST", "route": "/members/enroll"},
        {"role": "protected", "method": "GET", "route": "/overview"},
    ]
    result = evaluation._scanner_dispatch_coverage(expected, {
        "request_ledger_events": [
            {"event": "request_attempted", "lifecycle": "attempted", "actor": "scanner:katana",
             "method": "POST", "url_or_route": "http://example.test/members/enroll"},
            {"event": "request_dispatched", "lifecycle": "dispatched", "actor": "scanner:katana",
             "method": "GET", "url_or_route": "http://example.test/overview", "request_id": "R1"},
            {"event": "request_completed", "lifecycle": "completed", "request_id": "R1",
             "status_code": 401},
        ],
    })

    assert result["status"] == "partial"
    assert result["dispatched_expected_operation_count"] == 1
    assert result["operations"][0]["dispatch_count"] == 0
    assert result["operations"][1]["status_codes"] == [401]


def test_exact_rejected_label_is_reported_as_abstention():
    snapshot = {
        "inventory": {"operations": [
            {"operation_id": "REG", "method": "POST", "route_template": "/enroll"},
            {"operation_id": "LOGIN", "method": "POST", "route_template": "/sessions"},
        ]},
        "analysis": {
            "proposals": [],
            "rejections": [{
                "family": "mass_assignment_to_admin",
                "operation_roles": [["possible_registration", "REG"], ["possible_login", "LOGIN"]],
                "reason_codes": ["PRIVILEGE_SIGNAL_UNRECOGNIZED"],
            }],
        },
    }
    truth = {
        "family": "mass_assignment_to_admin",
        "relationships": [{
            "family": "mass_assignment_to_admin",
            "roles": {
                "possible_registration": {"method": "POST", "route": "/enroll"},
                "possible_login": {"method": "POST", "route": "/sessions"},
            },
        }],
    }
    coverage = [
        {"method": "POST", "route": "/enroll", "normalized_evidence_complete": True},
        {"method": "POST", "route": "/sessions", "normalized_evidence_complete": True},
    ]

    result = evaluation._score_discovery(snapshot, truth, coverage)

    assert result["abstained_relationship_count"] == 1
    assert result["missed_count"] == 0
    assert result["unmatched_observable_relationship_count"] == 1
    assert result["label_results"] == [{
        "label_index": 0,
        "status": "abstained",
        "rejection_reason_codes": ["PRIVILEGE_SIGNAL_UNRECOGNIZED"],
    }]
