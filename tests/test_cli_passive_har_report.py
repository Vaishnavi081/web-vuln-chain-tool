"""The ordinary --har report keeps passive candidates advisory and traceable."""

from hashlib import sha256
import json

import main
from main import build_parser, write_private_report
from normalize.imported_specs import import_har
from web_chain_cli.passive_har_discovery import analyze_har_inputs
from web_chain_cli.passive_har_discovery import redact_har_routes_in_report


def _authenticated_value_flow_har(target, object_id, owner_token, actor_token):
    def entry(started_at, method, path, status, response, token=None):
        request = {
            "method": method,
            "url": target + path,
            "headers": ([{"name": "Authorization", "value": f"Session {token}"}]
                        if token else []),
        }
        return {
            "startedDateTime": started_at,
            "time": 5,
            "request": request,
            "response": {"status": status, "content": {
                "mimeType": "application/json", "text": json.dumps(response),
            }},
        }

    return {"log": {"version": "1.2", "entries": [
        entry("2026-12-23T10:00:00.000000Z", "POST", "/auth/tokens", 200,
              {"session": {"credentials": {"token": owner_token},
                           "subject": {"key": "subject-owner-52"}}}),
        entry("2026-12-23T10:00:01.000000Z", "POST", "/auth/tokens", 200,
              {"session": {"credentials": {"token": actor_token},
                           "subject": {"key": "subject-actor-84"}}}),
        entry("2026-12-23T10:00:02.000000Z", "POST", "/records", 201,
              {"record": {"key": object_id}}, owner_token),
        entry("2026-12-23T10:00:03.000000Z", "GET", f"/records/{object_id}", 200,
              {"record": {"key": object_id, "caption": "returned"}}, actor_token),
    ]}}


def test_cli_har_input_report_explains_value_flow_and_unresolved_evidence(tmp_path):
    target = "https://target.example"
    reference = "ticket-A62P"
    artifact = tmp_path / "workflow.har"
    artifact.write_text(
        json.dumps(
            {
                "log": {
                    "version": "1.2",
                    "entries": [
                        {
                            "startedDateTime": "2026-12-23T10:00:00.000000Z",
                            "time": 10,
                            "request": {
                                "method": "POST",
                                "url": target + "/exports/prepare",
                            },
                            "response": {
                                "status": 202,
                                "content": {
                                    "mimeType": "application/json",
                                    "text": json.dumps(
                                        {"handoff": {"code": reference}}
                                    ),
                                },
                            },
                        },
                        {
                            "startedDateTime": "2026-12-23T10:00:01.000000Z",
                            "time": 20,
                            "request": {
                                "method": "GET",
                                "url": target + "/exports/download/" + reference,
                            },
                            "response": {
                                "status": 200,
                                "content": {
                                    "mimeType": "application/json",
                                    "text": json.dumps({"state": "ready"}),
                                },
                            },
                        },
                    ],
                }
            }
        )
    )

    args = build_parser().parse_args([target, "--har", str(artifact)])
    report = analyze_har_inputs(args.har, target)
    destination = tmp_path / "report.json"
    full_report = {
        "mode": "automated_live_pipeline",
        "passive_har_candidate_discovery": report,
        "request_ledger_preview": [
            f"GET {target}/exports/download/ticket-Z91B9876"
        ],
    }
    route_hints, _ = import_har(artifact, target)
    full_report = redact_har_routes_in_report(full_report, route_hints, report)
    write_private_report(str(destination), full_report)
    persisted = json.loads(destination.read_text())
    report = persisted["passive_har_candidate_discovery"]

    assert report["schema_version"] == 2
    assert report["source"] == "operator_supplied_har"
    assert report["profile_used"] is False
    assert report["candidate_count"] == 1
    assert report["incomplete_candidate_count"] == 1
    assert report["validation_eligible_candidate_count"] == 0
    assert report["validation_requests_dispatched"] == 0
    assert report["validation_boundary"] == (
        "passive_har_candidates_are_not_connected_to_validation"
    )
    source = report["artifacts"][0]
    assert source["artifact_name"] == "workflow.har"
    assert source["input_sha256"] == sha256(artifact.read_bytes()).hexdigest()
    assert source["resource_identity_evidence_count"] == 0
    (candidate,) = source["candidates"]
    assert candidate["family_hypothesis"] == "multi_session_idor_read"
    assert candidate["reason_codes"] == [
        "OBSERVED_VALUE_FLOW_CONTEXT_UNRESOLVED",
        "FINAL_EFFECT_UNVERIFIED",
    ]
    assert candidate["resource_relationship"] == {
        "status": "unknown",
        "principal_context_relation": "unknown",
        "supporting_evidence_ids": [],
        "evidence_basis": [],
    }
    assert candidate["validation_eligible"] is False
    assert candidate["validation_dispatched"] is False
    assert "relationship.resource_identity" in candidate["missing_prerequisites"]
    assert "relationship.distinct_principals" in candidate["missing_prerequisites"]
    assert len(source["interaction_links"]) == 1
    assert source["interaction_links"][0]["evidence_kind"] == "observed_value_flow"
    assert all(item["source"] == "har" for item in source["observations"])
    assert reference not in json.dumps(report, sort_keys=True)
    assert "ticket-Z91B9876" not in json.dumps(persisted, sort_keys=True)
    assert persisted["request_ledger_preview"] == [
        f"GET {target}/exports/download/{{opaque}}"
    ]


def test_main_cli_embeds_passive_har_report_without_sending_candidate_to_validator(
    tmp_path, monkeypatch, capsys
):
    target = "https://target.example"
    reference = "record-A62P"
    owner_token = "owner-session-private-123456"
    actor_token = "actor-session-private-654321"
    owner_subject = "subject-owner-52"
    actor_subject = "subject-actor-84"
    artifact = tmp_path / "cli-workflow.har"
    artifact.write_text(json.dumps(_authenticated_value_flow_har(
        target, reference, owner_token, actor_token,
    )))
    destination = tmp_path / "cli-report.json"
    validator_inputs = []

    monkeypatch.setattr(
        main,
        "run_recon",
        lambda *args, **kwargs: {
            "effective_url": target,
            "scanner_status": {"katana": "stubbed"},
            "route_queue": [],
            "scanner_route_coverage": {},
        },
    )
    monkeypatch.setattr(main, "normalize", lambda **kwargs: [])
    monkeypatch.setattr(
        main, "evaluate_deterministic_contracts", lambda *args, **kwargs: ([], [])
    )
    monkeypatch.setattr(
        main, "finding_first_proposals", lambda *args, **kwargs: ([], "disabled")
    )
    monkeypatch.setattr(
        main, "automated_preflight_hypotheses", lambda *args, **kwargs: []
    )

    def validator(hypotheses, *args, **kwargs):
        validator_inputs.extend(hypotheses)
        return []

    monkeypatch.setattr(main, "validate_all", validator)
    monkeypatch.setattr(main, "validate_all_adaptive", validator)
    monkeypatch.setattr(
        "web_chain_cli.terminal_summary.render_summary",
        lambda *args, **kwargs: "stub summary",
    )

    main.main(
        [
            target,
            "--har",
            str(artifact),
            "--profile",
            "generic",
            "--scanners",
            "katana",
            "--no-adaptive",
            "--reasoning-mode",
            "fallback",
            "--no-use-llm-generation",
            "--yes",
            "--output",
            str(destination),
        ]
    )
    capsys.readouterr()

    report = json.loads(destination.read_text())
    passive = report["passive_har_candidate_discovery"]
    (candidate,) = passive["artifacts"][0]["candidates"]
    source = passive["artifacts"][0]
    assert passive["schema_version"] == 2
    assert passive["candidate_count"] == 1
    assert candidate["status"] == "incomplete"
    assert candidate["semantic_assessment"] == "unknown"
    assert candidate["reason_codes"][0] == "INFERRED_CROSS_PRINCIPAL_RESOURCE_RELATIONSHIP"
    assert candidate["validation_eligible"] is False
    assert candidate["validation_dispatched"] is False
    assert "relationship.resource_identity_confirmation" in candidate["missing_prerequisites"]
    assert "relationship.authorization_boundary" in candidate["missing_prerequisites"]
    assert candidate["resource_relationship"]["status"] == "inferred"
    assert candidate["resource_relationship"]["evidence_basis"] == ["inferred"]
    assert len(source["resource_identity_inferences"]) == 1
    assert source["resource_identity_inferences"][0]["status"] == "inferred"
    assert source["resource_identity_inferences"][0]["resource_ref"].startswith("R-")
    assert source["resource_identity_inferences"][0]["read_request_location"] == (
        "request_path_segment[2]"
    )
    assert passive["validation_requests_dispatched"] == 0
    assert validator_inputs == []
    assert report["validation_control"]["events"] == []
    assert len(source["principal_context_evidence"]) == 2
    assert source["diagnostics"]["principal_context_observation_count"] == 2
    assert {tuple(item["authentication_response_statuses"][0])
            for item in source["principal_context_evidence"]} == {
        ("HAR-0000", 200), ("HAR-0001", 200),
    }
    source_contexts = {
        item["source_reference"]: item["principal_ref"]
        for item in source["observations"]
    }
    assert source_contexts["HAR-0002"] != source_contexts["HAR-0003"]
    assert all(item["principal_context_available"] for item in source["observations"]
               if item["source_reference"] in {"HAR-0002", "HAR-0003"})
    serialized_report = json.dumps(report)
    assert reference not in serialized_report
    assert owner_token not in serialized_report
    assert actor_token not in serialized_report
    assert owner_subject not in serialized_report
    assert actor_subject not in serialized_report
    assert source["resource_identity_inferences"][0]["resource_ref"] in serialized_report
    assert any(
        item["source"] == "har" and "/records/{opaque}" in item["value"]
        for item in report["findings"]
    )
