from copy import deepcopy
from threading import Thread
from pathlib import Path

import pytest
import yaml

from config.scope import ScopeContract
from config.profiles import get_profile
from fixtures.phase12.tenant_membership_idor import TenantMembershipIdorServer
from normalize.imported_specs import import_openapi
from reasoning.chain_contracts import (
    evaluate_deterministic_contracts,
    generate_deterministic_hypotheses,
)
from validation.validator import validate_hypothesis


PROFILE = "fixtures/phase12/tenant-membership-profile.yaml"
ROUTES = "fixtures/phase12/tenant-membership-routes.openapi.yaml"


def _hypothesis(base_url):
    findings, meta = import_openapi(ROUTES, base_url)
    assert meta["routes_imported"] == 4
    hypotheses = generate_deterministic_hypotheses(
        findings, profile=PROFILE, target_chains=["multi_session_idor_read"],
    )
    assert len(hypotheses) == 1
    return hypotheses[0]


def _profile_variant(tmp_path, field, value):
    profile = yaml.safe_load(Path(PROFILE).read_text(encoding="utf-8"))
    profile["idor_workflow"][field] = value
    path = tmp_path / f"missing-{field}.yaml"
    path.write_text(yaml.safe_dump(profile), encoding="utf-8")
    return str(path)


def _run_server(*, enforce_workspace_membership=False):
    server = TenantMembershipIdorServer(
        ("127.0.0.1", 0),
        enforce_workspace_membership=enforce_workspace_membership,
    )
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    return server, worker, f"http://127.0.0.1:{server.server_port}"


def test_independent_membership_profile_binds_and_confirms_cross_workspace_read():
    server, worker, base_url = _run_server()
    try:
        assert get_profile(PROFILE)["adapter"] == "tenant-membership-reference"
        hypothesis = _hypothesis(base_url)

        assert validate_hypothesis(hypothesis, base_url)
        assert hypothesis.status == "confirmed"
        assert hypothesis.evidence[-2]["baseline_kind"] == "unauthenticated_same_resource"
        assert hypothesis.evidence[-2]["status_code"] == 401
        assert hypothesis.evidence[-2]["independent_observation"] is True
        assert (hypothesis.evidence[-2]["resource_fingerprint"]
                == hypothesis.evidence[-1]["resource_fingerprint"])
        assert hypothesis.to_dict()["evidence_grade"] == "E2"

        records = list(server.records.values())
        owner, actor = server.principals.values()
        assert owner["memberships"][0]["workspace"] != actor["memberships"][0]["workspace"]
        assert records[0]["workspace"] == owner["memberships"][0]["workspace"]
        assert records[0]["audit"]["createdBy"]["subject"] == owner["key"]
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)


def test_membership_scope_negative_control_denies_other_workspace_member():
    server, worker, base_url = _run_server(enforce_workspace_membership=True)
    try:
        hypothesis = _hypothesis(base_url)

        assert not validate_hypothesis(hypothesis, base_url)
        assert hypothesis.status == "failed"
        assert hypothesis.evidence[-1]["status_code"] == 403
        assert hypothesis.evidence[-1].get("confirmation_ok") is not True
        owner, actor = server.principals.values()
        assert owner["memberships"][0]["workspace"] != actor["memberships"][0]["workspace"]
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)


def test_missing_object_route_abstains_during_contract_binding():
    findings, _ = import_openapi(ROUTES, "http://127.0.0.1:8765")
    findings = [item for item in findings if not (
        item["detail"]["method"].upper() == "GET"
        and item["value"].endswith("/vault/records/{record_key}")
    )]

    hypotheses, diagnostics = evaluate_deterministic_contracts(
        findings, profile=PROFILE, target_chains=["multi_session_idor_read"],
    )

    assert hypotheses == []
    idor = diagnostics[0]
    assert idor["state"] == "abstained"
    assert "observed operation GET /vault/records/{record_key}" in idor["missing"]


@pytest.mark.parametrize(
    ("profile_field", "missing_response_path", "missing_variable", "request_count"),
    [
        ("object_id_path", "record.missingKey", "object_id", 3),
        ("principal_id_path", "session.subject.missingKey", "principal_id", 6),
    ],
)
def test_missing_runtime_resource_or_principal_identity_stops_before_final_read(
    tmp_path, profile_field, missing_response_path, missing_variable, request_count,
):
    server, worker, base_url = _run_server()
    scope = ScopeContract.for_target(base_url)
    try:
        findings, _ = import_openapi(ROUTES, base_url)
        profile = _profile_variant(tmp_path, profile_field, missing_response_path)
        hypotheses = generate_deterministic_hypotheses(
            findings, profile=profile, target_chains=["multi_session_idor_read"],
        )
        assert len(hypotheses) == 1

        assert not validate_hypothesis(hypotheses[0], base_url, scope=scope)
        assert hypotheses[0].status == "inconclusive"
        assert hypotheses[0].evidence[-1]["error"] == "dependency"
        assert "required variables not bound" in hypotheses[0].evidence[-1]["reason"]
        assert missing_variable in hypotheses[0].evidence[-1]["reason"]
        assert not any(event.get("baseline_kind") for event in hypotheses[0].evidence)
        assert scope.summary()["total_http_requests"] == request_count
    finally:
        scope.close_scanner_proxies()
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)


def test_conflicting_read_operation_metadata_abstains_as_ambiguous():
    findings, _ = import_openapi(ROUTES, "http://127.0.0.1:8765")
    read = next(
        item for item in findings
        if item["detail"]["method"].upper() == "GET"
        and item["value"].endswith("/vault/records/{record_key}")
    )
    read["detail"]["operation_role"] = "object_read"
    conflicting = deepcopy(read)
    conflicting["source"] = "har"
    conflicting["detail"]["operation_role"] = "workspace_catalog"

    hypotheses, diagnostics = evaluate_deterministic_contracts(
        findings + [conflicting], profile=PROFILE,
        target_chains=["multi_session_idor_read"],
    )

    assert hypotheses == []
    idor = diagnostics[0]
    assert idor["state"] == "abstained"
    assert any("operation roles disagree" in item for item in idor["missing"])
