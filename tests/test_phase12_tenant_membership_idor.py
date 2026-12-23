from threading import Thread

from config.profiles import get_profile
from fixtures.phase12.tenant_membership_idor import TenantMembershipIdorServer
from normalize.imported_specs import import_openapi
from reasoning.chain_contracts import generate_deterministic_hypotheses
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
