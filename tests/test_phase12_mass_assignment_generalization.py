from copy import deepcopy
from pathlib import Path

import pytest
import yaml

from normalize.imported_specs import import_openapi
from reasoning.chain_contracts import evaluate_deterministic_contracts


PROFILE = "fixtures/phase12/membership-access-mass-assignment-profile.yaml"
ROUTES = "fixtures/phase12/membership-access-mass-assignment.openapi.yaml"
BASE_URL = "http://127.0.0.1:8781"


def _findings():
    return import_openapi(ROUTES, BASE_URL)[0]


def _profile_variant(tmp_path, name, update):
    profile = yaml.safe_load(Path(PROFILE).read_text(encoding="utf-8"))
    update(profile)
    path = tmp_path / f"{name}.yaml"
    path.write_text(yaml.safe_dump(profile), encoding="utf-8")
    return str(path)


def test_missing_registration_operation_abstains():
    findings = _findings()
    findings = [item for item in findings if not (
        item["detail"]["method"].upper() == "POST"
        and item["value"].endswith("/members/enroll")
    )]

    hypotheses, diagnostics = evaluate_deterministic_contracts(
        findings, profile=PROFILE, target_chains=["mass_assignment_to_admin"],
    )

    assert hypotheses == []
    assert diagnostics[0]["state"] == "abstained"
    assert "observed operation POST /members/enroll" in diagnostics[0]["missing"]


@pytest.mark.parametrize("gap", ["identity", "privilege"])
def test_incomplete_identity_or_privilege_evidence_abstains(tmp_path, gap):
    findings = _findings()
    if gap == "identity":
        profile = _profile_variant(
            tmp_path, gap,
            lambda data: data.update(registration_identity_field="email"),
        )
    else:
        registration = next(
            item for item in findings
            if item["detail"]["method"].upper() == "POST"
            and item["value"].endswith("/members/enroll")
        )
        registration["detail"].pop("field_semantics", None)
        profile = _profile_variant(
            tmp_path, gap,
            lambda data: data.update(privilege_fields=[]),
        )

    hypotheses, diagnostics = evaluate_deterministic_contracts(
        findings, profile=profile, target_chains=["mass_assignment_to_admin"],
    )

    assert hypotheses == []
    assert diagnostics[0]["state"] == "abstained"
    assert "complete final-effect assertion" in diagnostics[0]["missing"]


def test_conflicting_registration_operation_roles_abstain():
    findings = _findings()
    registration = next(
        item for item in findings
        if item["detail"]["method"].upper() == "POST"
        and item["value"].endswith("/members/enroll")
    )
    conflicting = deepcopy(registration)
    registration["detail"]["operation_role"] = "registration"
    conflicting["source"] = "har"
    conflicting["detail"]["operation_role"] = "privileged_access"

    hypotheses, diagnostics = evaluate_deterministic_contracts(
        findings + [conflicting], profile=PROFILE,
        target_chains=["mass_assignment_to_admin"],
    )

    assert hypotheses == []
    assert diagnostics[0]["state"] == "abstained"
    assert any("operation roles disagree" in item for item in diagnostics[0]["missing"])
