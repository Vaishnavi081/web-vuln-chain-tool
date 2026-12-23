"""Run the controlled discovery benchmark against isolated loopback fixtures."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
from threading import Thread

import yaml

from benchmarking.candidate_eval import _matches, _proposal_signature
from benchmarking.controlled_discovery_eval import DEFAULT_DIR, evaluate
from evidence.candidates import analyze_offline_candidates
from evidence.diagnostics import assess_contract_readiness
from evidence.records import build_operation_inventory, observation_from_finding
from fixtures.positive_chain.alternate_mass_assignment import AlternateMassAssignmentServer
from fixtures.positive_chain.nested_tenant_idor import NestedTenantIdorServer
from fixtures.positive_chain.portable_idor import PortableIdorServer
from fixtures.positive_chain.server import PositiveMassAssignmentServer
from reasoning.react_loop import generate_hypotheses
from validation.evidence import evidence_assessment
from validation.validator import validate_hypothesis

_DATASET_SPLITS = ("development", "holdout")


def _custom_profile(kind: str, temporary: str) -> tuple[str, str]:
    if kind == "alternate_mass":
        profile = {
            "adapter": "controlled-alt-mass",
            "registration_domain": "example.test",
            "registration_identity_field": "handle",
            "registration_password_field": "passphrase",
            "login_identity_field": "handle",
            "login_password_field": "passphrase",
            "register_path": "/identity/new",
            "register_method": "POST",
            "register_content_type": "application/json",
            "login_path": "/sessions",
            "login_method": "POST",
            "login_content_type": "application/json",
            "protected_path": "/control",
            "protected_method": "GET",
            "registration_fields": ["handle", "passphrase", "permission"],
            "login_fields": ["handle", "passphrase"],
            "privilege_fields": ["permission"],
            "privilege_values": {"permission": "root"},
            "token_paths": ["session.token"],
            "registration_assertion": {"account.permission": "root"},
            "admin_confirmation": {"json_equals": {"security.access": "root"}},
            "allow_unsignaled_chains": False,
        }
        profile_class = "alternate_mass_assignment_reference"
    else:
        profile = {
            "adapter": "controlled-portable-idor",
            "registration_domain": "example.test",
            "registration_repeat_field": None,
            "idor_workflow": {
                "register_path": "/accounts",
                "login_path": "/sessions",
                "create_mode": "request",
                "create_path": "/records",
                "object_path": "/records/{record_id}",
                "identity_field": "email",
                "password_field": "password",
                "identity_template": "controlled-{run}-{principal}@example.test",
                "auth_header": "Authorization",
                "auth_prefix": "Bearer ",
                "token_path": "session.token",
                "registration_id_path": "account.id",
                "principal_id_source": "login",
                "principal_id_path": "session.account.id",
                "principal_role_path": "session.account.role",
                "object_id_path": "record.id",
                "owner_id_path": "record.owner.accountId",
                "marker_path": "record.tag",
                "marker_field": "tag",
            },
        }
        profile_class = "portable_idor_reference"
    path = Path(temporary) / f"{kind}.yaml"
    path.write_text(yaml.safe_dump(profile), encoding="utf-8")
    return str(path), profile_class


def _server(fixture_id: str):
    if fixture_id.startswith("positive_chain.server.PositiveMassAssignmentServer"):
        allow = "ignore_privilege" not in fixture_id
        return PositiveMassAssignmentServer(
            ("127.0.0.1", 0), allow_privilege_assignment=allow
        )
    if fixture_id.startswith("positive_chain.alternate_mass_assignment"):
        return AlternateMassAssignmentServer(("127.0.0.1", 0))
    if fixture_id.startswith("positive_chain.nested_tenant_idor"):
        return NestedTenantIdorServer(("127.0.0.1", 0))
    if fixture_id.startswith("positive_chain.portable_idor"):
        return PortableIdorServer(("127.0.0.1", 0))
    raise ValueError(f"unknown controlled fixture {fixture_id}")


def _profile_for(case: dict, temporary: str) -> tuple[str | None, str | None]:
    fixture = case["fixture_id"]
    if "alternate_mass_assignment" in fixture:
        return _custom_profile("alternate_mass", temporary)
    if "nested_tenant_idor" in fixture:
        profile = {
            "adapter": "controlled-nested-tenant-idor",
            "registration_domain": "example.test",
            "registration_repeat_field": None,
            "idor_workflow": {
                "register_path": "/identity/enroll",
                "login_path": "/security/sessions",
                "create_mode": "request",
                "create_path": "/tenants/alpha/documents",
                "object_path": "/vault/documents/{document_id}",
                "identity_field": "mail",
                "password_field": "secret",
                "identity_template": "controlled-{run}-{principal}@example.test",
                "auth_header": "Authorization",
                "auth_prefix": "Bearer ",
                "token_path": "authentication.access.token",
                "registration_id_path": "principal.id",
                "principal_id_source": "login",
                "principal_id_path": "authentication.principal.id",
                "principal_role_path": "authentication.principal.category",
                "object_id_path": "payload.identity.document",
                "owner_id_path": "payload.ownership.principal.id",
                "marker_path": "payload.data.caption",
                "marker_field": "caption",
            },
        }
        path = Path(temporary) / "nested-tenant-idor.yaml"
        path.write_text(yaml.safe_dump(profile), encoding="utf-8")
        return str(path), "nested_tenant_idor_reference"
    if "portable_idor" in fixture:
        return _custom_profile("portable_idor", temporary)
    if case["case_id"] == "dev_standard_multi_session_idor":
        profile = {
            "adapter": "controlled-standard-idor",
            "registration_domain": "example.test",
            "registration_repeat_field": None,
            "idor_workflow": {
                "register_path": "/register",
                "login_path": "/login",
                "create_mode": "request",
                "create_path": "/objects",
                "object_path": "/objects/{object_id}",
                "identity_field": "email",
                "password_field": "password",
                "identity_template": "controlled-{run}-{principal}@example.test",
                "auth_header": "Authorization",
                "auth_prefix": "Bearer ",
                "token_path": "access_token",
                "registration_id_path": "data.id",
                "principal_id_source": "login",
                "principal_id_path": "principal_id",
                "principal_role_path": "principal_role",
                "object_id_path": "id",
                "owner_id_path": "ownerId",
                "marker_path": "label",
                "marker_field": "label",
            },
        }
        path = Path(temporary) / "standard-idor.yaml"
        path.write_text(yaml.safe_dump(profile), encoding="utf-8")
        return str(path), "standard_idor_reference"
    if case["case_id"] in {
        "dev_standard_mass_assignment",
        "dev_ignored_privilege_field",
        "dev_contradictory_operation_metadata",
    }:
        return "test-fixture", "standard_mass_assignment_test_fixture"
    return None, None


def _validation_outcome(runs: list[dict]) -> str:
    statuses = {item["status"] for item in runs}
    if not statuses:
        return "not_attempted"
    if len(statuses) == 1:
        return next(iter(statuses))
    return "mixed"


def run() -> dict:
    results = {}
    with tempfile.TemporaryDirectory(prefix="controlled-discovery-v1-") as temporary:
        for split in _DATASET_SPLITS:
            data = json.loads(
                (DEFAULT_DIR / f"{split}_applications.json").read_text(encoding="utf-8")
            )
            truth = json.loads(
                (DEFAULT_DIR / f"{split}_ground_truth.json").read_text(encoding="utf-8")
            )
            applications = []
            for case in data["applications"]:
                if case.get("profile_free_discovery") is not True:
                    raise ValueError("candidate discovery inputs must be labelled profile-free")
                server = _server(case["fixture_id"])
                worker = Thread(target=server.serve_forever, daemon=True)
                worker.start()
                try:
                    base = f"http://127.0.0.1:{server.server_port}"
                    findings = []
                    for finding in case["findings"]:
                        item = json.loads(json.dumps(finding))
                        item["value"] = item["value"].replace(
                            "https://{app}.fixture", base
                        )
                        findings.append(item)
                    profile, profile_class = _profile_for(case, temporary)
                    labels = truth["applications"][case["case_id"]]
                    discovery = evaluate_case(findings, labels, case["case_id"])
                    candidates_by_family = {}
                    for proposal in discovery["proposals"]:
                        candidates_by_family.setdefault(proposal["family"], []).append(proposal)

                    validation = []
                    if discovery["proposals"] and profile:
                        for family, candidates in sorted(candidates_by_family.items()):
                            hypotheses = generate_hypotheses(
                                findings,
                                target_chains=[family],
                                profile=profile,
                                use_llm=False,
                            )
                            for hypothesis in hypotheses:
                                success = validate_hypothesis(hypothesis, base)
                                evidence = evidence_assessment(
                                    hypothesis.evidence, status=hypothesis.status
                                )
                                validation.append({
                                    "family": family,
                                    "candidate_id": candidates[0]["candidate_id"],
                                    "candidate_judgement": candidates[0]["judgement"],
                                    "status": hypothesis.status,
                                    "confirmed": bool(
                                        success and hypothesis.status == "confirmed"
                                    ),
                                    "evidence_grade": evidence["grade"],
                                    "request_count": sum(
                                        1 for item in hypothesis.evidence
                                        if type(item.get("status_code")) is int
                                    ),
                                    "profile_class": profile_class,
                                })
                    applications.append({
                        "case_id": case["case_id"],
                        "fixture_id": case["fixture_id"],
                        "discovery": discovery,
                        "validation_runs": validation,
                        "validation_outcome": _validation_outcome(validation),
                    })
                finally:
                    server.shutdown()
                    server.server_close()
                    worker.join(timeout=2)

            offline = evaluate(DEFAULT_DIR / f"{split}_applications.json")
            totals = {
                "schema_version": 1,
                "dataset_id": data["dataset_id"],
                "ground_truth_dataset_id": truth["dataset_id"],
                "ground_truth_label_sha256": hashlib.sha256(
                    json.dumps(
                        truth["applications"], sort_keys=True, separators=(",", ":")
                    ).encode()
                ).hexdigest(),
                "application_case_count": len(applications),
                "labelled_relationship_count": sum(
                    len(items) for items in truth["applications"].values()
                ),
                "proposed_relationship_count": sum(
                    item["discovery"]["proposed_relationship_count"]
                    for item in applications
                ),
                "correct_match_count": sum(
                    item["discovery"]["correct_match_count"] for item in applications
                ),
                "false_positive_count": sum(
                    item["discovery"]["false_positive_count"] for item in applications
                ),
                "missed_relationship_count": sum(
                    item["discovery"]["missed_relationship_count"]
                    for item in applications
                ),
                "offline_discovery_metrics": offline["metrics"],
                "metrics": {},
                "applications": applications,
            }
            attempted_candidate_ids = {
                item["candidate_id"]
                for case in applications
                for item in case["validation_runs"]
            }
            validation_runs = [
                item for case in applications for item in case["validation_runs"]
            ]
            statuses = {}
            for item in validation_runs:
                statuses[item["status"]] = statuses.get(item["status"], 0) + 1
            totals["metrics"] = {
                "precision": (
                    totals["correct_match_count"]
                    / (totals["correct_match_count"] + totals["false_positive_count"])
                    if totals["correct_match_count"] + totals["false_positive_count"]
                    else None
                ),
                "recall": (
                    totals["correct_match_count"]
                    / (totals["correct_match_count"] + totals["missed_relationship_count"])
                    if totals["correct_match_count"] + totals["missed_relationship_count"]
                    else None
                ),
                "profile_free_discovery": all(
                    case.get("profile_free_discovery") is True
                    for case in data["applications"]
                ),
                "validation_attempted_candidate_count": len(attempted_candidate_ids),
                "unvalidated_candidate_count": (
                    totals["proposed_relationship_count"] - len(attempted_candidate_ids)
                ),
                "validation_run_count": len(validation_runs),
                "validation_status_counts": statuses,
            }
            results[split] = totals
    return results


def _combined_report(results: dict) -> dict:
    splits = {name: results[name] for name in _DATASET_SPLITS}
    totals = {
        field: sum(report[field] for report in splits.values())
        for field in (
            "application_case_count",
            "labelled_relationship_count",
            "proposed_relationship_count",
            "correct_match_count",
            "false_positive_count",
            "missed_relationship_count",
        )
    }
    status_counts = {}
    for report in splits.values():
        for status, count in report["metrics"]["validation_status_counts"].items():
            status_counts[status] = status_counts.get(status, 0) + count
    attempted = sum(
        report["metrics"]["validation_attempted_candidate_count"]
        for report in splits.values()
    )
    unvalidated = sum(
        report["metrics"]["unvalidated_candidate_count"]
        for report in splits.values()
    )
    return {
        "schema_version": 1,
        "report_id": "controlled-discovery-v1-combined",
        **totals,
        "ground_truth_label_sha256_by_split": {
            name: report["ground_truth_label_sha256"]
            for name, report in splits.items()
        },
        "metrics": {
            "precision": (
                totals["correct_match_count"] / totals["proposed_relationship_count"]
                if totals["proposed_relationship_count"] else None
            ),
            "recall": (
                totals["correct_match_count"] / totals["labelled_relationship_count"]
                if totals["labelled_relationship_count"] else None
            ),
            "profile_free_discovery": all(
                report["metrics"]["profile_free_discovery"]
                for report in splits.values()
            ),
            "candidate_not_generated_for_label_count": totals["missed_relationship_count"],
            "candidate_generated_count": totals["proposed_relationship_count"],
            "validation_attempted_candidate_count": attempted,
            "candidate_generated_but_unvalidated_count": unvalidated,
            "validation_status_counts": status_counts,
            "split_metrics": {
                name: {
                    "precision": report["metrics"]["precision"],
                    "recall": report["metrics"]["recall"],
                }
                for name, report in splits.items()
            },
        },
    }


def evaluate_case(findings: list[dict], labels: list[dict], case_id: str) -> dict:
    observations = [observation_from_finding(item) for item in findings]
    if any(item is None for item in observations):
        raise ValueError("live discovery input contains unusable evidence")
    inventory = build_operation_inventory(observations)
    analysis = analyze_offline_candidates(inventory, assess_contract_readiness(inventory))
    by_op = {item.operation_id: item for item in inventory.operations}
    by_obs = {item.observation_id: item for item in inventory.observations}
    proposals = []
    matched = set()
    for proposal in analysis.proposals:
        signature = _proposal_signature(proposal, by_op, by_obs)
        index = next(
            (i for i, label in enumerate(labels)
             if i not in matched and _matches(signature, label)),
            None,
        )
        if index is not None:
            matched.add(index)
        stable_candidate_id = "CD-" + hashlib.sha256(
            json.dumps(
                [case_id, signature["family"], signature["roles"]],
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
        ).hexdigest()[:16]
        proposals.append({
            "candidate_id": stable_candidate_id,
            "family": proposal.family,
            "judgement": "matched" if index is not None else "false_positive",
            "label_index": index,
            "uncertainty": proposal.uncertainty,
            "validation_eligible": proposal.validation_eligible,
            "role_finding_ids": signature["roles"],
        })
    return {
        "labelled_relationship_count": len(labels),
        "proposed_relationship_count": len(analysis.proposals),
        "correct_match_count": len(matched),
        "false_positive_count": len(analysis.proposals) - len(matched),
        "missed_relationship_count": len(labels) - len(matched),
        "proposals": proposals,
    }


def main() -> int:
    results = run()
    for split in _DATASET_SPLITS:
        report = results[split]
        (DEFAULT_DIR / f"{split}_end_to_end_report.json").write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print(
            split,
            [
                (
                    app["case_id"],
                    app["discovery"]["correct_match_count"],
                    app["discovery"]["false_positive_count"],
                    app["validation_outcome"],
                )
                for app in report["applications"]
            ],
        )
    combined = _combined_report(results)
    (DEFAULT_DIR / "combined_report.json").write_text(
        json.dumps(combined, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print("combined", combined["metrics"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
