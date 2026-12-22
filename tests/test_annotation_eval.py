from copy import deepcopy
import json

import pytest

from web_chain_cli.annotation_eval import (
    THRESHOLD_PROFILE, digest, evaluate,
    evaluate_capability_annotations, main,
)
from web_chain_cli.annotation_eval_packets import _legacy_hash, evaluate_packet_reports


def bundle():
    evidence = {"schema_version": 1, "dataset_id": "audit-demo", "kind": "synthetic",
        "fields": {"format": ["json", "html"]}, "records": [
            {"record_id": "A", "evidence": {"E1": "The documented response format is JSON."}},
            {"record_id": "B", "evidence": {"E1": "The response format is not documented."}},
        ]}
    quote = {"id": "E1", "quote": "response format is JSON"}
    fields = [{"format": {"value": "json", "citations": [quote]}},
              {"format": {"value": None, "citations": []}}]
    reviews = {"schema_version": 1, "dataset_id": "audit-demo", "evidence_sha256": digest(evidence),
        "records": [{"record_id": record_id, "status": "reviewed", "reviewer": "fixture-author",
                     "reviewer_kind": "human", "independent": False, "blinded": False,
                     "fields": deepcopy(value)} for record_id, value in zip(("A", "B"), fields)]}
    predictions = {"schema_version": 1, "dataset_id": "audit-demo", "evidence_sha256": digest(evidence),
        "run": {"kind": "synthetic", "model": "fixture", "prompt_sha256": "a" * 64},
        "records": [{"record_id": record_id, "fields": deepcopy(value)}
                    for record_id, value in zip(("A", "B"), fields)]}
    return evidence, reviews, predictions


def capability_bundle():
    evidence = {"schema_version": 1, "dataset_id": "capability-demo", "kind": "synthetic",
        "threshold_profile": "capability_predicates_v1", "records": [
            {"record_id": "F-001", "evidence": {"E1": "The public route issues a user session token."}},
        ]}
    annotations = {
        "status": "reviewed",
        "capabilities": [{"object_type": "session", "identity": "user", "name": "jwt"}],
        "preconditions": [],
        "evidence_refs": ["E1"],
    }
    reviews = {"schema_version": 1, "dataset_id": evidence["dataset_id"],
        "evidence_sha256": digest(evidence), "records": [
            {"record_id": "F-001", "status": "reviewed", "reviewer": "reviewer-a",
             "reviewer_kind": "human", "independent": False, "blinded": False,
             "chain_annotation": deepcopy(annotations)}
        ]}
    predictions = {"schema_version": 1, "dataset_id": evidence["dataset_id"],
        "evidence_sha256": digest(evidence),
        "run": {"kind": "model", "model": "saved-model", "prompt_sha256": "c" * 64},
        "records": [{"record_id": "F-001",
                     "chain_annotation": {**deepcopy(annotations), "status": "generated"}}]}
    return evidence, reviews, predictions


def test_correct_labels_with_citations_and_explicit_unknown():
    result = evaluate(*bundle())
    assert result["metrics"]["citation_gated_agreement"] == {"numerator": 2, "denominator": 2, "value": 1}
    assert result["metrics"]["citation_integrity"]["denominator"] == 1
    assert result["metrics"]["abstention_rate"]["value"] == .5
    assert result["evaluation_scope"] == "synthetic_smoke_test"
    assert result["semantic_support"] == "not_automatically_assessed"
    assert result["coverage"]["independent_blind_review_declared"] == 0
    assert "response format is JSON" not in json.dumps(result)


def test_capability_predicate_sets_match_exactly_and_stay_descriptive():
    result = evaluate_capability_annotations(*capability_bundle())
    assert result["status"] == "scored"
    assert result["annotation_scope"] == "capability_and_precondition_predicate_sets"
    assert result["metrics"]["capability_set_exact_match"] == {"numerator": 1, "denominator": 1, "value": 1}
    assert result["metrics"]["precondition_set_exact_match"] == {"numerator": 1, "denominator": 1, "value": 1}
    assert result["metrics"]["exact_annotation_agreement"] == {"numerator": 1, "denominator": 1, "value": 1}
    assert result["metrics"]["evidence_ref_integrity"]["value"] == 1
    assert result["threshold_evaluation"]["status"] == "descriptive_only"
    assert result["threshold_evaluation"]["observed_verdict"] == "thresholds_met"
    assert "thresholds_not_empirically_calibrated" in result["threshold_evaluation"]["reasons"]


@pytest.mark.parametrize("field", ["capabilities", "preconditions"])
def test_capability_predicate_object_identity_near_miss_fails_exact_set(field):
    evidence, reviews, predictions = capability_bundle()
    annotations = predictions["records"][0]["chain_annotation"]
    if field == "capabilities":
        annotations[field][0]["identity"] = "admin"
    else:
        reviews["records"][0]["chain_annotation"][field] = [
            {"object_type": "session", "identity": "user", "name": "jwt"}]
        annotations[field] = [{"object_type": "session", "identity": "other", "name": "jwt"}]
    result = evaluate_capability_annotations(evidence, reviews, predictions)
    metric = "capability_set_exact_match" if field == "capabilities" else "precondition_set_exact_match"
    assert result["metrics"][metric]["value"] == 0
    assert result["metrics"]["exact_annotation_agreement"]["value"] == 0
    assert result["threshold_evaluation"]["observed_verdict"] == "thresholds_not_met"


def test_capability_predicate_set_supports_multiple_objects_without_collapsing_them():
    evidence, reviews, predictions = capability_bundle()
    multiple = [
        {"object_type": "session", "identity": "user", "name": "jwt"},
        {"object_type": "session", "identity": "admin", "name": "jwt"},
    ]
    for doc in (reviews, predictions):
        annotation_key = "chain_annotation"
        doc["records"][0][annotation_key]["capabilities"] = deepcopy(multiple)
    result = evaluate_capability_annotations(evidence, reviews, predictions)
    assert result["metrics"]["capabilities"]["predicate_precision"] == {
        "numerator": 2, "denominator": 2, "value": 1}
    assert result["metrics"]["capabilities"]["predicate_recall"]["value"] == 1
    assert result["metrics"]["capability_set_exact_match"]["value"] == 1


def test_capability_empty_set_is_not_the_same_as_abstention():
    evidence, reviews, predictions = capability_bundle()
    predictions["records"][0]["chain_annotation"]["preconditions"] = None
    result = evaluate_capability_annotations(evidence, reviews, predictions)
    assert result["metrics"]["precondition_set_exact_match"]["value"] == 0
    assert result["metrics"]["preconditions"]["abstentions"] == 1


def test_capability_invalid_reference_is_reported_separately_from_label_match():
    evidence, reviews, predictions = capability_bundle()
    predictions["records"][0]["chain_annotation"]["evidence_refs"] = ["missing"]
    result = evaluate_capability_annotations(evidence, reviews, predictions)
    assert result["metrics"]["capability_set_exact_match"]["value"] == 1
    assert result["metrics"]["evidence_ref_integrity"] == {
        "numerator": 0, "denominator": 1, "value": 0}
    assert result["coverage"]["invalid_prediction_records"] == 1


def test_capability_explicit_empty_sets_still_require_evidence_refs():
    evidence, reviews, predictions = capability_bundle()
    annotations = predictions["records"][0]["chain_annotation"]
    annotations["capabilities"] = []
    annotations["preconditions"] = []
    annotations["evidence_refs"] = []
    result = evaluate_capability_annotations(evidence, reviews, predictions)
    assert result["metrics"]["evidence_ref_integrity"] == {
        "numerator": 0, "denominator": 1, "value": 0}
    assert result["coverage"]["invalid_prediction_records"] == 1


def test_capability_predicate_terms_are_open_schema_and_wrong_terms_score_as_mismatch():
    evidence, reviews, predictions = capability_bundle()
    predictions["records"][0]["chain_annotation"]["capabilities"] = [
        {"object_type": "invented-type", "identity": "user", "name": "jwt"}]
    result = evaluate_capability_annotations(evidence, reviews, predictions)
    assert result["status"] == "scored"
    assert result["metrics"]["capabilities"]["predicate_precision"]["value"] == 0
    assert result["metrics"]["capability_set_exact_match"]["value"] == 0


def test_capability_schema_cli_dispatch(tmp_path, capsys):
    evidence, reviews, predictions = capability_bundle()
    inputs = []
    for name, document in (("evidence", evidence), ("reviews", reviews), ("predictions", predictions)):
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps(document))
        inputs.extend([f"--{name}", str(path)])
    output = tmp_path / "capability-report.json"
    assert main(["--schema", "capability", *inputs, "-o", str(output)]) == 0
    assert json.loads(output.read_text())["annotation_scope"] == "capability_and_precondition_predicate_sets"
    assert "exact_annotation_agreement" in capsys.readouterr().out


def test_partial_agreement_counts_fields_but_fails_complete_record():
    evidence, reviews, predictions = bundle()
    evidence["fields"].update(language=["English", "French"], subject=["format", "size"])
    for doc in (reviews, predictions):
        doc["evidence_sha256"] = digest(evidence)
        for record in doc["records"]:
            for key, label in (("language", "English"), ("subject", "format")):
                record["fields"][key] = {"value": label, "citations": [{"id": "E1", "quote": "response format"}]}
    predictions["records"][0]["fields"]["subject"]["value"] = "size"
    report = evaluate(evidence, reviews, predictions)
    assert report["metrics"]["label_agreement"]["value"] == 5 / 6
    assert report["metrics"]["complete_record_agreement"]["value"] == .5
    assert report["per_field"]["subject"]["label_agreement"]["value"] == .5
    assert report["metrics"]["cited_disagreement_rate"] == {"numerator": 1, "denominator": 5, "value": 1 / 5}
    assert report["metrics"]["reviewed_record_disagreement_rate"] == {
        "numerator": 1, "denominator": 6, "value": 1 / 6}
    assert report["threshold_evaluation"]["cited_disagreement_record_ids"] == ["A"]
    assert report["metrics"]["assertions_on_reviewed_unknown"]["numerator"] == 0


def test_threshold_profile_bound_to_evidence_with_inclusive_limits():
    evidence, reviews, predictions = bundle()
    evidence.update(kind="recorded", threshold_profile=THRESHOLD_PROFILE)
    predictions["run"]["kind"] = "model"
    for doc in (evidence, reviews, predictions):
        doc["records"] = [dict(deepcopy(doc["records"][0]), record_id=str(i)) for i in range(10)]
    for doc in (reviews, predictions):
        doc["evidence_sha256"] = digest(evidence)
    for row in reviews["records"]:
        row.update(independent=True, blinded=True)
    for row in predictions["records"][:3]:
        row["fields"]["format"] = {"value": None, "citations": []}
    passing_observation = evaluate(evidence, reviews, predictions)["threshold_evaluation"]
    assert passing_observation["status"] == "descriptive_only"
    assert passing_observation["observed_verdict"] == "thresholds_met"
    assert "thresholds_not_empirically_calibrated" in passing_observation["reasons"]
    predictions["records"][3]["fields"]["format"]["value"] = "html"
    decision = evaluate(evidence, reviews, predictions)["threshold_evaluation"]
    assert decision["status"] == "descriptive_only"
    assert decision["observed_verdict"] == "thresholds_not_met"
    assert decision["checks_met"] == 2
    assert decision["checks_total"] == 4
    assert decision["checks"]["cited_disagreement_rate"]["value"] == 1 / 7
    assert decision["checks"]["cited_disagreement_rate"]["met"] is False
    assert decision["checks"]["label_agreement"]["met"] is False
    del evidence["threshold_profile"]
    with pytest.raises(ValueError, match="hash mismatch"):
        evaluate(evidence, reviews, predictions)


def test_no_assertions_leave_integrity_undefined():
    evidence, reviews, predictions = bundle()
    predictions["records"] = []
    decision = evaluate(evidence, reviews, predictions)["threshold_evaluation"]
    assert decision["status"] == "descriptive_only"
    assert decision["observed_verdict"] == "thresholds_not_met"
    assert decision["checks"]["citation_integrity"]["met"] is None
    assert "undefined_metric" in decision["reasons"]


def test_invalid_citation_cannot_hide_behind_correct_label():
    evidence, reviews, predictions = bundle()
    predictions["records"][0]["fields"]["format"]["citations"][0]["quote"] = "format is definitely JSON"
    result = evaluate(evidence, reviews, predictions)
    assert result["metrics"]["label_agreement"]["value"] == 1
    assert result["metrics"]["citation_gated_agreement"]["value"] == .5
    assert result["metrics"]["citation_integrity"]["value"] == 0
    assert result["coverage"]["invalid_prediction_records"] == 1


def test_citation_validity_is_independent_of_label_vocabulary():
    evidence, reviews, predictions = bundle()
    predictions["records"][0]["fields"]["format"]["value"] = "xml"
    result = evaluate(evidence, reviews, predictions)
    assert result["metrics"]["citation_integrity"]["value"] == 1
    assert result["metrics"]["citation_gated_agreement"]["value"] == .5


def test_assertion_missing_citations_stays_in_citation_denominator():
    evidence, reviews, predictions = bundle()
    del predictions["records"][0]["fields"]["format"]["citations"]
    result = evaluate(evidence, reviews, predictions)
    assert result["metrics"]["citation_integrity"] == {"numerator": 0, "denominator": 1, "value": 0}
    assert result["metrics"]["citation_gated_agreement"]["value"] == .5


def test_missing_predictions_are_failures_not_abstentions():
    evidence, reviews, predictions = bundle()
    predictions["records"] = []
    result = evaluate(evidence, reviews, predictions)
    assert result["metrics"]["citation_gated_agreement"] == {"numerator": 0, "denominator": 2, "value": 0}
    assert result["metrics"]["abstention_rate"]["value"] == 0
    assert result["metrics"]["citation_integrity"]["value"] is None
    assert result["coverage"]["missing_predictions"] == 2


def test_overclaims_and_false_abstentions_are_visible():
    evidence, reviews, predictions = bundle()
    predictions["records"][0]["fields"]["format"] = {"value": None, "citations": []}
    predictions["records"][1]["fields"]["format"] = {"value": "html", "citations": [
        {"id": "E1", "quote": "response format is not documented"}]}
    result = evaluate(evidence, reviews, predictions)
    assert result["metrics"]["citation_integrity"]["value"] == 1
    assert result["metrics"]["assertions_on_reviewed_unknown"]["value"] == 1
    assert result["metrics"]["abstentions_on_reviewed_known"]["value"] == 1
    assert result["metrics"]["citation_gated_agreement"]["value"] == 0


def test_citations_are_record_local():
    evidence, reviews, predictions = bundle()
    predictions["records"][1]["fields"]["format"] = deepcopy(predictions["records"][0]["fields"]["format"])
    result = evaluate(evidence, reviews, predictions)
    assert "quote_not_contiguous" in result["records"][1]["fields"][0]["errors"]


def test_citation_matching_normalizes_whitespace_but_never_skips_words():
    evidence, reviews, predictions = bundle()
    predictions["records"][0]["fields"]["format"]["citations"][0]["quote"] = "response\nformat\t is JSON"
    assert evaluate(evidence, reviews, predictions)["metrics"]["citation_gated_agreement"]["value"] == 1
    predictions["records"][0]["fields"]["format"]["citations"][0]["quote"] = "response is JSON"
    assert evaluate(evidence, reviews, predictions)["metrics"]["citation_gated_agreement"]["value"] == .5


def test_missing_and_extra_fields_cannot_disappear_from_record_score():
    evidence, reviews, predictions = bundle()
    predictions["records"][0]["fields"] = {}
    predictions["records"][1]["fields"]["extra"] = {"value": None, "citations": []}
    result = evaluate(evidence, reviews, predictions)
    assert result["metrics"]["missing_fields"] == 1
    assert result["metrics"]["complete_record_agreement"]["value"] == 0
    assert result["coverage"]["invalid_prediction_records"] == 2


def test_unreviewed_and_deferred_records_have_no_supervised_score():
    evidence, reviews, predictions = bundle()
    reviews["records"] = [{"record_id": "A", "status": "deferred"}]
    result = evaluate(evidence, reviews, predictions)
    assert result["status"] == "not_assessable"
    assert result["metrics"]["citation_gated_agreement"]["value"] is None
    assert result["coverage"]["missing_review"] == 1
    assert result["coverage"]["deferred_review"] == 1


@pytest.mark.parametrize("document", ["reviews", "predictions"])
def test_stale_or_duplicate_inputs_fail_closed(document):
    evidence, reviews, predictions = bundle()
    selected = reviews if document == "reviews" else predictions
    selected["evidence_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="hash mismatch"):
        evaluate(evidence, reviews, predictions)
    selected["evidence_sha256"] = digest(evidence)
    selected["records"].append(deepcopy(selected["records"][0]))
    with pytest.raises(ValueError, match="duplicate"):
        evaluate(evidence, reviews, predictions)


@pytest.mark.parametrize("part", ["evidence", "run", "review"])
def test_invalid_enum_types_raise_validation_errors(part):
    evidence, reviews, predictions = bundle()
    if part == "evidence":
        evidence["kind"] = []
        reviews["evidence_sha256"] = predictions["evidence_sha256"] = digest(evidence)
    elif part == "run":
        predictions["run"]["kind"] = {}
    else:
        reviews["records"][0]["status"] = []
    with pytest.raises(ValueError):
        evaluate(evidence, reviews, predictions)


def test_cli_writes_private_content_free_report_and_refuses_overwrite(tmp_path):
    paths = []
    for name, value in zip(("evidence", "reviews", "predictions"), bundle()):
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps(value))
        paths += [f"--{name}", str(path)]
    output = tmp_path / "report.json"
    args = paths + ["-o", str(output)]
    assert main(args) == 0
    original = output.read_bytes()
    with pytest.raises(SystemExit):
        main(args)
    assert output.read_bytes() == original
    assert json.loads(original)["status"] == "scored"


def test_cli_rejects_duplicate_json_keys(tmp_path):
    path = tmp_path / "duplicate.json"
    path.write_text('{"schema_version": 1, "schema_version": 1}')
    with pytest.raises(SystemExit):
        main(["--evidence", str(path), "--reviews", str(path), "--predictions", str(path),
              "-o", str(tmp_path / "out.json")])
    assert not (tmp_path / "out.json").exists()


def packet_report():
    packet = {"F1": "A status page is documented.", "F2": "A help page is documented.",
              "E1": "Both pages appear in the same manual; no dependency is documented."}
    answer = {"relationship": "co_occurs", "reasoning": "The manual lists both pages.",
              "citations": [{"id": key, "quote": value} for key, value in packet.items()]}
    case = {"source": "packet_assessment", "evidence": {"E1": packet["E1"], "E2": packet["F1"], "E3": packet["F2"]},
            "findings": [{"id": "F1", "claim": packet["F1"]}, {"id": "F2", "claim": packet["F2"]}],
            "hypotheses": [{"id": "H1", "claim": answer["relationship"] + ": " + answer["reasoning"]}]}
    decisions = [{"id": key, "pointer": pointer, "action": "accept"} for key, pointer in (
        ("F1", "/review_case/findings/0"), ("F2", "/review_case/findings/1"), ("H1", "/review_case/hypotheses/0"))]
    return {"mode": "packet_assessment", "context": packet, "packet_sha256": _legacy_hash(packet),
            "review_case": case, "assessment": answer, "model": "saved-model", "prompt_sha256": "b" * 64,
            "semantic_support": "pending_human_review",
            "review_rounds": [{"case_sha256": _legacy_hash(case), "reviewer": "pilot-reviewer",
                               "interrupted": False, "decisions": decisions}]}


def test_packet_adapter_uses_bound_review_history_and_corrections():
    report = packet_report()
    report["review_rounds"][0]["decisions"][-1].update(action="correct", correction="unknown. Evidence is insufficient.")
    result = evaluate_packet_reports([("case-a", report)])
    assert result["metrics"]["label_agreement"]["value"] == 0
    assert result["metrics"]["assertions_on_reviewed_unknown"]["value"] == 1
    assert result["metrics"]["citation_integrity"]["value"] == 1
    assert result["evaluation_scope"] == "development_evaluation"
    assert result["coverage"]["independent_blind_review_declared"] == 0
    assert result["new_model_calls"] == 0
    assert result["threshold_evaluation"]["status"] == "descriptive_only"
    assert "reviews_not_all_declared_independent_and_blind" in result["threshold_evaluation"]["reasons"]
    assert result["metrics"]["cited_disagreement_rate"]["value"] == 1


@pytest.mark.parametrize("mutation", ["packet", "claim", "history", "simulation", "pointer"])
def test_packet_adapter_rejects_stale_or_unusable_reviews(mutation):
    report = packet_report()
    if mutation == "packet":
        report["context"]["E1"] = "changed"
    elif mutation == "claim":
        report["assessment"]["relationship"] = "contradicts"
    elif mutation == "history":
        report["review_rounds"][0]["case_sha256"] = "0" * 64
    elif mutation == "simulation":
        report["review_rounds"][0]["reviewer"] = "simulated-demo"
    else:
        report["review_rounds"][0]["decisions"][-1]["pointer"] = "/wrong"
    with pytest.raises(ValueError):
        evaluate_packet_reports([("case-a", report)])


def test_packet_adapter_rejects_same_evidence_under_different_names():
    with pytest.raises(ValueError, match="Duplicate packet content"):
        evaluate_packet_reports([("original", packet_report()), ("renamed", packet_report())])


def test_packet_adapter_reject_is_not_invented_unknown_label():
    report = packet_report()
    report["review_rounds"][0]["decisions"][-1]["action"] = "reject"
    result = evaluate_packet_reports([("case-a", report)])
    assert result["status"] == "not_assessable"
    assert result["metrics"]["label_agreement"]["denominator"] == 0


def test_packet_adapter_enforces_all_required_citations():
    report = packet_report()
    report["assessment"]["citations"].pop()
    result = evaluate_packet_reports([("case-a", report)])
    assert result["metrics"]["label_agreement"]["value"] == 1
    assert result["metrics"]["citation_gated_agreement"]["value"] == 0
    assert "missing_required_citations" in result["records"][0]["fields"][0]["errors"]
