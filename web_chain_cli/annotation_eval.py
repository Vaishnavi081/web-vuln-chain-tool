"""Audit saved categorical annotations against reviewed source evidence offline.

No model calls, target requests, capability inference, or planner integration.
Label agreement and citation integrity are separate from semantic support.
"""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re


# A prospective run opts in by including this profile ID in the evidence
# document before its digest is recorded in both answer files.
THRESHOLD_PROFILE = "categorical_review_v1"
# These cutoffs are exploratory. A pre-bound profile does not validate them.
THRESHOLDS = {
    "citation_integrity": ("min", 0.95),
    "label_agreement": ("min", 0.70),
    "abstention_rate": ("max", 0.30),
    "cited_disagreement_rate": ("max", 0.10),
}
CAPABILITY_THRESHOLDS = {
    "capability_set_exact_match": ("min", 0.70),
    "precondition_set_exact_match": ("min", 0.70),
    "exact_annotation_agreement": ("min", 0.50),
}


def _decision(evidence, coverage, metrics, synthetic):
    profile = evidence.get("threshold_profile")
    if profile is not None and profile != THRESHOLD_PROFILE:
        raise ValueError("Unknown threshold_profile")
    checks = {}
    for name, (direction, limit) in THRESHOLDS.items():
        actual = metrics[name]["value"]
        checks[name] = {"direction": direction, "limit": limit, "value": actual,
                        "met": None if actual is None else
                        (actual >= limit if direction == "min" else actual <= limit)}
    reasons = []
    if profile is None:
        reasons.append("profile_absent_from_evidence")
    reasons.append("thresholds_not_empirically_calibrated")
    if synthetic:
        reasons.append("synthetic_data")
    if coverage["reviewed_records"] != coverage["evidence_records"]:
        reasons.append("incomplete_review")
    if coverage["independent_blind_review_declared"] != coverage["reviewed_records"]:
        reasons.append("reviews_not_all_declared_independent_and_blind")
    if any(check["met"] is None for check in checks.values()):
        reasons.append("undefined_metric")
    if any(check["met"] is False for check in checks.values()):
        observed_verdict = "thresholds_not_met"
    elif any(check["met"] is None for check in checks.values()):
        observed_verdict = "incomplete"
    else:
        observed_verdict = "thresholds_met"
    return {"profile": THRESHOLD_PROFILE, "status": "descriptive_only",
            "observed_verdict": observed_verdict,
            "checks_met": sum(check["met"] is True for check in checks.values()),
            "checks_total": len(checks),
            "failed_checks": [name for name, check in checks.items() if check["met"] is False],
            "reasons": reasons, "checks": checks,
            "unit": "reviewed categorical fields pooled across records; cited disagreement uses valid cited assertions",
            "threshold_calibration": "exploratory engineering cutoffs; not empirically calibrated",
            "profile_bound_to_evidence": profile is not None}


def digest(value):
    """Canonical JSON digest binding reviews and predictions to exact evidence."""
    return sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                             separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def _text(value):
    return isinstance(value, str) and bool(value.strip())


def _rate(numerator, denominator):
    return {"numerator": numerator, "denominator": denominator,
            "value": numerator / denominator if denominator else None}


def _index(document, name):
    rows = document.get("records")
    if not isinstance(rows, list):
        raise ValueError(f"{name}: records must be a list")
    result = {}
    for row in rows:
        if not isinstance(row, dict) or not _text(row.get("record_id")):
            raise ValueError(f"{name}: every record needs a nonempty record_id")
        record_id = row["record_id"]
        if record_id in result:
            raise ValueError(f"{name}: duplicate record_id")
        result[record_id] = row
    return result


def _header(document, name):
    if (not isinstance(document, dict) or type(document.get("schema_version")) is not int
            or document["schema_version"] != 1 or not _text(document.get("dataset_id"))):
        raise ValueError(f"{name}: schema_version 1 and dataset_id are required")


def _citation_errors(citations, evidence, required, required_refs=()):
    if not isinstance(citations, list):
        return ["citations_not_list"]
    if required and not citations:
        return ["missing_citations"]
    errors = set()
    seen = set()
    for ref in citations:
        if not isinstance(ref, dict) or set(ref) != {"id", "quote"}:
            errors.add("malformed_citation")
            continue
        key, quote = ref["id"], ref["quote"]
        if not isinstance(key, str) or key not in evidence:
            errors.add("unknown_evidence_id")
        elif not _text(quote):
            errors.add("empty_quote")
        elif re.sub(r"\s+", " ", quote).strip() not in re.sub(r"\s+", " ", evidence[key]).strip():
            errors.add("quote_not_contiguous")
        else:
            seen.add(key)
    if set(required_refs) - seen:
        errors.add("missing_required_citations")
    return sorted(errors)


def _field(annotation, vocabulary, evidence, required_refs=()):
    if not isinstance(annotation, dict):
        return {"value": None, "value_valid": False, "abstained": False,
                "asserted": False, "errors": ["malformed_field"],
                "citation_errors": ["missing_citations"]}
    value = annotation.get("value")
    value_valid = "value" in annotation and (value is None or isinstance(value, str) and value in vocabulary)
    errors = [] if set(annotation) == {"value", "citations"} else ["malformed_field"]
    if not value_valid:
        errors.append("value_outside_vocabulary")
    citation_errors = _citation_errors(annotation.get("citations"), evidence, value is not None, required_refs)
    errors.extend(citation_errors)
    return {"value": value if value_valid else None, "value_valid": value_valid,
            "abstained": "value" in annotation and value is None,
            "asserted": "value" in annotation and value is not None,
            "errors": errors, "citation_errors": citation_errors}


def _metrics(rows):
    assertions = [row for row in rows if row["asserted"]]
    cited = [row for row in assertions if row["citation_valid"]]
    disagreements = sum(not row["label_match"] for row in cited)
    unknown = [row for row in rows if row["expected"] is None]
    known = [row for row in rows if row["expected"] is not None]
    return {
        "label_agreement": _rate(sum(row["label_match"] for row in rows), len(rows)),
        "citation_gated_agreement": _rate(sum(row["accepted_match"] for row in rows), len(rows)),
        "citation_integrity": _rate(len(cited), len(assertions)),
        "cited_disagreement_rate": _rate(disagreements, len(cited)),
        "reviewed_record_disagreement_rate": _rate(disagreements, len(rows)),
        "abstention_rate": _rate(sum(row["abstained"] for row in rows), len(rows)),
        "assertions_on_reviewed_unknown": _rate(sum(row["asserted"] for row in unknown), len(unknown)),
        "abstentions_on_reviewed_known": _rate(sum(row["abstained"] for row in known), len(known)),
        "missing_fields": sum(row["missing"] for row in rows),
        "invalid_fields": sum(bool(row["errors"]) and not row["missing"] for row in rows),
    }


def evaluate(evidence, reviews, predictions):
    """Score saved outputs. Review declarations are recorded, not authenticated."""
    for name, document in (("evidence", evidence), ("reviews", reviews), ("predictions", predictions)):
        _header(document, name)
    evidence_hash = digest(evidence)
    for name, document in (("reviews", reviews), ("predictions", predictions)):
        if document["dataset_id"] != evidence["dataset_id"] or document.get("evidence_sha256") != evidence_hash:
            raise ValueError(f"{name}: dataset or evidence hash mismatch")
    if evidence.get("kind") not in ("synthetic", "recorded"):
        raise ValueError("evidence: kind must be synthetic or recorded")
    vocabulary = evidence.get("fields")
    if (not isinstance(vocabulary, dict) or not vocabulary
            or any(not _text(key) or not isinstance(values, list) or not values
                   or any(not _text(value) for value in values)
                   or len(set(values)) != len(values) for key, values in vocabulary.items())):
        raise ValueError("evidence: fields require unique, nonempty string vocabularies")
    sources = _index(evidence, "evidence")
    labels = _index(reviews, "reviews")
    outputs = _index(predictions, "predictions")
    if set(labels) - set(sources) or set(outputs) - set(sources):
        raise ValueError("reviews or predictions contain unknown record IDs")
    run = predictions.get("run")
    if (not isinstance(run, dict) or run.get("kind") not in ("model", "synthetic")
            or not _text(run.get("model")) or not isinstance(run.get("prompt_sha256"), str)
            or re.fullmatch(r"[0-9a-f]{64}", run["prompt_sha256"]) is None):
        raise ValueError("predictions: run kind, model and prompt_sha256 are required")

    details = []
    missing_review = deferred = missing_predictions = invalid_records = independent = 0
    all_fields = []
    for record_id, source in sources.items():
        spans = source.get("evidence")
        if (not isinstance(spans, dict) or not spans
                or any(not _text(key) or not _text(value) for key, value in spans.items())):
            raise ValueError("evidence: each record needs nonempty local evidence spans")
        required = source.get("required_citations", {})
        if (not isinstance(required, dict) or set(required) - set(vocabulary)
                or any(not isinstance(refs, list) or any(not isinstance(ref, str) or ref not in spans for ref in refs)
                       for refs in required.values())):
            raise ValueError("evidence: required_citations must refer to declared fields and local evidence")
        review = labels.get(record_id)
        prediction = outputs.get(record_id)
        fields = prediction.get("fields") if prediction is not None else None
        record_errors = []
        if prediction is not None and (not isinstance(fields, dict) or set(fields) - set(vocabulary)):
            record_errors.append("invalid_prediction_fields")
        audits = {}
        for field, values in vocabulary.items():
            missing = prediction is None or isinstance(fields, dict) and field not in fields
            audit = (_field(fields.get(field), values, spans, required.get(field, ())) if isinstance(fields, dict)
                     else _field(None, values, spans))
            if missing:
                audit["errors"] = ["missing_prediction"] if prediction is None else ["missing_field"]
            audits[field] = {**audit, "missing": missing}
        if prediction is None:
            missing_predictions += 1
        elif record_errors or any(item["errors"] for item in audits.values()):
            invalid_records += 1
        if review is None:
            missing_review += 1
            details.append({"record_id": record_id, "status": "unreviewed",
                            "prediction_errors": record_errors,
                            "field_errors": {key: item["errors"] for key, item in audits.items()}})
            continue
        if review.get("status") not in ("reviewed", "deferred"):
            raise ValueError("reviews: status must be reviewed or deferred")
        if review["status"] == "deferred":
            deferred += 1
            details.append({"record_id": record_id, "status": "deferred",
                            "prediction_errors": record_errors,
                            "field_errors": {key: item["errors"] for key, item in audits.items()}})
            continue
        if (not _text(review.get("reviewer")) or review.get("reviewer_kind") != "human"
                or type(review.get("blinded")) is not bool
                or type(review.get("independent")) is not bool):
            raise ValueError("reviews: reviewed labels need human reviewer, independent and blinded declarations")
        expected = review.get("fields")
        if not isinstance(expected, dict) or set(expected) != set(vocabulary):
            raise ValueError("reviews: reviewed labels must cover exactly the declared fields")
        rows = []
        for field, values in vocabulary.items():
            label = _field(expected[field], values, spans, required.get(field, ()))
            if label["errors"]:
                raise ValueError("reviews: invalid reference label or citation")
            audit = audits[field]
            match = audit["value_valid"] and audit["value"] == label["value"]
            row = {"field": field, "expected": label["value"], "predicted": audit["value"],
                   "label_match": match, "accepted_match": match and not audit["errors"] and not record_errors,
                   "citation_valid": not audit["citation_errors"],
                   "abstained": audit["abstained"], "asserted": audit["asserted"],
                   "missing": audit["missing"], "errors": audit["errors"]}
            rows.append(row)
        all_fields.extend(rows)
        independent += int(review["independent"] and review["blinded"])
        details.append({"record_id": record_id, "status": "scored",
                        "independent_blind_declared": review["independent"] and review["blinded"],
                        "complete_match": all(row["accepted_match"] for row in rows),
                        "prediction_errors": record_errors, "fields": rows})
    scored = [row for row in details if row["status"] == "scored"]
    synthetic = evidence["kind"] == "synthetic" or run["kind"] == "synthetic"
    report = {
        "schema_version": 1, "dataset_id": evidence["dataset_id"],
        "status": "scored" if scored else "not_assessable",
        "evaluation_scope": "synthetic_smoke_test" if synthetic else "development_evaluation",
        "semantic_support": "not_automatically_assessed",
        "review_independence": "self_declared_not_verified",
        "provenance": {"evidence_sha256": evidence_hash, "reviews_sha256": digest(reviews),
                       "predictions_sha256": digest(predictions),
                       "run": {key: run[key] for key in ("kind", "model", "prompt_sha256")}},
        "coverage": {"evidence_records": len(sources), "reviewed_records": len(scored),
                     "missing_review": missing_review, "deferred_review": deferred,
                     "independent_blind_review_declared": independent,
                     "missing_predictions": missing_predictions, "invalid_prediction_records": invalid_records},
        "metrics": {**_metrics(all_fields), "complete_record_agreement": _rate(
            sum(row["complete_match"] for row in scored), len(scored))},
        "per_field": {field: _metrics([row for row in all_fields if row["field"] == field])
                      for field in vocabulary},
        "records": details,
    }
    report["threshold_evaluation"] = _decision(evidence, report["coverage"], report["metrics"], synthetic)
    report["threshold_evaluation"]["cited_disagreement_record_ids"] = sorted({
        detail["record_id"] for detail in details if detail["status"] == "scored"
        for row in detail["fields"] if row["asserted"] and row["citation_valid"] and not row["label_match"]
    })
    return report


def _capability_predicates(value):
    """Parse the predicate-set schema consumed by finding_search.py."""
    if value is None:
        return None, []
    if not isinstance(value, list):
        return None, ["predicate_set_not_list_or_null"]
    predicates = set()
    errors = []
    for item in value:
        if not isinstance(item, dict) or set(item) - {"object_type", "identity", "name"}:
            errors.append("malformed_predicate")
            continue
        parts = []
        for key in ("object_type", "identity", "name"):
            part = item.get(key, "")
            if not isinstance(part, str):
                errors.append("malformed_predicate")
                break
            parts.append(part.strip().casefold())
        else:
            if not parts[0]:
                errors.append("missing_object_type")
            elif tuple(parts) in predicates:
                errors.append("duplicate_predicate")
            else:
                predicates.add(tuple(parts))
    return (None if errors else predicates), sorted(set(errors))


def _capability_references(annotation, evidence):
    refs = annotation.get("evidence_refs")
    if not isinstance(refs, list) or not refs or any(
            not isinstance(ref, str) or ref not in evidence for ref in refs):
        return False, ["missing_or_unresolved_evidence_refs"]
    if len(set(refs)) != len(refs):
        return False, ["duplicate_evidence_ref"]
    return True, []


def _predicate_metrics(rows):
    scored = [row for row in rows if row["expected"] is not None]
    tp = sum(len(row["expected"] & (row["predicted"] or set())) for row in scored)
    fp = sum(len((row["predicted"] or set()) - row["expected"]) for row in scored)
    fn = sum(len(row["expected"] - (row["predicted"] or set())) for row in scored)
    exact = sum(row["exact_match"] for row in rows)
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None
    return {
        "predicate_precision": _rate(tp, tp + fp),
        "predicate_recall": _rate(tp, tp + fn),
        "predicate_f1": {"value": f1, "true_positive": tp, "false_positive": fp, "false_negative": fn},
        "exact_set_match": _rate(exact, len(rows)),
        "abstentions": sum(row["predicted"] is None for row in rows),
        "reviewed_nonabstained_records": len(scored),
    }


def _capability_decision(evidence, coverage, metrics):
    checks = {}
    for name, (direction, limit) in CAPABILITY_THRESHOLDS.items():
        actual = metrics[name]["value"]
        checks[name] = {"direction": direction, "limit": limit, "value": actual,
                        "met": None if actual is None else
                        (actual >= limit if direction == "min" else actual <= limit)}
    reasons = ["thresholds_not_empirically_calibrated"]
    if evidence.get("threshold_profile") != "capability_predicates_v1":
        reasons.append("profile_absent_or_not_bound_to_evidence")
    if evidence["kind"] == "synthetic":
        reasons.append("synthetic_data")
    if coverage["reviewed_records"] != coverage["evidence_records"]:
        reasons.append("incomplete_review")
    if coverage["independent_blind_review_declared"] != coverage["reviewed_records"]:
        reasons.append("reviews_not_all_declared_independent_and_blind")
    if any(check["met"] is None for check in checks.values()):
        reasons.append("undefined_metric")
    if any(check["met"] is False for check in checks.values()):
        observed = "thresholds_not_met"
    elif any(check["met"] is None for check in checks.values()):
        observed = "incomplete"
    else:
        observed = "thresholds_met"
    return {"profile": "capability_predicates_v1", "status": "descriptive_only",
            "observed_verdict": observed,
            "checks_met": sum(check["met"] is True for check in checks.values()),
            "checks_total": len(checks),
            "failed_checks": [name for name, check in checks.items() if check["met"] is False],
            "checks": checks, "reasons": reasons,
            "threshold_calibration": "exploratory engineering cutoffs; not empirically calibrated"}


def evaluate_capability_annotations(evidence, reviews, predictions):
    """Compare saved capability/precondition predicate sets against reviewed sets.

    Each record uses ``chain_annotation`` with ``capabilities``,
    ``preconditions`` (lists of the exact predicate objects accepted by
    finding_search), ``evidence_refs`` (IDs into that record's evidence map),
    and a status of ``generated`` or ``reviewed``. A null predicate
    set means abstention; an empty list means an explicit empty set.
    """
    for name, document in (("evidence", evidence), ("reviews", reviews), ("predictions", predictions)):
        _header(document, name)
    evidence_hash = digest(evidence)
    for name, document in (("reviews", reviews), ("predictions", predictions)):
        if document["dataset_id"] != evidence["dataset_id"] or document.get("evidence_sha256") != evidence_hash:
            raise ValueError(f"{name}: dataset or evidence hash mismatch")
    if evidence.get("kind") not in ("synthetic", "recorded"):
        raise ValueError("evidence: kind must be synthetic or recorded")
    sources, labels, outputs = (_index(evidence, "evidence"), _index(reviews, "reviews"),
                                _index(predictions, "predictions"))
    if set(labels) - set(sources) or set(outputs) - set(sources):
        raise ValueError("reviews or predictions contain unknown record IDs")
    run = predictions.get("run")
    if (not isinstance(run, dict) or run.get("kind") not in ("model", "synthetic")
            or not _text(run.get("model")) or not isinstance(run.get("prompt_sha256"), str)
            or re.fullmatch(r"[0-9a-f]{64}", run["prompt_sha256"]) is None):
        raise ValueError("predictions: run kind, model and prompt_sha256 are required")

    details = []
    review_count = independent = missing_review = missing_prediction = invalid_prediction = 0
    asserted_prediction_records = valid_reference_records = 0
    field_rows = {"capabilities": [], "preconditions": []}
    for record_id, source in sources.items():
        spans = source.get("evidence")
        if (not isinstance(spans, dict) or not spans
                or any(not _text(key) or not _text(value) for key, value in spans.items())):
            raise ValueError("evidence: each record needs nonempty local evidence spans")
        review, prediction = labels.get(record_id), outputs.get(record_id)
        if review is None:
            missing_review += 1
            continue
        if prediction is None:
            missing_prediction += 1
        if review.get("status") != "reviewed":
            raise ValueError("reviews: every capability record must have reviewed status")
        if (not _text(review.get("reviewer")) or review.get("reviewer_kind") != "human"
                or type(review.get("independent")) is not bool or type(review.get("blinded")) is not bool):
            raise ValueError("reviews: human reviewer and independent/blinded declarations are required")
        review_annotations = review.get("chain_annotation")
        if (not isinstance(review_annotations, dict) or set(review_annotations) != {
                "status", "capabilities", "preconditions", "evidence_refs"}
                or review_annotations.get("status") != "reviewed"):
            raise ValueError("reviews: reviewed chain_annotation requires status, capabilities, preconditions and evidence_refs")
        review_ref_valid, review_ref_errors = _capability_references(review_annotations, spans)
        if not review_ref_valid:
            raise ValueError("reviews: " + ", ".join(review_ref_errors))

        expected_sets, expected_errors = {}, {}
        for field in ("capabilities", "preconditions"):
            expected_sets[field], expected_errors[field] = _capability_predicates(review_annotations[field])
            if expected_errors[field]:
                raise ValueError("reviews: invalid " + field + " predicate set")

        prediction_annotations = prediction.get("chain_annotation") if isinstance(prediction, dict) else None
        prediction_errors = []
        if not isinstance(prediction_annotations, dict) or set(prediction_annotations) != {
                "status", "capabilities", "preconditions", "evidence_refs"}:
            prediction_annotations = {"status": "generated", "capabilities": None,
                                      "preconditions": None, "evidence_refs": []}
            prediction_errors.append("malformed_annotation_record")
        if prediction_annotations["status"] not in ("generated", "reviewed"):
            prediction_errors.append("invalid_prediction_status")
        prediction_ref_valid, ref_errors = _capability_references(prediction_annotations, spans)
        # A non-null empty list is an explicit claim and therefore needs evidence too.
        asserted = any(prediction_annotations[field] is not None
                       for field in ("capabilities", "preconditions"))
        if asserted and not prediction_ref_valid:
            prediction_errors.extend(ref_errors)
        if asserted:
            asserted_prediction_records += 1
            valid_reference_records += int(prediction_ref_valid)
        parsed = {}
        for field in ("capabilities", "preconditions"):
            parsed[field], errors = _capability_predicates(prediction_annotations[field])
            if errors:
                prediction_errors.extend(field + ":" + error for error in errors)
        if prediction_errors:
            invalid_prediction += 1

        field_detail = {}
        for field in ("capabilities", "preconditions"):
            expected, predicted = expected_sets[field], parsed[field]
            exact = expected is not None and predicted is not None and expected == predicted
            row = {"expected": expected, "predicted": predicted, "exact_match": exact}
            field_rows[field].append(row)
            field_detail[field] = {
                "expected_count": None if expected is None else len(expected),
                "predicted_count": None if predicted is None else len(predicted),
                "exact_match": exact,
                "errors": expected_errors[field] + (["invalid_predicate_set"] if parsed[field] is None and
                                                      prediction_annotations[field] is not None else []),
            }
        details.append({"record_id": record_id, "status": "scored",
                        "independent_blind_declared": review["independent"] and review["blinded"],
                        "prediction_errors": sorted(set(prediction_errors)), "fields": field_detail,
                        "exact_annotation_match": all(item["exact_match"] for item in field_detail.values())})
        review_count += 1
        independent += int(review["independent"] and review["blinded"])

    field_metrics = {field: _predicate_metrics(rows) for field, rows in field_rows.items()}
    complete = [detail for detail in details if detail["status"] == "scored"]
    exact_annotation = _rate(sum(detail["exact_annotation_match"] for detail in complete), len(complete))
    metrics = {
        "capability_set_exact_match": field_metrics["capabilities"]["exact_set_match"],
        "precondition_set_exact_match": field_metrics["preconditions"]["exact_set_match"],
        "exact_annotation_agreement": exact_annotation,
        "capabilities": field_metrics["capabilities"],
        "preconditions": field_metrics["preconditions"],
        "evidence_ref_integrity": _rate(valid_reference_records, asserted_prediction_records),
    }
    coverage = {"evidence_records": len(sources), "reviewed_records": review_count,
                "missing_review": missing_review, "missing_predictions": missing_prediction,
                "invalid_prediction_records": invalid_prediction,
                "independent_blind_review_declared": independent}
    synthetic = evidence["kind"] == "synthetic" or run["kind"] == "synthetic"
    run_provenance = {key: run[key] for key in ("kind", "model", "prompt_sha256")}
    for key in ("prompt_version", "model_provenance"):
        if _text(run.get(key)):
            run_provenance[key] = run[key]
    report = {
        "schema_version": 1, "dataset_id": evidence["dataset_id"],
        "status": "scored" if complete else "not_assessable",
        "evaluation_scope": "synthetic_smoke_test" if synthetic else "development_evaluation",
        "annotation_scope": "capability_and_precondition_predicate_sets",
        "semantic_support": "not_automatically_assessed",
        "review_independence": "self_declared_not_verified",
        "provenance": {"evidence_sha256": evidence_hash, "reviews_sha256": digest(reviews),
                       "predictions_sha256": digest(predictions),
                       "run": run_provenance},
        "coverage": coverage, "metrics": metrics, "records": details,
    }
    report["threshold_evaluation"] = _capability_decision(evidence, coverage, metrics)
    return report


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("JSON input contains duplicate keys")
        result[key] = value
    return result


def _reject_constant(value):
    raise ValueError("JSON input contains a non-finite number")


def _load(path):
    return json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=_unique_object,
                      parse_constant=_reject_constant)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--schema", choices=("categorical", "capability"), default="categorical")
    parser.add_argument("--evidence", required=True, type=Path)
    parser.add_argument("--reviews", required=True, type=Path)
    parser.add_argument("--predictions", required=True, type=Path)
    parser.add_argument("-o", "--output", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        evidence, reviews, predictions = (_load(args.evidence), _load(args.reviews), _load(args.predictions))
        evaluator = evaluate_capability_annotations if args.schema == "capability" else evaluate
        report = evaluator(evidence, reviews, predictions)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2, allow_nan=False)
            handle.write("\n")
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    summary = {"status": report["status"], "scope": report["evaluation_scope"],
               "threshold_evaluation": report["threshold_evaluation"],
               "reviewed_records": report["coverage"]["reviewed_records"],
               "output": str(args.output)}
    if args.schema == "categorical":
        summary["citation_gated_agreement"] = report["metrics"]["citation_gated_agreement"]
    else:
        summary["exact_annotation_agreement"] = report["metrics"]["exact_annotation_agreement"]
    print(json.dumps(summary))
    return 0 if report["status"] == "scored" else 1


if __name__ == "__main__":
    raise SystemExit(main())
