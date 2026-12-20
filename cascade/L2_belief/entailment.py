"""Build conservative beliefs from findings and recorded validator evidence."""
from cascade.L2_belief.facts import BeliefFact, Provenance, TruthValue
from cascade.L2_belief.state_store import BeliefStore
from normalize.interpretation import FINDING_CLASSES
from validation.evidence import evidence_assessment


def _get(item, key, default=None):
    return item.get(key, default) if isinstance(item, dict) else getattr(item, key, default)


def _fact(subject, predicate, truth, source, record_id, field, explanation):
    return BeliefFact(subject, predicate, truth,
                      (Provenance(source, record_id, field),), explanation)


def _hypothesis_facts(store: BeliefStore, hypothesis, number: int) -> dict:
    subject = f"H-{number}"
    evidence = _get(hypothesis, "evidence", []) or []
    evidence = [event for event in evidence if isinstance(event, dict)]
    confirmation_indices = [index for index, event in enumerate(evidence, 1)
                            if type(event.get("confirmation_ok")) is bool]
    last_confirmation_index = max(confirmation_indices, default=None)
    confirmation = evidence[last_confirmation_index - 1] if last_confirmation_index else None
    if confirmation is None:
        final_truth = TruthValue.UNKNOWN
        final_source = "no_confirmation_recorded"
        final_field = None
    else:
        final_truth = (TruthValue.TRUE if confirmation["confirmation_ok"]
                       else TruthValue.FALSE)
        final_source = "validator_evidence"
        final_field = f"E{last_confirmation_index}.confirmation_ok"
    store.add(_fact(subject, "final_effect_assertion", final_truth, final_source,
                    subject if last_confirmation_index is None else f"{subject}:E{last_confirmation_index}",
                    final_field, "Whether the latest recorded final-effect assertion passed."))

    confirmation_assertions = (confirmation.get("confirmation_assertions")
                               if confirmation else None)
    if isinstance(confirmation_assertions, list) and confirmation_assertions:
        strong_pass = any(isinstance(item, dict) and item.get("passed") is True
                          and item.get("strength") == "strong"
                          for item in confirmation_assertions)
        strength_truth = TruthValue.TRUE if strong_pass else TruthValue.FALSE
        strength_source = "validator_evidence"
        strength_record = f"{subject}:E{last_confirmation_index}"
        strength_field = "confirmation_assertions"
        strength_explanation = ("A strong final-effect assertion was recorded as passing."
                                if strong_pass else
                                "A final-effect rule was recorded, but none of its assertions was strong and passing.")
    else:
        strength_truth = TruthValue.UNKNOWN
        strength_source = "assertion_specificity_unavailable"
        strength_record = subject
        strength_field = None
        strength_explanation = "No inspectable strength record exists for the final-effect rule."
    store.add(_fact(subject, "strong_final_effect_assertion", strength_truth,
                    strength_source, strength_record, strength_field, strength_explanation))

    assessment = evidence_assessment(evidence)
    independent_markers = [event for event in evidence
                           if event.get("corroborated") is True
                           or event.get("independent_observation") is True]
    if assessment["grade"] == "E2":
        corroboration_truth = TruthValue.TRUE
        source = "validator_evidence"
        record_id = subject
        field = "independent_observation"
        explanation = "A distinct successful independent observation is recorded."
    elif independent_markers:
        corroboration_truth = TruthValue.FALSE
        source = "validator_evidence"
        record_id = subject
        field = "independent_observation"
        explanation = "An independence marker exists, but the E2 success conditions did not pass."
    else:
        corroboration_truth = TruthValue.UNKNOWN
        source = "independent_observation_not_implemented"
        record_id = subject
        field = None
        explanation = "The live validator has not recorded an independent effect observation."
    store.add(_fact(subject, "independent_corroboration", corroboration_truth,
                    source, record_id, field, explanation))

    response_events = [(index, event) for index, event in enumerate(evidence, 1)
                       if type(event.get("status_code")) is int]
    if response_events:
        index, _ = response_events[-1]
        response_truth = TruthValue.TRUE
        source, record_id, field = "validator_evidence", f"{subject}:E{index}", "status_code"
        explanation = "At least one HTTP response was recorded for this hypothesis."
    elif any(event.get("error") in {"transport", "dependency", "action", "scope"} for event in evidence):
        index = len(evidence)
        response_truth = TruthValue.FALSE
        source, record_id, field = "validator_evidence", f"{subject}:E{index}", "error"
        explanation = "The recorded attempt did not produce an HTTP response."
    else:
        response_truth = TruthValue.UNKNOWN
        source, record_id, field = "no_request_recorded", subject, None
        explanation = "No HTTP response or transport result was recorded."
    store.add(_fact(subject, "http_response_observed", response_truth,
                    source, record_id, field, explanation))

    status = _get(hypothesis, "status", "unknown")
    store.add(_fact(subject, "pipeline_status_confirmed",
                    TruthValue.TRUE if status == "confirmed" else TruthValue.FALSE,
                    "pipeline_state", subject, "status",
                    "This records the pipeline label only; it is not an independent vulnerability claim."))

    oracle_events = _get(hypothesis, "oracle_evidence", []) or []
    oracle_events = [event for event in oracle_events if isinstance(event, dict)]
    verified_oracle = next((event for event in reversed(oracle_events)
                            if event.get("signature_valid") is True
                            and type(event.get("matched")) is bool
                            and type(event.get("candidate_available")) is bool), None)
    if verified_oracle is None:
        oracle_truth = TruthValue.UNKNOWN
        oracle_source = "no_verified_lab_oracle_attestation"
        oracle_record = subject
        oracle_field = None
        oracle_explanation = "No verified seeded-canary oracle result is recorded for this hypothesis."
    else:
        oracle_truth = (TruthValue.UNKNOWN if not verified_oracle["candidate_available"] else
                        TruthValue.TRUE if verified_oracle["matched"] else TruthValue.FALSE)
        attestation = verified_oracle.get("attestation") or {}
        oracle_source = "signed_lab_oracle_attestation"
        oracle_record = str(attestation.get("attestation_id") or subject)
        oracle_field = "matched"
        oracle_explanation = (
            "The signed local lab oracle matched its configured seeded canary."
            if oracle_truth is TruthValue.TRUE else
            "A candidate was compared and did not match the configured canary."
            if oracle_truth is TruthValue.FALSE else
            "No sufficiently complete candidate value was available for comparison."
        )
    store.add(_fact(subject, "seeded_lab_effect", oracle_truth, oracle_source,
                    oracle_record, oracle_field, oracle_explanation))

    return {"chain_type": _get(hypothesis, "chain_type", "unknown"),
            "truth_values": {fact.predicate: fact.truth.value
                             for fact in store.for_subject(subject)},
            "facts": [fact.to_dict() for fact in store.for_subject(subject)],
            "unresolved": [fact.predicate for fact in store.for_subject(subject)
                           if fact.truth is not TruthValue.TRUE]}


def build_belief_state(findings: list[dict], hypotheses: list, scanner_status: dict) -> dict:
    """Create T/F/U beliefs with source references and no raw request/secret data."""
    store = BeliefStore()
    found_classes = set()
    for index, finding in enumerate(findings or [], 1):
        if not isinstance(finding, dict):
            continue
        fid = str(finding.get("finding_id") or finding.get("id") or f"F-{index:03d}")
        source = str(finding.get("source") or "scanner")
        primary = finding.get("primary_class")
        if primary in FINDING_CLASSES:
            found_classes.add(primary)
            store.add(_fact(f"class:{primary}", "observation_recorded", TruthValue.TRUE,
                            source, fid, "primary_class",
                            "At least one scanner observation was classified in this finding class."))
        store.add(_fact(fid, "finding_observed", TruthValue.TRUE, source, fid, "finding_id",
                        "The normalizer recorded this finding; exploitability remains unestablished."))

    scanner_status = scanner_status if isinstance(scanner_status, dict) else {}
    for scanner, status in scanner_status.items():
        if status in {"completed", "empty"}:
            truth = TruthValue.TRUE
        elif status in {"failed", "timed_out", "unavailable", "missing_output"}:
            truth = TruthValue.FALSE
        else:
            truth = TruthValue.UNKNOWN
        store.add(_fact(f"scanner:{scanner}", "completed", truth, "scanner_status",
                        str(scanner), "status", f"Recorded scanner status: {status}."))

    for class_name in FINDING_CLASSES:
        if class_name not in found_classes:
            store.add(_fact(f"class:{class_name}", "observation_recorded", TruthValue.UNKNOWN,
                            "absence_is_not_negative_evidence", class_name, None,
                            "No finding was recorded; this does not establish that the class is absent."))

    hypothesis_states = {}
    for index, hypothesis in enumerate(hypotheses or [], 1):
        hypothesis_states[f"H-{index}"] = _hypothesis_facts(store, hypothesis, index)

    serialized = store.to_dict()
    serialized["hypotheses"] = hypothesis_states
    serialized["model_limits"] = [
        "Unknown means unobserved or unsupported, not false.",
        "Pipeline status and vulnerability truth are separate facts.",
        "A lab-oracle fact is limited to a signed, manifest-seeded canary check.",
        "No callback oracle or negative-control result is inferred.",
    ]
    return serialized
