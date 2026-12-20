import json
from pathlib import Path

from web_chain_cli.report_contract import validate as validate_report
from research.evaluation.availability_schema import validate as validate_availability


ROOT = Path(__file__).parents[1]


def test_candidate_register_has_four_drafts_per_source_and_no_labels():
    data = json.loads((ROOT / "research/evaluation/candidate-register.json").read_text())
    sources = {item["source_id"] for item in data["sources"]}
    packets = data["packets"]
    assert len(sources) == 10
    assert len(packets) == 40
    assert data["analysis_unit"] == "incident_group_with_source_provenance"
    assert data["variant_independence"] == "repeated_measures_not_independent"
    assert data["current_coverage"]["benign_application"] == 0
    assert data["adjudication"]["second_reviewer_overlap"] == 0
    assert "supported dependency" not in data["model_task"]
    assert data["source_pointer_policy"] == "opaque_packet_local_ids_only_in_model_input"
    assert data["second_reviewer_identity"] == "single-rater-design-primary-adjudicator"
    assert data["contamination_check"]["coverage"] == "all_packets"
    assert data["contamination_check"]["affects_inclusion"] is False
    assert data["negative_variants"] == ["cooccurrence_only", "insufficient_bridge", "scoped_unrelated_control"]
    assert data["incident_metric_aggregation"]["model_prediction"] == "explicit_dependency_variant"
    assert data["cohort_plan"]["primary"]["full_40_packet_pass"] is False
    assert data["agreement_reporting"]["planned_overlap_packets"] == 0
    assert data["agreement_reporting"]["overlap_decision"] == "single_extractor_no_independent_qc"
    assert data["extraction_protocol"]["pilot_packets"] == 12
    assert data["extraction_protocol"]["second_extraction_check_fraction"] == 0.2
    assert data["high_identification_threshold"] == 0.5
    assert data["variant_availability"]["required_before_packet_writing"] is True
    assert data["extraction_qc"]["pilot_method"] == "single_extractor_self_check"
    assert "unknown" in data["blind_classifier_options"]
    assert data["expected_relationships"]["cooccurrence_only"] == ["co_occurs"]
    assert data["metric_denominators"].startswith("report_effective_n")
    assert data["positive_edge_classes"] == ["enables", "preconditions", "amplifies"]
    assert data["co_occurs_scoring"].startswith("correct_for_cooccurrence_only")
    assert data["high_identification_upper_bound"] == 0.8
    assert data["evaluation_models"][0] == {"provider": "groq", "model": "openai/gpt-oss-20b"}
    assert {item["status"] for item in packets} == {"draft"}
    assert all("label" not in item and "decision" not in item for item in packets)
    for source_id in sources:
        variants = [item["variant"] for item in packets if item["source_id"] == source_id]
        assert sorted(variants) == sorted(data["variant_intents"])


def test_report_contract_accepts_week1_policy_shape():
    report = {
        "report_schema_version": 1,
        "tool": "exploit-chain",
        "run_id": "week1-test",
        "conclusion_policy": {
            "observed": "x", "reported": "x", "inferred": "x",
            "corroborated": "x", "contradicted": "x", "unknown": "x"
        }
    }
    assert validate_report(report)


def test_availability_table_preserves_withdrawals_and_verified_extraction():
    data = json.loads((ROOT / "research/evaluation/availability-table.json").read_text())
    assert validate_availability(data)
    assert data["status"] == "pending_human_screen"
    assert len(data["rows"]) == 13
    assert all(set(row["variants"]) == set(data["variant_columns"]) for row in data["rows"])
    historical = [r for r in data["rows"] if r["source_id"].startswith("SRC")]
    primary = [r for r in data["rows"] if r["source_id"].startswith("SCREEN-")]
    assert all(c["available"] is None for r in historical for c in r["variants"].values())
    assert all(c["available"] is False for r in primary for c in r["variants"].values())
    assert len(data["out_of_scope_browser_software"]) == 8
    extracted = [r for r in data["rows"] if r["source_id"].startswith("ACQ-")]
    assert len(extracted) == 1
    cell = extracted[0]["variants"]["cooccurrence_only"]
    packet_path = ROOT / "research/evaluation/acquisition-sources/packet-7e29.json"
    packet = json.loads(packet_path.read_text())
    provenance = json.loads(packet_path.with_name("packet-7e29.provenance.json").read_text())
    source = (ROOT / "research/evaluation/acquisition-sources/django-2024-08-06.rendered.txt").read_text()
    import hashlib
    assert hashlib.sha256(packet_path.read_bytes()).hexdigest() == provenance["packet_sha256"]
    assert hashlib.sha256(source.encode()).hexdigest() == provenance["source_text_sha256"]
    assert source[provenance["start_char"]:provenance["end_char"]] == packet["E1"]
    assert cell["satisfying_sentence"] == packet["E1"]
    assert cell["human_confirmation"] == "pending"


def test_availability_schema_requires_closed_reason_and_other_note():
    data = json.loads((ROOT / "research/evaluation/availability-table.json").read_text())
    cell = data["rows"][0]["variants"]["cooccurrence_only"]
    cell.update(available=False, reason="other")
    try:
        validate_availability(data)
    except ValueError as exc:
        assert "other_note" in str(exc)
    else:
        raise AssertionError("reason=other must require other_note")


def test_availability_schema_rejects_integer_and_missing_available():
    data = json.loads((ROOT / "research/evaluation/availability-table.json").read_text())
    cell = data["rows"][0]["variants"]["cooccurrence_only"]
    del cell["available"]
    try:
        validate_availability(data)
    except ValueError as exc:
        assert "availability cell" in str(exc)
    else:
        raise AssertionError("missing available must fail validation")
    cell["available"] = 1
    try:
        validate_availability(data)
    except ValueError as exc:
        assert "availability cell" in str(exc)
    else:
        raise AssertionError("integer available must fail validation")


def test_availability_schema_rejects_bad_hash_and_inconsistent_freeze():
    data = json.loads((ROOT / "research/evaluation/availability-table.json").read_text())
    data["rows"][0]["source_hash_sha256"] = "abc"
    try:
        validate_availability(data)
    except ValueError as exc:
        assert "64-character" in str(exc)
    else:
        raise AssertionError("short source hash must fail validation")
    data["rows"][0]["source_hash_sha256"] = None
    data["status"] = "frozen"
    try:
        validate_availability(data)
    except ValueError as exc:
        assert "all rows" in str(exc)
    else:
        raise AssertionError("frozen table must require frozen rows")


def test_availability_schema_rejects_frozen_unresolved_cell_and_checks_expected_class():
    data = json.loads((ROOT / "research/evaluation/availability-table.json").read_text())
    data["status"] = "frozen"
    for row in data["rows"]:
        row["status"] = "frozen"
    try:
        validate_availability(data)
    except ValueError as exc:
        assert "unresolved" in str(exc) or "all rows" in str(exc)
    else:
        raise AssertionError("frozen tables must not contain unresolved cells")
    cell = data["rows"][0]["variants"]["explicit_dependency"]
    cell.update(available=True, borderline=False, expected_class="co_occurs",
                satisfying_section="Root cause", satisfying_sentence="A sentence.")
    data["status"] = "pending_human_screen"
    for row in data["rows"]:
        row["status"] = "pending"
    try:
        validate_availability(data)
    except ValueError as exc:
        assert "expected relationship" in str(exc)
    else:
        raise AssertionError("expected class must match the variant")
