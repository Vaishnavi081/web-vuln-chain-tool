import json
from hashlib import sha256
from pathlib import Path

import pytest

from web_chain_cli.packet_assess import validate_answer

PACKET = {"F1": "First reported condition.", "F2": "Second reported condition.",
          "E1": "Both conditions were reported together."}


def answer():
    return {"relationship": "co_occurs", "reasoning": "Shared context is documented.",
            "missing_evidence": "A dependency mechanism is missing.",
            "alternative": "The conditions may be independent.",
            "citations": [{"id": key, "quote": value} for key, value in PACKET.items()]}


@pytest.mark.parametrize("bad_ref", [{"id": "foreign#E1", "quote": "Both"},
                                     {"id": "E1", "quote": "Invented mechanism"},
                                     {"id": "E1", "quote": ""}])
def test_rejects_foreign_or_fabricated_citations(bad_ref):
    result = answer()
    result["citations"][2] = bad_ref
    with pytest.raises(ValueError):
        validate_answer(result, PACKET)


def test_command_runs_assessment_and_preserves_human_decisions(tmp_path, monkeypatch):
    from reasoning import llm_client
    from web_chain_cli.monitor import main

    def respond(payload, *args, **kwargs):
        assert json.loads(payload) == PACKET
        return json.dumps(answer())

    monkeypatch.setattr(llm_client, "_call_groq", respond)
    entries = iter(["a", "Recorded premise", "a", "Recorded premise",
                    "c", "Shared context only.", "No chain mechanism"])
    monkeypatch.setattr("builtins.input", lambda prompt: next(entries))
    packet, output = tmp_path / "input.json", tmp_path / "output.json"
    packet.write_text(json.dumps(PACKET))
    assert main(["packet-assess", str(packet), "--review", "--reviewer", "tester",
                 "-o", str(output)]) == 0
    saved = json.loads(output.read_text())
    assert saved["assessment"] == answer()
    assert saved["review_summary"]["hypotheses"]["H1"] == "correct"
    assert saved["review_rounds"][0]["decisions"][-1]["correction"] == "Shared context only."
    assert saved["citation_integrity"] == "passed"
    assert saved["validation_run"] is False
    assert saved["report_schema_version"] == 1
    assert (tmp_path / "output.json.sha256").read_text().strip() == sha256(output.read_bytes()).hexdigest()


def test_metadata_is_rejected_and_unknown_is_valid():
    from web_chain_cli.packet_assess import validate_packet
    with pytest.raises(ValueError):
        validate_packet(dict(PACKET, expected_class="enables"))
    result = answer()
    result["relationship"] = "unknown"
    validate_answer(result, PACKET)


def test_contiguous_multiline_evidence_preserved_and_control_bytes_rejected():
    from web_chain_cli.packet_assess import validate_packet
    packet = dict(PACKET, E1="First paragraph.\n\nSecond paragraph.\tCredit.")
    validate_packet(packet)
    result = answer()
    result["citations"][2]["quote"] = packet["E1"]
    validate_answer(result, packet)
    with pytest.raises(ValueError):
        validate_packet(dict(PACKET, E1="Bad\x00control"))


def test_failed_citation_preserves_original_response_and_hash(tmp_path, monkeypatch):
    from reasoning import llm_client
    from web_chain_cli.packet_assess import assess
    rejected = answer()
    rejected["citations"][2]["quote"] = "Fabricated text"
    raw = json.dumps(rejected)
    monkeypatch.setattr(llm_client, "_call_groq", lambda *a, **k: raw)
    path = tmp_path / "attempt.json"
    with pytest.raises(ValueError, match="exact substring"):
        assess(PACKET, attempt_path=path)
    saved = json.loads(path.read_text())
    assert saved["raw_response"] == raw
    assert saved["status"] == "failed"
    assert Path(str(path) + ".sha256").read_text().strip() == sha256(path.read_bytes()).hexdigest()


def test_whitespace_matching_accepts_contiguous_words_and_rejects_omissions():
    packet = dict(PACKET, E1="First\nparagraph.\nCredit stays.\nSecond paragraph.")
    result = answer()
    result["citations"][2]["quote"] = "First paragraph."
    validate_answer(result, packet)
    result["citations"][2]["quote"] = "First paragraph. Second paragraph."
    with pytest.raises(ValueError, match="exact substring"):
        validate_answer(result, packet)
    result["citations"] = [{"id": "E1", "quote": "First paragraph."}]
    with pytest.raises(ValueError, match="cite F1, F2 and E1"):
        validate_answer(result, packet)
