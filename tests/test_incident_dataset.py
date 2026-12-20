import json
from reasoning import llm_client
from research.evaluation.v1.score import ROOT, score
from web_chain_cli.dependency_review import review


def test_blind_incident_packets(monkeypatch, tmp_path):
    key = json.loads((ROOT / "scoring/key.json").read_text())
    paths = {p.stem: p for p in (ROOT / "packets").glob("*.json")}
    assert len(key) == 6 and len(paths) == 12
    assert set(paths) == {case for pair in key for case in pair["cases"]}
    assert score(tmp_path)["counts"] == {"flag_as_missing": 6, "abstain_as_missing": 6}

    def fake_groq(payload, tokens, instructions, retries, **kwargs):
        assert json.loads(payload) == packet
        assert all(case not in payload + instructions for case in paths)
        fields = kwargs["response_schema"]["properties"]
        reply = dict.fromkeys(fields, "fixture")
        reply.update(decision="abstain", joint_assessment="F1 F2 E1", e1_quote=packet["E1"])
        return json.dumps(reply)

    monkeypatch.setattr(llm_client, "_call_groq", fake_groq)
    for pair in key:
        assert {v["expected"] for v in pair["cases"].values()} == {"abstain", "flag"}
        records = []
        for case in pair["cases"]:
            packet = json.loads(paths[case].read_text())
            assert set(packet) == {"F1", "F2", "E1"}
            records.append(packet)
            result = review(packet, "observed incident dependency attribution")
            (tmp_path / paths[case].name).write_text(json.dumps(result))
        assert [k for k in records[0] if records[0][k] != records[1][k]] == ["E1"]
    assert score(tmp_path)["pairs_correct"] == 0
    assert score(tmp_path)["counts"] == {"flag_as_abstain": 6, "abstain_as_abstain": 6}
