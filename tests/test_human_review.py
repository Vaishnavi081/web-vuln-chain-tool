import hashlib
import json

from web_chain_cli.monitor import main


def test_review_and_resume(tmp_path, monkeypatch):
    original = tmp_path / "original.json"
    data = dict(generation=dict(status="completed", assessments=[
        dict(hypothesis=f"Claim {i}", citations=["R1"], decision="abstain", model_decision="review")
        for i in range(4)]), hits=[dict(citation="R1", document="Record")])
    original.write_text(json.dumps(data))
    first = tmp_path / "first.json"
    second = tmp_path / "second.json"
    responses = iter(["bad", "a", "", "r", "unsupported", "correct", "", "New wording", "", "d", "later"])
    monkeypatch.setattr("builtins.input", lambda prompt: next(responses))
    assert main(["review", str(original), "-o", str(first)]) == 0
    reviewed = json.loads(first.read_text())
    assert reviewed["generation"] == data["generation"]
    assert reviewed["review_counts"] == dict(accept=1, reject=1, correct=1, defer=1)
    first_round = reviewed["review_rounds"][0]
    assert first_round["input_sha256"] == hashlib.sha256(original.read_bytes()).hexdigest()
    assert first_round["decisions"][2]["correction"] == "New wording"
    responses = iter(["reject", "resolved"])
    assert main(["review", str(first), "-o", str(second)]) == 0
    final = json.loads(second.read_text())
    assert final["review_rounds"][0] == first_round
    assert final["review_rounds"][1]["decisions"][0]["id"] == "H4"
    assert final["review_counts"]["reject"] == 2
    assert second.stat().st_mode & 0o077 == 0


def test_interruption(monkeypatch):
    from web_chain_cli.human_review import review_report
    data = dict(generation=dict(status="completed", assessments=[
        dict(hypothesis="Claim", citations=["R1"], decision="review")]),
        hits=[dict(citation="R1", document="Record")])
    monkeypatch.setattr("builtins.input", lambda prompt: (_ for _ in ()).throw(EOFError()))
    assert review_report(data, "digest", "demo")
    assert data["review_counts"] == {"pending": 1}
