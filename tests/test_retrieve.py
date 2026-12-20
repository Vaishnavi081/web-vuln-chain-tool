import json
import pytest

from web_chain_cli import monitor
from web_chain_cli.retrieve import retrieve, summarize
from reasoning import llm_client


def fixture():
    records = [dict(id="a", category="browser", source="src", pointer="/observations/0",
                    metadata=dict(kind="cross_origin_request", route_id="PRIVATE")),
               dict(id="b", category="scanner", source="src", pointer="/findings/0",
                    metadata=dict(matcher="referrer-policy", value="PRIVATE"))]
    return dict(schema_version=1, sources={"src": {"filename": "test"}}, records=records)


def test_combined_ranking():
    result = retrieve({"evidence_bundle": fixture()}, "request referrer", 5)
    assert len(result["hits"]) == 2
    for hit in result["hits"]:
        assert sum(hit["contributions"].values()) == pytest.approx(hit["score"], abs=1e-5)
    assert "PRIVATE" not in json.dumps(result)
    assert retrieve(fixture(), "cross-origin", 1)["hits"][0]["record_id"] == "a"


def test_reject_unknown_citation(monkeypatch):
    monkeypatch.setattr(llm_client, "_call_groq", lambda *args, **kwargs: json.dumps(
        dict(summary="text", limitations="limited", citations=["R99"])))
    with pytest.raises(ValueError):
        summarize(retrieve(fixture(), "request", 1))


def test_no_matches(tmp_path, monkeypatch):
    monkeypatch.setattr(llm_client, "_call_groq", lambda *a, **k: pytest.fail("unexpected call"))
    source = tmp_path / "bundle.json"
    source.write_text(json.dumps(fixture()))
    output = tmp_path / "result.json"
    assert monitor.main(["retrieve", str(source), "--query", "unrelated", "--groq", "-o", str(output)]) == 0
    assert json.loads(output.read_text())["generation"]["status"] == "no_matches"


@pytest.mark.parametrize("method", ["bm25", "semantic", "hybrid"])
def test_methods(monkeypatch, method):
    from web_chain_cli import ranking

    class ExampleModel:
        def encode(self, texts):
            assert len(texts) == 3
            return [[1, 0], [0, 1], [1, 0]]

    monkeypatch.setattr(ranking, "encoder", ExampleModel)
    result = retrieve(fixture(), "cross origin", 2, method)
    assert [hit["record_id"] for hit in result["hits"]] == ["a"]
    assert result["hits"][0]["score"] == pytest.approx(
        sum(result["hits"][0]["contributions"].values()), abs=0.000002)


@pytest.mark.parametrize("refs,expected", [(["R1"], "review"), (["R1", "R2"], "abstain"),
                                            (["R9"], None), ([], None)])
def test_assessment_scope(monkeypatch, refs, expected):
    from web_chain_cli.assessment import assess
    item = dict(citations=refs, decision="review", observed="Metadata",
                hypothesis="Possible policy difference", missing_evidence="Response identity",
                alternative_or_contradiction="Separate resources", human_review="Check scope")
    monkeypatch.setattr(llm_client, "_call_groq", lambda *a, **k: json.dumps({"assessments": [item]}))
    result = retrieve(fixture(), "cross origin policy", 2)
    if expected is None:
        with pytest.raises(ValueError):
            assess(result)
    else:
        assessment, = assess(result)["assessments"]
        assert assessment["model_decision"] == "review"
        assert assessment["decision"] == expected
