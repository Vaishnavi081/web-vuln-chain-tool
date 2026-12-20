from reasoning.hypothesis import Hypothesis
from web_chain_cli.terminal_summary import render_summary


def test_summary_accepts_derived_outcome_values():
    output = render_summary(0, {}, {}, ["partial"], hypotheses=[])
    assert "Recorded validation outcomes: partial=1" in output


def test_hypothesis_derived_partial_outcome_is_available_to_cli():
    hypothesis = Hypothesis("example", [], "", status="failed", evidence=[{"ok": True}])
    assert hypothesis.to_dict()["outcome"] == "partial"
    output = render_summary(0, {}, {}, [hypothesis.to_dict()["outcome"]],
                            hypotheses=[hypothesis])
    assert "Recorded validation outcomes: partial=1" in output


def test_summary_prints_finding_replay_recipe_and_unvalidated_limit():
    finding = {
        "finding_id": "F-001",
        "type": "parameter",
        "value": "http://example.test/search?q=secret-value",
        "source": "arjun",
        "primary_class": "injection",
        "what_this_establishes": "A query parameter was observed.",
        "what_this_does_not_establish": "It does not establish injection.",
        "validation_steps": [{
            "title": "Replay the recorded observation", "method": "GET",
            "path": "/search?q=BENIGN_CANARY",
            "expected": "Compare the response.",
        }],
    }
    output = render_summary(1, {}, {"finding_class_counts": {"injection": 1}}, [],
                            findings=[finding], target="http://example.test")
    assert "Means: A query parameter was observed." in output
    assert "Still unvalidated: It does not establish injection." in output
    assert "Reproducible validation steps" in output
    assert "curl -sS -i -X GET" in output
    assert "secret-value" not in output


def test_summary_prints_chain_playbook_and_rag_provenance():
    hypothesis = Hypothesis(
        "example_family", [], "The retrieved route supports this candidate.",
        steps=[{"method": "GET", "path": "/login", "expect": {"status": 200}}],
        rag_context={"enabled": True, "candidate_count": 4, "retrieved_count": 2,
                     "retrieved_finding_ids": ["F-001", "F-002"]},
        status="failed",
    )
    output = render_summary(0, {}, {"rag_enabled": True, "llm_enabled": True,
                                   "reasoning_mode": "hybrid"}, ["failed"],
                            hypotheses=[hypothesis], target="http://example.test")
    assert "Reasoning: TF-IDF RAG enabled; LLM enabled; mode=hybrid" in output
    assert "RAG context: retrieved 2/4 findings (F-001, F-002)" in output
    assert "Reproducible chain validation" in output
    assert "curl -sS -i -X GET" in output
    assert "no chain reached pipeline status confirmed" in output
