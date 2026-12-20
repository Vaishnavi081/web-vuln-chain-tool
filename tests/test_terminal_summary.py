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
