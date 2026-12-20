import json
from statistics import mean

import pytest

from research.evaluation.privacyqa.benchmark import dataset, ROOT


def test_saved_results_against_expert_votes():
    groups, security = dataset()
    results = json.loads((ROOT/"results.json").read_text())
    rows = results["per_query"]
    assert set(rows) == set(groups)
    assert len(security) == 52
    for q, group in groups.items():
        positives = {r["SentID"] for r in group if any(r[f"Ann{i}"] == "Relevant" for i in range(1,7))}
        assert positives == {r["SentID"] for r in group if r["Any_Relevant"] == "Relevant"}
        assert bool(rows[q]) == bool(positives)
        if not positives:
            continue
        for run in rows[q].values():
            top = run["top10"]
            assert len(top) == len(set(top))
            assert set(top) <= {r["SentID"] for r in group}
            hits = len(set(top) & positives)
            assert run["metrics"]["P@10"] == hits/10
            assert run["metrics"]["R@10"] == hits/len(positives)
    for name, subset in [("All questions", groups), ("Data security", security)]:
        for method, summary in results[name]["summary"].items():
            for metric, observed in summary.items():
                assert observed == pytest.approx(mean(rows[q][method]["metrics"][metric]
                                                      for q in subset if rows[q]))
