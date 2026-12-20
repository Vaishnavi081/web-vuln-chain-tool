import math
import pytest
from research.evaluation.phase10.benchmark import dataset, evaluate


def test_graded_and_excluded():
    result = evaluate(["x","n","b","a"], {"a":1,"b":4,"x":-1})
    assert result["first_relevant"] == 2
    scores = result["metrics"]
    assert scores["P@1"] == 0
    assert scores["P@3"] == pytest.approx(2/3)
    assert scores["P@10"] == .2
    assert scores["R@3"] == 1
    assert scores["MRR"] == .5
    assert scores["nDCG@3"] == pytest.approx((1/math.log2(3)+2)/(4+1/math.log2(3)))


def test_no_hits_or_duplicate():
    assert not any(evaluate([], {"a":1})["metrics"].values())
    assert evaluate(["x"]+["n"+str(i) for i in range(10)]+["a"],
                    {"x":-1,"a":1})["metrics"]["MRR"] == pytest.approx(1/11)
    with pytest.raises(ValueError):
        evaluate(["a","a"], {"a":1})


def test_collection():
    docs, questions, labels = dataset()
    assert len(questions) == 225
    assert len(docs) == 1400
    assert all(list(x.values()).count(-1) == 1 for x in labels.values())
    assert labels["1"]["184"] == 2
    assert sum(len(x) for x in labels.values()) == 1837
    assert not docs["995"] and labels["125"]["995"] == 3
