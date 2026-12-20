import json
from pathlib import Path

import pytest

from web_chain_cli.case_review import validate
from web_chain_cli.monitor import main

EXAMPLE = Path(__file__).resolve().parents[1] / "research/review/example.json"


def test_case_review(tmp_path, monkeypatch):
    first, second = tmp_path/"first.json", tmp_path/"second.json"
    answers = iter(["a","","c","Attempt only","No storage evidence","r","","d","ask owner"])
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    assert main(["review",str(EXAMPLE),"-o",str(first)]) == 0
    report = json.loads(first.read_text())
    assert report["review_case"] == json.loads(EXAMPLE.read_text())["review_case"]
    assert report["review_summary"]["hypotheses"] == {"H1":"defer"}
    answers = iter(["r","policy scope unclear"])
    assert main(["review",str(first),"-o",str(second)]) == 0
    saved = json.loads(second.read_text())
    assert saved["review_rounds"][0] == report["review_rounds"][0]
    assert saved["review_counts"] == {"accept":1,"correct":1,"reject":2}
    assert second.stat().st_mode & 0o077 == 0
    report["review_case"]["evidence"]["E2"] = "Changed"
    first.write_text(json.dumps(report))
    with pytest.raises(SystemExit):
        main(["review",str(first),"-o",str(tmp_path/"bad.json")])


def test_no_hypotheses(tmp_path, monkeypatch):
    case = json.loads(EXAMPLE.read_text())
    del case["review_case"]["hypotheses"]
    source = tmp_path/"case.json"
    source.write_text(json.dumps(case))
    monkeypatch.setattr("builtins.input",lambda _: "")
    out = tmp_path/"out.json"
    assert main(["review",str(source),"-o",str(out)]) == 0
    assert json.loads(out.read_text())["review_counts"] == {"defer":3}


@pytest.mark.parametrize("field,values",[("findings",["F1","F1"]),("findings",["F1","F9"]),("citations",["E9"])])
def test_invalid_links(field, values):
    case = json.loads(EXAMPLE.read_text())["review_case"]
    case["hypotheses"][0][field] = values
    with pytest.raises(ValueError):
        validate(case)
