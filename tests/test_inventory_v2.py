import json

import pytest

from web_chain_cli.evidence_bundle import bundle
from web_chain_cli.retrieve import retrieve
from web_chain_cli.evidence_schema import validate


def test_inventory_contract(tmp_path):
    path = tmp_path / "sample.json"
    path.write_text(json.dumps(dict(
        origin=["https", "example.test", 443],
        findings=[dict(source="example", type="record", confidence=0, timestamp=0)],
        observations=[dict(kind="example", route_id="opaque", confidence="HIGH",
                           timestamp="2025-02-01T02:30:00+02:30")],
        pages=[dict(path="/PRIVATE", timestamp="yesterday", confidence=True)],
        reviews=[dict(verdict="unresolved", reason="PRIVATE")],
    )))
    result = bundle([path])
    assert result["schema_version"] == 2
    scanner, browser, page, review = result["records"]
    for row in result["records"]:
        validate(row)
        assert row["source"] == result["sources"][row["source"]]["sha256"]
        assert row["id"] == row["source"] + "#" + row["pointer"]
    assert scanner["timestamp"] == "1970-01-01T00:00:00+00:00"
    assert scanner["confidence"] == 0
    assert browser["timestamp"] == "2025-02-01T00:00:00+00:00"
    assert browser["confidence"] == "high"
    assert browser["resource"] == "opaque"
    assert browser["review_status"] == "unknown"
    assert page["timestamp"] is page["confidence"] is page["resource"] is None
    assert review["review_status"] == "unresolved"
    assert "PRIVATE" not in json.dumps(result)
    hits = retrieve(result, "example", 3)["hits"]
    assert len(hits) == 2
    assert "opaque" not in json.dumps(hits)
    assert "high" not in json.dumps(hits)
    browser["review_status"] = "accepted"
    with pytest.raises(ValueError, match="Inconsistent"):
        retrieve(result, "example", 3)
    del page["timestamp"]
    with pytest.raises(ValueError, match="Incomplete"):
        validate(page)


def test_development_freeze():
    import hashlib
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    manifest = json.loads((root / "research/evaluation/v1/development-freeze.json").read_text())
    assert len(set(manifest["development"])) == 12
    assert not set(manifest["development"]).intersection(manifest["held_out"])
    # Implementation hashes describe the snapshot. Only the development inputs are immutable.
    files = ["scoring/key.json"] + [f"packets/{case}.json" for case in manifest["development"]]
    for relative in files:
        name = "research/evaluation/v1/" + relative
        digest = manifest["sha256"][name]
        assert hashlib.sha256((root / name).read_bytes()).hexdigest() == digest, name
