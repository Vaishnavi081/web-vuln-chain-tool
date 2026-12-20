import json

import pytest

from web_chain_cli.live_evidence import write_report
from web_chain_cli.monitor import main
from main import write_private_report
from web_chain_cli.report_contract import CONCLUSION_TYPES, REPORT_SCHEMA_VERSION, validate


def test_new_reports_have_stable_metadata(tmp_path):
    path = tmp_path / "report.json"
    write_report(path, {"mode": "unit"})
    saved = json.loads(path.read_text())
    assert saved["report_schema_version"] == REPORT_SCHEMA_VERSION
    assert saved["tool"] == "exploit-chain"
    assert saved["tool_version"] == "0.2.0"
    assert isinstance(saved["run_id"], str)
    assert set(saved["conclusion_policy"]) == set(CONCLUSION_TYPES)
    assert validate(saved)
    assert path.stat().st_mode & 0o077 == 0


def test_existing_metadata_is_preserved(tmp_path):
    path = tmp_path / "report.json"
    write_report(path, {"mode": "unit", "run_id": "fixed", "tool_version": "old"})
    saved = json.loads(path.read_text())
    assert saved["run_id"] == "fixed"
    assert saved["tool_version"] == "old"


def test_legacy_export_uses_same_envelope(tmp_path):
    path = tmp_path / "legacy.json"
    write_private_report(str(path), {"mode": "legacy_live_pipeline"})
    saved = json.loads(path.read_text())
    assert saved["report_schema_version"] == REPORT_SCHEMA_VERSION
    assert validate(saved)


@pytest.mark.parametrize("field", ["tool", "run_id", "conclusion_policy"])
def test_invalid_envelope_rejected(tmp_path, field):
    path = tmp_path / "report.json"
    write_report(path, {"mode": "unit"})
    loaded = json.loads(path.read_text())
    loaded[field] = {} if field != "run_id" else None
    with pytest.raises(ValueError):
        validate(loaded)


def test_cli_version(capsys):
    with pytest.raises(SystemExit) as raised:
        main(["--version"])
    assert raised.value.code == 0
    assert "exploit-chain 0.2.0" in capsys.readouterr().out
