from web_chain_cli.candidate_evidence import select_candidate_findings


def test_select_candidate_findings_excludes_configuration_and_caps_input():
    findings = [
        {"finding_id": "F-config", "primary_class": "configuration"},
        {"finding_id": "F-auth", "primary_class": "authz"},
        {"finding_id": "F-exposure", "primary_class": "exposure"},
    ]
    selected, summary = select_candidate_findings(findings, limit=1)
    assert [item["finding_id"] for item in selected] == ["F-auth"]
    assert summary == {
        "input_count": 3,
        "selected_count": 1,
        "excluded_count": 2,
        "limit": 1,
        "selected_classes": ["authz"],
    }
