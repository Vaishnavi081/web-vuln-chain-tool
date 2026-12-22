from normalize.interpretation import annotate_findings, classify_primary, promote_partial_findings


def test_annotations_classify_observations_without_claiming_exploitation():
    findings = annotate_findings([
        {"type": "hidden_endpoint", "value": "https://target.test/admin", "source": "ffuf",
         "response_context": {"status": 200}, "detail": "status=200"},
        {"type": "parameter", "value": "https://target.test/search?q=", "source": "arjun",
         "detail": "param=q"},
        {"type": "discovered_endpoint", "value": "https://target.test/upload", "source": "katana",
         "detail": {"reference_kind": "form", "enctype": "multipart/form-data",
                    "file_input_names": ["file"]}},
    ])
    assert [item["finding_id"] for item in findings] == ["F-001", "F-002", "F-003"]
    assert findings[0]["primary_class"] == "authz"
    assert findings[1]["primary_class"] == "injection"
    assert findings[2]["primary_class"] == "configuration"
    assert "what_this_does_not_establish" in findings[2]
    assert findings[2]["candidate_exploits"]


def test_verified_intermediate_effect_is_promoted_as_partial_finding():
    promoted = promote_partial_findings([], [{
        "chain_type": "file_upload_to_rce",
        "status": "observed",
        "validation_reason": "Final-effect confirmation assertion failed",
        "steps": [{"action": "upload_variants", "path": "/upload"}],
        "evidence": [{"ok": True, "method": "POST", "url": "https://target.test/upload",
                      "status_code": 200, "reason": "variant=control.jpg; accepted=True"},
                     {"ok": False, "confirmation_ok": False,
                      "reason": "stored content was not executed"}],
    }])
    assert len(promoted) == 1
    assert promoted[0]["type"] == "partial_finding"
    assert promoted[0]["evidence_status"] == "partial"
    assert promoted[0]["primary_class"] == "configuration"
    assert promoted[0]["candidate_exploits"][0]["tested"] is True
    assert "case-variant" in " ".join(promoted[0]["suggested_manual_tests"])
    assert "code execution" in promoted[0]["what_this_does_not_establish"]


def test_successful_mass_assignment_step_is_reported_when_next_step_is_deferred():
    hypothesis = {
        "chain_type": "mass_assignment_to_admin",
        "status": "inconclusive",
        "validation_reason": "Human reviewer stopped before this step; no request was sent",
        "steps": [
            {"method": "POST", "path": "/api/Users"},
            {"method": "POST", "path": "/rest/user/login"},
            {"method": "GET", "path": "/api/Users"},
        ],
        "evidence": [
            {"ok": True, "method": "POST", "url": "http://127.0.0.1:3000/api/Users",
             "status_code": 201,
             "reason": "status in [200, 201]:True, json_equals 'data.role':True"},
            {"ok": False, "error": "review",
             "reason": "Human reviewer stopped before this step; no request was sent"},
        ],
    }

    promoted = promote_partial_findings([], [hypothesis])

    assert len(promoted) == 1
    assert promoted[0]["type"] == "partial_finding"
    assert promoted[0]["family"] == "mass_assignment_to_admin"
    assert "privileged field" in promoted[0]["what_this_establishes"]
    assert "effective admin privileges" in promoted[0]["what_this_does_not_establish"]
    assert promoted[0]["suggested_manual_tests"]


def test_unauthenticated_baseline_does_not_count_as_partial_effect():
    hypothesis = {
        "chain_type": "file_upload_to_rce",
        "status": "failed",
        "steps": [{"action": "upload_variants", "path": "/upload"}],
        "evidence": [
            {
                "ok": True,
                "baseline": True,
                "reason": "unauthenticated same-resource baseline",
                "url": "https://target.test/upload",
            },
            {"ok": False, "reason": "authenticated step assertion failed"},
        ],
    }

    assert promote_partial_findings([], [hypothesis]) == []


def test_login_form_password_field_is_not_classified_as_exposure():
    assert classify_primary({
        "type": "discovered_endpoint",
        "value": "https://app.test/login",
        "detail": {"reference_kind": "form", "input_names": ["username", "password"]},
    }) == "authn"


def test_live_login_response_mentioning_password_is_configuration():
    assert classify_primary({
        "type": "live_response",
        "value": "https://app.test/login",
        "detail": "Invalid username or password",
    }) == "configuration"


def test_token_leak_and_credential_exposure_remain_exposure():
    assert classify_primary({
        "type": "token_leak", "value": "https://app.test/static/app.js",
        "detail": "JWT token matched",
    }) == "exposure"
    assert classify_primary({
        "type": "credential_exposure", "value": "https://app.test/login",
        "detail": {"credential_pair_available": True},
    }) == "exposure"


def test_secret_named_parameter_is_still_a_surface_observation():
    assert classify_primary({
        "type": "parameter", "value": "https://app.test/search?secret=1",
        "detail": "param=secret",
    }) == "injection"


def test_annotation_adds_safe_replay_steps_without_query_values():
    finding = annotate_findings([{
        "type": "parameter", "value": "https://app.test/search?q=private-token",
        "source": "arjun", "detail": "param=q",
    }])[0]
    assert finding["validation_steps"][0]["path"] == "/search?q=BENIGN_CANARY"
    assert all("private-token" not in str(step) for step in finding["validation_steps"])


def test_finding_grades_do_not_promote_status_codes_and_keep_nuclei_match_at_e1():
    findings = annotate_findings([
        {"type": "response", "value": "https://app.test/register", "source": "katana",
         "response_context": {"status": 201}},
        {"type": "ssrf", "value": "https://app.test/fetch", "source": "nuclei",
         "severity": "high", "cwe_ids": ["CWE-918"],
         "response_context": {"matcher_status": True, "status": 200}},
        {"type": "hidden_endpoint", "value": "https://app.test/admin", "source": "ffuf",
         "response_context": {"status": 200}},
    ])

    assert findings[0]["evidence_grade"] == "E0"
    assert findings[0]["verification_state"] == "unsubstantiated"
    assert findings[1]["evidence_grade"] == "E1"
    assert findings[1]["verification_state"] == "observed"
    assert findings[1]["assertion_strengths"][0]["name"] == "nuclei_template_match"
    assert findings[2]["evidence_grade"] == "NA"
    assert findings[2]["verification_state"] == "not_applicable_discovery"


def test_validation_steps_preserve_post_method_and_body_fields_without_leaking_values():
    finding = annotate_findings([{
        "type": "endpoint",
        "value": "https://app.test/api/users/register",
        "source": "katana",
        "detail": {
            "method": "POST",
            "content_type": "application/json",
            "body_fields": ["email", "password", "role"],
        },
    }])[0]
    step = finding["validation_steps"][0]
    assert step["method"] == "POST"
    assert step["headers"]["Content-Type"] == "application/json"
    assert set(step["body"]) == {"email", "password", "role"}
    assert step["body"]["password"] == "<AUTHORIZED_TEST_VALUE>"
    assert "state-changing" in step["title"]


def test_validation_steps_include_nuclei_rule_and_avoid_noop_authz_placeholders():
    findings = annotate_findings([
        {
            "type": "ssrf", "value": "https://app.test/fetch", "source": "nuclei",
            "rule": "generic-ssrf-check", "severity": "high", "cwe_ids": ["CWE-918"],
            "response_context": {"matcher_status": True, "status": 200},
        },
        {
            "type": "hidden_endpoint", "value": "https://app.test/api/orders",
            "source": "ffuf", "primary_class": "authz",
        },
    ])
    assert "generic-ssrf-check" in findings[0]["validation_steps"][0]["title"]
    assert "CWE-918" in findings[0]["validation_steps"][0]["title"]
    assert "<OWNER_TEST_ID>" in findings[1]["validation_steps"][1]["path"]
    assert "<OTHER_TEST_ID>" in findings[1]["validation_steps"][2]["path"]


def test_individual_finding_can_reach_e2_only_from_its_own_correlated_events():
    finding = annotate_findings([{
        "type": "ssrf", "value": "https://app.test/fetch", "source": "validator",
        "individual_evidence": [
            {"ok": True, "status_code": 200, "confirmation_ok": True,
             "confirmation_assertions": [{"name": "body_contains", "passed": True,
                                          "strength": "strong"}]},
            {"ok": True, "status_code": 200, "independent_observation": True},
        ],
    }])[0]

    assert finding["evidence_grade"] == "E2"
    assert finding["verification_state"] == "verified"
