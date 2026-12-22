from reasoning.hypothesis import Hypothesis
from config.settings import CHAIN_PRESENTATION, CHAIN_TYPES, chain_presentation
from web_chain_cli.terminal_summary import _curl_command, render_summary


def test_form_replay_uses_form_encoding_and_redacts_secret():
    command = _curl_command({
        "method": "POST", "path": "/register",
        "headers": {"Content-Type": "application/x-www-form-urlencoded"},
        "body": {"email": "person@example.test", "password": "captured-secret"},
    }, "https://example.test")
    assert "application/x-www-form-urlencoded" in command
    assert "email=person%40example.test" in command
    assert "captured-secret" not in command
    assert "{" not in command


def test_summary_accepts_derived_outcome_values():
    output = render_summary(0, {}, {}, ["partial"], hypotheses=[], verbose=True)
    assert "Recorded validation outcomes: partial=1" in output


def test_summary_renders_scanner_limits():
    output = render_summary(0, {"nuclei": "timed_out"}, {}, [])
    assert "Scanner limits: nuclei timed out" in output


def test_hypothesis_derived_partial_outcome_is_available_to_cli():
    hypothesis = Hypothesis("example", [], "", status="failed", evidence=[{"ok": True}])
    assert hypothesis.to_dict()["outcome"] == "partial"
    output = render_summary(0, {}, {}, [hypothesis.to_dict()["outcome"]],
                            hypotheses=[hypothesis], verbose=True)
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
                            findings=[finding], target="http://example.test", verbose=True)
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
                            hypotheses=[hypothesis], target="http://example.test", verbose=True)
    assert "Reasoning: TF-IDF RAG enabled; LLM enabled; mode=hybrid" in output
    assert "RAG context: retrieved 2/4 findings (F-001, F-002)" in output
    assert "Reproducible chain validation" in output
    assert "curl -sS -i -X GET" in output
    assert "no chain reached pipeline status confirmed" in output


def test_individual_findings_fallback_prioritizes_bugs_and_explains_no_chain():
    findings = [
        {
            "finding_id": "F-001", "type": "hidden_endpoint",
            "value": "http://example.test/static", "source": "ffuf",
            "primary_class": "configuration", "evidence_grade": "NA",
            "what_this_establishes": "Route reachable.",
            "what_this_does_not_establish": "No bug proven.",
        },
        {
            "finding_id": "F-002", "type": "ssrf", "severity": "high",
            "value": "http://example.test/api/fetch?url=secret", "source": "nuclei",
            "primary_class": "data_flow", "evidence_grade": "E1",
            "what_this_establishes": "Template matched server-side fetch behavior.",
            "what_this_does_not_establish": "Internal access is not corroborated.",
            "validation_steps": [{
                "title": "Re-verify SSRF rule", "method": "POST",
                "path": "/api/fetch?id=<OWNER_TEST_ID>",
                "headers": {"Content-Type": "application/json"},
                "body": {"url": "<TEST_URL>"},
                "expected": "Confirm defect beyond HTTP 200.",
            }],
        },
    ]
    hypothesis = Hypothesis(
        "ssrf_to_internal_metadata", [], "",
        status="failed", evidence=[{"status_code": 403, "ok": False}],
    )
    output = render_summary(
        2, {}, {"finding_class_counts": {"configuration": 1, "data_flow": 1}},
        ["failed"], findings=findings, hypotheses=[hypothesis],
        target="http://example.test", verbose=True,
    )
    assert "INDIVIDUAL FINDINGS (chaining not confirmed)" in output
    assert "Why chaining was not confirmed:" in output
    assert "validation step assertion failed" in output
    assert "HTTP 403×1" in output
    assert "1. [F-002] Data flow / redirect / fetch surface" in output
    assert "curl -sS -i -X POST" in output
    assert "<OWNER_TEST_ID>" in output
    assert "secret" not in output
    assert "1 discovery-only endpoint(s) / SPA fallback(s) omitted" in output


def test_beginner_summary_highlights_partial_chain_and_next_unrun_step():
    hypothesis = Hypothesis(
        "mass_assignment_to_admin", [], "",
        steps=[
            {"method": "POST", "path": "/api/Users",
             "expect": {"status_in": [200, 201], "json_equals": {"data.role": "admin"}}},
            {"method": "POST", "path": "/rest/user/login"},
            {"method": "GET", "path": "/api/Users"},
        ],
        status="inconclusive",
        evidence=[{"method": "POST", "url": "http://example.test/api/Users",
                   "status_code": 201, "ok": True,
                   "assertions": [{"name": "status_in", "passed": True},
                                  {"name": "json_equals", "passed": True}]}],
    )
    output = render_summary(2, {"nuclei": "completed"}, {}, ["inconclusive"],
                            hypotheses=[hypothesis], target="http://example.test")
    assert "*** NO CHAINS CONFIRMED ***" in output
    assert "PARTIAL RESULTS" in output
    assert "Mass assignment to admin" in output
    assert "Step 1 passed: POST /api/Users returned HTTP 201 and response checks passed for data.role." in output
    assert "Remaining planned checks were not run" in output and "POST /rest/user/login" in output
    assert "GET /api/Users" in output
    assert "does not prove the complete chain" in output


def test_beginner_summary_labels_signals_and_shows_safe_reproduction():
    finding = {
        "finding_id": "F-036", "type": "credential_exposure", "primary_class": "exposure",
        "value": "https://example.test/main.js", "evidence_grade": "E0",
        "what_this_establishes": "A credential-like value was detected.",
        "what_this_does_not_establish": "Its validity is unknown.",
        "validation_steps": [{"title": "Repeat the safe check", "method": "GET",
                              "path": "/main.js", "expected": "Review the response."}],
    }
    output = render_summary(1, {}, {}, [], findings=[finding], target="https://example.test")
    assert "*** NO CHAINS CONFIRMED ***" in output
    assert "No standalone vulnerability was independently confirmed" in output
    assert "Credential-like value found in a public resource — unconfirmed signal" in output
    assert "curl -sS -i -X GET https://example.test/main.js" in output
    assert "FINDINGS (1)" not in output


def test_confirmed_chain_is_prominent_and_includes_reproduction_steps():
    hypothesis = Hypothesis(
        "idor", [], "", steps=[{"method": "GET", "path": "/api/item/1"}],
        status="confirmed", evidence=[{"method": "GET", "url": "https://example.test/api/item/1",
                                      "status_code": 200, "ok": True}],
    )
    output = render_summary(0, {}, {}, ["confirmed"], hypotheses=[hypothesis],
                            target="https://example.test")
    assert "*** CONFIRMED CHAIN(S) ***" in output
    assert "IDOR" in output
    assert "*** STEP-BY-STEP REPRODUCTION ***" in output
    assert "STEP 1" in output
    assert "curl -sS -i -X GET https://example.test/api/item/1" in output
    assert "*** NO CHAINS CONFIRMED ***" not in output


def test_confirmed_mass_assignment_explains_vulnerability_links_and_each_result():
    hypothesis = Hypothesis(
        "mass_assignment_to_admin", [], "",
        steps=[
            {"method": "POST", "path": "/api/Users", "note": "Create the account with a role field",
             "headers": {"Content-Type": "application/json"},
             "body": {"email": "test@example.test", "password": "secret", "role": "admin"},
             "expect": {"status_in": [200, 201], "json_equals": {"data.role": "admin"}}},
            {"method": "POST", "path": "/rest/user/login", "note": "Sign in with that account",
             "headers": {"Content-Type": "application/json"},
             "body": {"email": "test@example.test", "password": "secret"},
             "expect": {"status_in": [200, 201], "json_has": "authentication.token"}},
            {"method": "GET", "path": "/api/Users", "note": "Check protected user-data access",
             "headers": {"Authorization": "Bearer {{authentication.token}}"},
             "expect": {"status": 200, "body_differs_from_unauthenticated": True},
             "confirm": {"body_differs_from_unauthenticated": True}},
        ],
        status="confirmed",
        evidence=[
            {"method": "POST", "url": "https://example.test/api/Users", "status_code": 201,
             "ok": True, "assertions": [{"name": "json_equals", "passed": True, "strength": "strong"}]},
            {"method": "POST", "url": "https://example.test/rest/user/login", "status_code": 200,
             "ok": True, "assertions": [{"name": "json_has", "passed": True, "strength": "medium"}]},
            {"method": "GET", "url": "https://example.test/api/Users", "status_code": 401,
             "ok": True, "independent_observation": True},
            {"method": "GET", "url": "https://example.test/api/Users", "status_code": 200,
             "ok": True, "confirmation_ok": True,
             "assertions": [{"name": "body_differs_from_unauthenticated", "passed": True,
                             "strength": "strong"}],
             "confirmation_assertions": [{"name": "body_differs_from_unauthenticated",
                                          "passed": True, "strength": "strong"}]},
        ],
    )
    output = render_summary(0, {}, {}, ["confirmed"], hypotheses=[hypothesis],
                            target="https://example.test", color=True)
    assert "*** HOW THE VULNERABILITIES CONNECT ***" in output
    assert "The sign-up request accepted a privileged role. The new account then signed in and reached a feature restricted to privileged users." in output
    assert "*** STEP-BY-STEP REPRODUCTION ***" in output
    assert "STEP 1 — Create a test account and request an admin role" in output
    assert "STEP 2 — Sign in with the new account and get its session token" in output
    assert "STEP 3 — Use the session token to open protected user data" in output
    assert "passed for data.role" in output
    assert "expected token field" in output
    assert "signed-in response differed from the signed-out baseline" in output
    assert "Comparison baseline: signed-out request returned HTTP 401" in output
    assert "reuse the same test password at sign-in" in output
    assert "use the session or token from the sign-in step" in output
    assert "use a fresh test account identifier" in output
    assert output.count("curl -sS -i -X") == 3
    assert "\033[1mThe sign-up request accepted a privileged role. The new account then signed in and reached a feature restricted to privileged users." in output


def test_every_registered_chain_family_has_a_plain_language_summary():
    assert set(CHAIN_TYPES) == set(CHAIN_PRESENTATION)
    assert all(len(chain_presentation(family)["summary"].split()) < 40
               for family in CHAIN_TYPES)
    assert all(chain_presentation(family)["prerequisites"]
               and chain_presentation(family)["confirmation"]
               for family in CHAIN_TYPES)


def test_unknown_family_has_a_neutral_fallback_explanation():
    assert "specific relationship needs review" in chain_presentation("unregistered")["summary"]


def test_multi_session_idor_summary_uses_its_own_catalog_explanation():
    hypothesis = Hypothesis(
        "multi_session_idor_read", [], "",
        steps=[{"method": "GET", "path": "/records/{{object_id}}",
                "note": "Use the second user's session to request the owner's object"}],
        status="confirmed",
        evidence=[{"method": "GET", "url": "https://example.test/records/1",
                   "status_code": 200, "ok": True, "confirmation_ok": True}],
    )
    output = render_summary(0, {}, {}, ["confirmed"], hypotheses=[hypothesis],
                            target="https://example.test", color=True)
    assert "One regular user owns an object, then a second regular user reads it." in output
    assert "owner check" in output
    assert "STEP 1 — Use the second user's session" in output
