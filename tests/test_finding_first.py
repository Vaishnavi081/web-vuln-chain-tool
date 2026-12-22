import json

from benchmarking.live_review import summarize_review_ledger
from reasoning.hypothesis import Hypothesis
from reasoning.proposals import finding_first_proposals, attach_planner_context
from web_chain_cli.live_review import append_review_ledger, review_final_outcomes
from web_chain_cli.terminal_summary import render_summary


def test_validation_configuration_records_requested_and_effective_llm_flags():
    from main import validation_configuration

    config = validation_configuration(
        adaptive=True,
        repair_with_llm=True,
        continuation_with_llm=True,
        continuation_policy="llm",
    )

    assert config["requested"]["repair_with_llm"] is True
    assert config["requested"]["continuation_with_llm"] is True
    assert config["effective"]["repair_with_llm"] is False
    assert config["effective"]["continuation_with_llm"] is False
    assert config["effective"]["continuation_policy"] == "deterministic"
    assert {item["setting"] for item in config["overrides"]} == {
        "repair_with_llm", "continuation_with_llm", "continuation_policy",
    }


def test_finding_first_prompt_is_route_only_and_keeps_knowledge_local():
    findings = [{"finding_id": "F-1", "type": "cross site scripting", "primary_class": "injection",
                 "value": "https://example.test/search?q=private-value&token=secret", "cwe_id": "CWE-79"},
                {"finding_id": "F-2", "type": "endpoint"}]
    def model(prompt, **kwargs):
        cards = json.loads(prompt[prompt.index("[{\"id\""):])
        assert cards == [
            {"id": "F-1", "type": "cross site scripting", "class": "injection",
             "route": "/search?q=BENIGN_CANARY&token=BENIGN_CANARY"},
            {"id": "F-2", "type": "endpoint", "class": "", "route": "/"},
        ]
        assert "private-value" not in prompt and "secret" not in prompt
        assert "CWE-79" not in prompt
        return json.dumps({"proposals": [
            {"claim": "Possible XSS", "relationship": "One finding", "supporting_finding_ids": ["F-1"],
             "knowledge_ids": []},
            {"claim": "Invented source", "relationship": "One finding", "supporting_finding_ids": ["F-2"],
             "knowledge_ids": []},
            {"claim": "Unshared background", "relationship": "One finding", "supporting_finding_ids": ["F-1"],
             "knowledge_ids": ["CWE-79"]},
        ]})
    proposals, status = finding_first_proposals(findings, query_model=model)
    assert status == "completed" and len(proposals) == 2
    assert proposals[0]["knowledge_sources"] == []
    assert proposals[0]["knowledge_retrieval"]["F-1"][0]["match"] == "exact_id"


def test_finding_first_respects_disabled_rag():
    def model(prompt, **kwargs):
        cards = json.loads(prompt[prompt.index("[{\"id\""):])
        assert cards == [{"id": "F-1", "type": "sqli", "class": "", "route": "/"}]
        assert '"background"' not in prompt
        return json.dumps({"proposals": [{"claim": "Observed", "relationship": "One finding",
                                         "supporting_finding_ids": ["F-1"], "knowledge_ids": []}]})
    proposals, _ = finding_first_proposals([{"finding_id": "F-1", "type": "sqli"}],
                                          use_rag=False, query_model=model)
    assert proposals[0]["knowledge_status"] == "disabled"


def test_nuclei_cwe_ids_reach_knowledge_retrieval():
    from normalize.normalizer import nuclei_records
    from reasoning.knowledge import retrieve_knowledge
    findings = nuclei_records([{"info": {"classification": {"cwe-id": ["cwe-79", "bad"]}}}])
    assert findings[0]["cwe_ids"] == ["CWE-79"]
    assert retrieve_knowledge(findings[0])[0]["match"] == "exact_id"


def test_broader_catalog_exact_id_and_provenance():
    from reasoning.knowledge import catalog, retrieve_knowledge
    assert len(catalog()["records"]) > 900
    result = retrieve_knowledge({"cwe_id": "CWE-352"})
    assert result[0]["id"] == "CWE-352"
    assert result[0]["catalog_version"] == catalog()["version"]
    assert result[0]["match"] == "exact_id"


def test_product_metadata_stays_out_of_model_prompt_and_in_local_summary():
    from normalize.normalizer import nuclei_records
    raw = {"info": {"metadata": {"product": "nginx", "version": "1.20.1", "vendor": "nginx"},
                    "classification": {"cwe-id": "CWE-79"}},
           "response": "HTTP/1.1 200 OK\r\nServer: nginx/1.25.2 (distribution)\r\nSet-Cookie: session=secret\r\n\r\n"}
    finding = nuclei_records([raw])[0]
    finding["finding_id"] = "F-1"
    assert finding["response_context"]["products"][0]["version"] == "1.25.2"
    assert finding["product_metadata"][0]["source"] == "nuclei_template_metadata"
    def model(prompt, **kwargs):
        assert '"version": "1.25.2"' not in prompt
        assert '"nuclei_template_metadata"' not in prompt
        assert "nginx" not in prompt
        assert 'session=secret' not in prompt
        return json.dumps({"proposals": [{"claim": "Possible issue", "relationship": "Review needed",
            "supporting_finding_ids": ["F-1"]}]})
    proposals, status = finding_first_proposals([finding], query_model=model)
    assert status == "completed" and len(proposals) == 1
    assert proposals[0]["claims"] == []
    summary = render_summary(1, {}, {}, [], findings=[finding], proposals=proposals, verbose=True)
    assert "Response header reports product nginx, version 1.25.2" in summary
    assert "Scanner template metadata lists product nginx, version 1.20.1" in summary
    assert proposals[0]["supporting_finding_ids"] == ["F-1"]


def test_claim_rejects_source_unrelated_to_its_findings():
    findings = [{"finding_id": "F-1", "cwe_id": "CWE-79"}, {"finding_id": "F-2", "cwe_id": "CWE-89"}]
    def model(prompt, **kwargs):
        return json.dumps({"proposals": [{"claim": "Claim", "relationship": "Relation",
            "supporting_finding_ids": ["F-1", "F-2"], "claims": [
                {"text": "Unsupported citation", "finding_ids": ["F-2"], "knowledge_ids": ["CWE-79"]}]}]})
    proposals, status = finding_first_proposals(findings, query_model=model)
    assert status == "completed" and proposals == []


def test_finding_first_rejects_unknown_citations_and_omits_raw_values():
    findings = [{"finding_id": "F-1", "type": "endpoint", "value": "https://example.test/login?token=secret",
                 "source": "katana", "primary_class": "authn", "detail": "secret body"}]
    captured = []
    def model(prompt, **kwargs):
        captured.append(prompt)
        cards = json.loads(prompt[prompt.index("[{\"id\""):])
        assert cards == [{"id": "F-1", "type": "endpoint", "class": "authn",
                          "route": "/login?token=BENIGN_CANARY"}]
        return json.dumps({"proposals": [
            {"claim": "A login was observed", "relationship": "One observation", "supporting_finding_ids": ["F-1"],
             "assumptions": [], "missing_evidence": ["Authentication result"], "review_procedure": ["Review response"]},
            {"claim": "Invented", "relationship": "Unknown", "supporting_finding_ids": ["F-99"]},
        ]})
    proposals, status = finding_first_proposals(findings, query_model=model)
    assert status == "completed" and len(proposals) == 1
    assert proposals[0]["citation_status"] == "ids_exist_semantics_unverified"
    assert proposals[0]["execution"] == "advisory"
    assert "secret" not in captured[0]


def test_finding_first_model_failure_and_disabled():
    finding = [{"finding_id": "F-1", "value": "/login"}]
    def fail(*args, **kwargs):
        raise RuntimeError("provider unavailable")
    assert finding_first_proposals(finding, query_model=fail) == ([], "model_unavailable")
    assert finding_first_proposals(finding, enabled=False, query_model=fail) == ([], "disabled")


def test_planner_context_reports_id_overlap_without_claiming_validation():
    proposals = [{"supporting_finding_ids": ["F-1", "F-2"]}]
    attach_planner_context(proposals, {"plans": [
        {"plan_id": "P-001", "supporting_finding_ids": ["F-1", "F-2"]},
        {"plan_id": "P-002", "supporting_finding_ids": ["F-1"]},
    ]})
    context = proposals[0]["planner_context"]
    assert context["matching_plan_ids"] == ["P-001"]
    assert "does not validate" in context["meaning"]


def test_final_human_outcome_is_separate_from_machine_grade(tmp_path):
    hypothesis = Hypothesis("example", [], "Claim", status="observed",
                            human_review={"status": "approved", "hypothesis_id": "H-001"})
    proposals = [{"proposal_id": "P-001", "claim": "Possible connection", "relationship": "Unknown",
                  "supporting_finding_ids": ["F-1"]}]
    events = []
    answers = iter(("p", "m", "d", "m"))
    review_final_outcomes([hypothesis], proposals, events, input_fn=lambda _: next(answers),
                          audience="professional")
    assert hypothesis.status == "observed"
    assert hypothesis.human_review["final_outcome"]["action"] == "partial"
    assert proposals[0]["outcome"] == "deferred"
    path = tmp_path / "decisions.jsonl"
    append_review_ledger(events, "run-1", "https://example.test", path)
    joined = summarize_review_ledger(path, "run-1", [hypothesis], proposals)
    assert joined["joined"]["final_outcome"] == {"partial": 1, "deferred": 1}
    assert joined["accuracy"] is None
    summary = render_summary(0, {}, {}, ["observed"], hypotheses=[hypothesis], proposals=proposals,
                             verbose=True)
    assert "Final human judgment: partial" in summary
    assert "Advisory only: no request was executed" in summary


def test_interrupted_final_review_defers_instead_of_validating():
    hypothesis = Hypothesis("example", [], "Claim", human_review={"status": "approved", "hypothesis_id": "H-001"})
    def interrupted(_):
        raise EOFError
    events = []
    review_final_outcomes([hypothesis], [], events, input_fn=interrupted)
    assert events[0]["action"] == "deferred"


def test_continuation_policy_changes_decision_without_changing_executor(monkeypatch):
    from validation import adaptive
    class Session:
        def __enter__(self):
            return object()
        def __exit__(self, *args):
            return False
    monkeypatch.setattr(adaptive, "scoped_session", lambda *a, **k: Session())
    requests = []
    def fake_steps(steps, base_url, session, **kwargs):
        requests.append(steps[0]["path"])
        kwargs["evidence"].append({"ok": True, "status_code": 200, "url": base_url + steps[0]["path"],
                                   "assertions": [{"name": "status", "passed": True}]})
        return True, kwargs.get("initial_context", {})
    monkeypatch.setattr(adaptive, "_run_steps", fake_steps)
    monkeypatch.setattr(adaptive, "_react_decide_next", lambda *a: {
        "decision": "stop", "reason_code": "stop_after_observation", "reason": "ambiguous"})
    def run(policy):
        hypothesis = Hypothesis("example", [], "Claim", steps=[{"path": "/one"}, {"path": "/two"}])
        adaptive.run_adaptive(hypothesis, "https://example.test", repair_with_llm=True,
                              continuation_policy=policy)
        return hypothesis
    llm = run("llm")
    assert requests == ["/one"] and llm.react_trace[0]["decision"] == "stop"
    requests.clear()
    deterministic = run("deterministic")
    assert requests == ["/one", "/two"]
    assert deterministic.react_trace[0]["policy"] == "deterministic"
    def ambiguous_steps(steps, base_url, session, **kwargs):
        requests.append(steps[0]["path"])
        kwargs["evidence"].append({"ok": True, "status_code": 200, "url": base_url + steps[0]["path"]})
        return True, kwargs.get("initial_context", {})
    monkeypatch.setattr(adaptive, "_run_steps", ambiguous_steps)
    requests.clear()
    ambiguous = run("deterministic")
    assert requests == ["/one"] and ambiguous.react_trace[0]["decision"] == "stop"


def test_llm_continuation_can_run_without_llm_repair(monkeypatch):
    from validation import adaptive
    class Session:
        def __enter__(self): return object()
        def __exit__(self, *args): return False
    monkeypatch.setattr(adaptive, "scoped_session", lambda *a, **k: Session())
    def fake_steps(steps, base_url, session, **kwargs):
        kwargs["evidence"].append({"ok": True, "status_code": 200, "url": base_url + steps[0]["path"]})
        return True, kwargs.get("initial_context", {})
    monkeypatch.setattr(adaptive, "_run_steps", fake_steps)
    monkeypatch.setattr(adaptive, "_react_decide_next", lambda *a: {
        "decision": "stop", "reason_code": "stop_after_observation", "reason": "uncertain"})
    hypothesis = Hypothesis("example", [], "Claim", steps=[{"path": "/one"}, {"path": "/two"}])
    adaptive.run_adaptive(hypothesis, "https://example.test", repair_with_llm=False,
                          continuation_with_llm=True, continuation_policy="llm")
    assert hypothesis.react_trace[0]["decision"] == "stop"


def test_live_pipeline_keeps_advisory_proposal_without_human_validation(monkeypatch, tmp_path, capsys):
    import main
    target = "https://example.test"
    report_path = tmp_path / "report.json"
    monkeypatch.setattr(main, "run_recon", lambda *a, **k: {
        "run_id": "fixture-run", "scanner_status": {"katana": "completed"}})
    monkeypatch.setattr(main, "normalize", lambda **k: [{
        "finding_id": "F-001", "type": "endpoint", "value": target + "/login",
        "source": "katana", "primary_class": "authn"}])
    monkeypatch.setattr(main, "evaluate_deterministic_contracts", lambda *a, **k: ([], []))
    monkeypatch.setattr(main, "finding_first_proposals", lambda *a, **k: ([{
        "proposal_id": "P-001", "kind": "finding_first", "claim": "A login surface was observed",
        "relationship": "An observation", "supporting_finding_ids": ["F-001"],
        "execution": "advisory"}], "completed"))
    monkeypatch.setattr(main, "validate_all_adaptive", lambda hypotheses, *a, **k: (
        [] if not hypotheses else (_ for _ in ()).throw(AssertionError("unexpected validation"))))
    main.main([target, "-y", "--scanners", "katana", "-o", str(report_path)])
    report = json.loads(report_path.read_text())
    assert report["mode"] == "automated_live_pipeline"
    assert report["schema_version"] == 3
    assert report["finding_first_proposals"][0]["outcome"] == "advisory_only"
    assert report["validation_control"]["mode"] == "automated_scope_preflight"
    assert report["validation_control"]["events"] == []
    assert report["metrics"]["validation_mode"] == "automated"
    assert "review_audience" not in report
    assert report["finding_first_proposals"][0]["claim"] == "A login surface was observed"
    output = capsys.readouterr().out
    assert "no human review prompts" in output
    assert "[final review]" not in output


def test_live_pipeline_automatically_preflights_chain_and_step(monkeypatch, tmp_path, capsys):
    import main
    target = "https://example.test"
    report_path = tmp_path / "automated-report.json"
    hypothesis = Hypothesis(
        "mass_assignment_to_admin", [], "A route-based check.",
        steps=[{"method": "GET", "path": "/login", "expect": {"status": 200}}],
    )
    monkeypatch.setattr(main, "run_recon", lambda *a, **k: {
        "run_id": "automated-run", "scanner_status": {"katana": "completed"}})
    monkeypatch.setattr(main, "normalize", lambda **k: [{
        "finding_id": "F-001", "type": "endpoint", "value": target + "/login",
        "source": "katana", "primary_class": "authn"}])
    monkeypatch.setattr(main, "evaluate_deterministic_contracts", lambda *a, **k: ([hypothesis], []))
    monkeypatch.setattr(main, "finding_first_proposals", lambda *a, **k: ([], "disabled"))

    def validate_automatically(hypotheses, _target, **kwargs):
        assert hypotheses == [hypothesis]
        assert kwargs["approve_step"](hypothesis, 0, hypothesis.steps[0]) is True
        hypothesis.status = "failed"
        hypothesis.validation_reason = "Fixture assertion failed"
        return []

    monkeypatch.setattr(main, "validate_all_adaptive", validate_automatically)
    main.main([
        target, "-y", "--scanners", "katana", "--reasoning-mode", "fallback",
        "-o", str(report_path),
    ])

    report = json.loads(report_path.read_text())
    assert report["validation_control"]["mode"] == "automated_scope_preflight"
    assert [item["action"] for item in report["validation_control"]["events"]] == [
        "auto_approve", "auto_approve",
    ]
    rendered = report["hypotheses_proposed"][0]
    assert rendered["human_review"] == {}
    assert rendered["validation_control"]["status"] == "approved_automated"
    output = capsys.readouterr().out
    assert "[human review]" not in output
    assert "[final review]" not in output


def test_fallback_warns_and_records_effective_deterministic_continuation(monkeypatch, capsys):
    import main
    monkeypatch.setattr(main, "run_recon", lambda *a, **k: {"scanner_status": {"katana": "completed"}})
    monkeypatch.setattr(main, "normalize", lambda **k: [])
    monkeypatch.setattr(main, "evaluate_deterministic_contracts", lambda *a, **k: ([], []))
    monkeypatch.setattr(main, "validate_all_adaptive", lambda *a, **k: [])
    _, metrics = main.main([
        "https://example.test", "-y", "--scanners", "katana",
        "--reasoning-mode", "fallback", "--adaptive",
    ])
    assert metrics["validation_configuration"]["effective"]["adaptive"] is True
    assert metrics["continuation_policy"] == "deterministic"
    assert metrics["validation_configuration"]["requested"]["continuation_policy"] == "llm"
    assert metrics["validation_configuration"]["effective"]["continuation_policy"] == "deterministic"
    assert metrics["llm_controls"]["validation_continuation"] is False
    assert "deterministic assertion-based continuation is effective" in metrics["continuation_warning"]
    assert "LLM continuation is disabled" in capsys.readouterr().out


def test_fallback_without_adaptive_validation_records_batch_mode(monkeypatch, capsys):
    import main
    monkeypatch.setattr(main, "run_recon", lambda *a, **k: {"scanner_status": {"katana": "completed"}})
    monkeypatch.setattr(main, "normalize", lambda **k: [])
    monkeypatch.setattr(main, "evaluate_deterministic_contracts", lambda *a, **k: ([], []))
    monkeypatch.setattr(main, "validate_all", lambda *a, **k: [])

    _, metrics = main.main([
        "https://example.test", "-y", "--scanners", "katana",
        "--reasoning-mode", "fallback", "--no-adaptive",
    ])

    assert metrics["validation_configuration"]["requested"]["continuation_policy"] == "llm"
    assert metrics["validation_configuration"]["effective"]["continuation_policy"] == "batch"
    assert metrics["validation_configuration"]["effective"]["adaptive"] is False
    assert metrics["continuation_policy"] == "batch"
    assert metrics["continuation_warning"] is None
    assert "LLM continuation is disabled" not in capsys.readouterr().out
