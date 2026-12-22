import io
import json
import sys
import pytest

from config.scope import ScopeContract
from reasoning.hypothesis import Hypothesis
from web_chain_cli import live_review
from web_chain_cli.terminal_summary import render_summary


class _NonInteractiveInput(io.StringIO):
    def isatty(self):
        return False


class _InteractiveInput(io.StringIO):
    def isatty(self):
        return True


def _hypothesis():
    return Hypothesis(
        chain_type="mass_assignment_to_admin",
        findings_used=[{"finding_id": "F-1", "primary_class": "authn"}],
        reasoning="A login route was observed.",
        steps=[{"method": "GET", "path": "/login", "expect": {"status": 200}}],
    )


def test_yes_flag_with_noninteractive_stdin_defers_review(monkeypatch, capsys):
    import main

    target = "https://fixture.invalid"
    args = main.build_parser().parse_args([target, "-y"])
    assert args.yes is True
    assert main.prompt_authorization(target, auto_agree=args.yes) is True

    monkeypatch.setattr(live_review.sys, "stdin", _NonInteractiveInput())
    hypothesis = _hypothesis()
    events = []
    assert live_review.review_hypotheses([hypothesis], target, events) == []
    assert live_review.approve_validation_step(
        hypothesis, 0, hypothesis.steps[0], target, events,
    ) is False
    assert [event["action"] for event in events] == ["defer", "defer"]
    capsys.readouterr()


def test_yes_flag_still_prompts_chain_and_step_review_when_interactive(monkeypatch, capsys):
    import main

    target = "https://fixture.invalid"
    args = main.build_parser().parse_args([target, "-y"])
    assert main.prompt_authorization(target, auto_agree=args.yes) is True
    monkeypatch.setattr(live_review.sys, "stdin", _InteractiveInput())

    hypothesis = _hypothesis()
    events = []
    chain_answers = iter(("d", "r"))
    approved = live_review.review_hypotheses(
        [hypothesis], target, events,
        input_fn=lambda _prompt: next(chain_answers),
    )
    step_answers = iter(("s", "i"))
    step_approved = live_review.approve_validation_step(
        hypothesis, 0, hypothesis.steps[0], target, events,
        input_fn=lambda _prompt: next(step_answers),
    )

    assert approved == []
    assert hypothesis.human_review["status"] == "deferred"
    assert step_approved is False
    assert [event["action"] for event in events] == ["defer", "stop"]
    assert "Do you confirm" not in capsys.readouterr().out


def test_tty_alone_enables_chain_and_step_prompts(monkeypatch, capsys):
    monkeypatch.setattr(
        live_review.sys, "stdin", _InteractiveInput("d\nr\ns\ni\n"),
    )
    hypothesis = _hypothesis()
    events = []

    approved = live_review.review_hypotheses(
        [hypothesis], "https://fixture.invalid", events,
        audience="professional",
    )
    step_approved = live_review.approve_validation_step(
        hypothesis, 0, hypothesis.steps[0], "https://fixture.invalid", events,
    )

    assert approved == []
    assert hypothesis.human_review["reason_code"] == "review_later"
    assert step_approved is False
    assert [event["action"] for event in events] == ["defer", "stop"]
    capsys.readouterr()


def test_noninteractive_authorization_does_not_approve_chain_or_step(monkeypatch):
    monkeypatch.setattr(live_review.sys, "stdin", _NonInteractiveInput())
    hypothesis = _hypothesis()
    events = []

    approved = live_review.review_hypotheses([hypothesis], "https://fixture.invalid", events)

    assert approved == []
    assert hypothesis.human_review["status"] == "deferred"
    assert hypothesis.to_dict()["outcome"] == "not_validated_by_review"
    assert events[0]["action"] == "defer"
    assert live_review.approve_validation_step(
        hypothesis, 0, hypothesis.steps[0], "https://fixture.invalid", events,
    ) is False
    assert events[-1]["action"] == "defer"


def test_automated_plan_preflight_approves_in_scope_plan_without_input():
    target = "https://fixture.invalid"
    hypothesis = _hypothesis()
    events = []

    def unexpected_input(_prompt):
        raise AssertionError("automated validation must not request input")

    approved = live_review.review_hypotheses(
        [hypothesis], target, events, scope=ScopeContract.for_target(target),
        automated=True, input_fn=unexpected_input,
    )

    assert approved == [hypothesis]
    assert hypothesis.human_review["status"] == "approved_automated"
    assert events[0]["action"] == "auto_approve"
    assert events[0]["reason_code"] == "in_scope_bounded_plan"


def test_automated_plan_preflight_holds_family_outside_limited_scope():
    target = "https://fixture.invalid"
    hypothesis = _hypothesis()
    hypothesis.chain_type = "jwt_forgery_to_admin"
    events = []

    assert live_review.review_hypotheses(
        [hypothesis], target, events, scope=ScopeContract.for_target(target), automated=True,
    ) == []
    assert hypothesis.human_review["status"] == "held_automated"
    assert hypothesis.human_review["reason_code"] == "automated_preflight_failed"
    assert "outside the unattended allowlist" in hypothesis.validation_reason


def test_automated_plan_preflight_holds_when_kill_switch_is_active(tmp_path):
    target = "https://fixture.invalid"
    scope = ScopeContract.for_target(target)
    scope.kill_switch_file = tmp_path / "STOP"
    scope.kill_switch_file.write_text("stop")
    hypothesis = _hypothesis()
    events = []

    approved = live_review.review_hypotheses(
        [hypothesis], target, events, scope=scope, automated=True,
    )

    assert approved == []
    assert hypothesis.human_review["status"] == "held_automated"
    assert hypothesis.validation_reason.startswith("Automatic validation held")
    assert events[0]["action"] == "hold"


def test_automated_plan_preflight_holds_search_candidate_below_tier_a():
    target = "https://fixture.invalid"
    hypothesis = _hypothesis()
    hypothesis.candidate_id = "C-001"
    hypothesis.candidate_review_tier = "B"
    events = []

    approved = live_review.review_hypotheses(
        [hypothesis], target, events, scope=ScopeContract.for_target(target),
        automated=True,
    )

    assert approved == []
    assert hypothesis.human_review["status"] == "held_automated"
    assert "Tier A" in hypothesis.validation_reason


def test_automated_step_gate_does_not_prompt_and_blocks_out_of_scope():
    target = "https://fixture.invalid"
    scope = ScopeContract.for_target(target)
    hypothesis = _hypothesis()
    hypothesis.human_review = {"hypothesis_id": "H-001", "steps": []}
    events = []

    def unexpected_input(_prompt):
        raise AssertionError("automated validation must not request input")

    assert not live_review.approve_validation_step(
        hypothesis, 0, {"method": "GET", "path": "https://elsewhere.invalid/x"},
        target, events, scope=scope, automated=True, input_fn=unexpected_input,
    )
    assert events[-1]["action"] == "blocked_scope"
    assert events[-1]["reason_code"].startswith("automated_step_preflight_failed")


def test_guided_review_explains_claim_and_uses_defer_as_default(capsys):
    hypothesis = Hypothesis(
        chain_type="sqli_auth_bypass_to_idor",
        findings_used=[{"finding_id": "F-1", "primary_class": "authn",
                        "type": "login_route", "value": "https://fixture.invalid/login"}],
        reasoning="A login route was observed.",
        steps=[{"method": "POST", "path": "/login", "expect": {"status": 200}}],
    )
    events = []

    approved = live_review.review_hypotheses(
        [hypothesis], "https://fixture.invalid", events, input_fn=lambda _prompt: "",
    )
    output = capsys.readouterr().out

    assert approved == []
    assert hypothesis.human_review["reason_code"] == "reviewer_deferred"
    assert "WHAT THE TOOL IS CLAIMING" in output
    assert "another user's object" in output
    assert "response code alone does not show that a security weakness exists" in output
    assert "Safe default if unsure" in output


def test_professional_stop_reason_enter_defaults_to_other():
    hypothesis = _hypothesis()
    hypothesis.human_review = {"hypothesis_id": "H-001", "steps": []}
    answers = iter(("s", ""))
    events = []

    approved = live_review.approve_validation_step(
        hypothesis, 0, hypothesis.steps[0], "https://fixture.invalid", events,
        input_fn=lambda _prompt: next(answers), audience="professional",
    )

    assert approved is False
    assert events[0]["action"] == "stop"
    assert events[0]["reason_code"] == "other"


def test_reviewer_cannot_edit_step_to_another_origin(monkeypatch):
    monkeypatch.setattr(live_review.sys, "stdin", _NonInteractiveInput())
    answers = iter((
        "e",
        json.dumps([{"method": "GET", "path": "https://outside.invalid/admin"}]),
        "r",
        "u",
    ))
    hypothesis = _hypothesis()
    events = []
    approved = live_review.review_hypotheses(
        [hypothesis], "https://fixture.invalid", events,
        scope=ScopeContract.for_target("https://fixture.invalid"),
        input_fn=lambda _prompt: next(answers),
        audience="professional",
    )

    assert approved == []
    assert hypothesis.steps[0]["path"] == "/login"
    assert hypothesis.human_review["reason_code"] == "unsupported_by_findings"


def test_step_editor_rejects_cross_origin_url_before_approval(monkeypatch):
    monkeypatch.setattr(live_review.sys, "stdin", _NonInteractiveInput())
    answers = iter((
        "e",
        json.dumps({"method": "GET", "path": "https://outside.invalid/admin"}),
        json.dumps({"method": "GET", "path": "/account"}),
    ))
    hypothesis = _hypothesis()
    hypothesis.human_review = {"hypothesis_id": "H-001", "steps": []}
    events = []

    approved = live_review.approve_validation_step(
        hypothesis, 0, hypothesis.steps[0], "https://fixture.invalid", events,
        scope=ScopeContract.for_target("https://fixture.invalid"),
        input_fn=lambda _prompt: next(answers),
    )

    assert approved is True
    assert hypothesis.steps[0]["path"] == "/account"
    assert events[0]["action"] == "edit"
    assert events[0]["reason_code"] == "reviewer_corrected_step"


def test_burst_review_shows_request_count_and_checks_scope(capsys):
    hypothesis = _hypothesis()
    hypothesis.human_review = {"hypothesis_id": "H-001", "steps": []}
    step = {"action": "concurrent_burst", "method": "POST", "path": "/redeem",
            "concurrency": 4, "min_success": 2,
            "confirm": {"json_equals": {"redeemed": True}}}
    events = []
    assert live_review.approve_validation_step(
        hypothesis, 0, step, "https://fixture.invalid", events,
        scope=ScopeContract.for_target("https://fixture.invalid"),
        input_fn=lambda _prompt: "d",
    ) is False
    output = capsys.readouterr().out
    assert "4 POST requests" in output
    assert "response threshold 2, final-effect threshold 2" in output
    assert "Final-effect assertion" in output

    step["path"] = "https://outside.invalid/redeem"
    assert live_review.approve_validation_step(
        hypothesis, 0, step, "https://fixture.invalid", events,
        scope=ScopeContract.for_target("https://fixture.invalid"),
        input_fn=lambda _prompt: "a",
    ) is False
    assert events[-1]["action"] == "blocked_scope"


def test_burst_step_editor_bounds_and_scope():
    target = "https://fixture.invalid"
    scope = ScopeContract.for_target(target)
    step = {"action": "concurrent_burst", "method": "POST", "path": "/redeem",
            "concurrency": 3, "min_success": 2}
    assert live_review._safe_step(step, target, scope)["concurrency"] == 3
    for change in ({"concurrency": 11}, {"min_success": 4},
                   {"path": "https://outside.invalid/redeem"}):
        with pytest.raises(ValueError):
            live_review._safe_step({**step, **change}, target, scope)


def test_burst_step_editor_accepts_bounded_in_scope_edit():
    hypothesis = _hypothesis()
    hypothesis.human_review = {"hypothesis_id": "H-001", "steps": []}
    step = {"action": "concurrent_burst", "method": "POST", "path": "/redeem",
            "concurrency": 4, "min_success": 2}
    replacement = {**step, "concurrency": 3, "path": "/redeem-again"}
    answers = iter(("e", json.dumps(replacement)))
    events = []

    assert live_review.approve_validation_step(
        hypothesis, 0, step, "https://fixture.invalid", events,
        scope=ScopeContract.for_target("https://fixture.invalid"),
        input_fn=lambda _prompt: next(answers),
    ) is True
    assert step["concurrency"] == 3
    assert step["path"] == "/redeem-again"
    assert events[-1]["action"] == "edit"


def test_burst_review_blocks_invalid_count_before_approval():
    hypothesis = _hypothesis()
    hypothesis.human_review = {"hypothesis_id": "H-001", "steps": []}
    step = {"action": "concurrent_burst", "method": "POST", "path": "/redeem",
            "concurrency": 100, "min_success": 2}
    events = []
    assert live_review.approve_validation_step(
        hypothesis, 0, step, "https://fixture.invalid", events,
        scope=ScopeContract.for_target("https://fixture.invalid"),
        input_fn=lambda _prompt: "a",
    ) is False
    assert events[-1]["action"] == "blocked_invalid"


def test_rejected_hypothesis_stays_in_summary_with_standalone_finding():
    hypothesis = _hypothesis()
    events = []
    answers = iter(("r", "u"))
    approved = live_review.review_hypotheses(
        [hypothesis], "https://fixture.invalid", events,
        input_fn=lambda _prompt: next(answers),
        audience="professional",
    )
    finding = {
        "finding_id": "F-1", "primary_class": "authn", "type": "login_route",
        "source": "test", "value": "/login",
        "what_this_establishes": "A login surface was observed.",
        "what_this_does_not_establish": "No authentication bypass was demonstrated.",
    }

    summary = render_summary(
        1, {}, {}, [hypothesis.to_dict()["outcome"]],
        findings=[finding], hypotheses=[hypothesis], target="https://fixture.invalid",
        human_review_events=events,
        verbose=True,
    )

    assert approved == []
    assert hypothesis.human_review["status"] == "rejected"
    assert "F-1" in summary and "A login surface was observed." in summary
    assert "not_validated_by_review" in summary


def test_review_ledger_contains_join_keys(tmp_path):
    path = tmp_path / "reviews.jsonl"
    live_review.append_review_ledger(
        [{"kind": "hypothesis", "hypothesis_id": "H-001",
          "chain_type": "credential_login", "action": "reject",
          "reason_code": "unsupported_by_findings"}],
        "run-example", "https://fixture.invalid", path,
        reviewer="  reviewer-a  ",
    )

    row = json.loads(path.read_text().strip())
    assert row["run_id"] == "run-example"
    assert row["hypothesis_id"] == "H-001"
    assert row["target_fingerprint"]
    assert row["reviewer"] == "reviewer-a"
    assert path.stat().st_mode & 0o077 == 0


def test_inter_reviewer_agreement_tracks_shared_decisions(tmp_path):
    from benchmarking.live_review import compute_inter_reviewer_agreement

    path = tmp_path / "reviews.jsonl"
    live_review.append_review_ledger(
        [
            {"kind": "hypothesis", "hypothesis_id": "H-001", "action": "approve"},
            {"kind": "hypothesis", "hypothesis_id": "H-002", "action": "reject"},
            {"kind": "hypothesis", "hypothesis_id": "H-003", "action": "approve"},
        ],
        "run-1", "https://fixture.invalid", path, reviewer="alice",
    )
    single = compute_inter_reviewer_agreement(path, run_id="run-1")
    assert single["pairwise_agreement_rate"] is None
    assert single["cohens_kappa"] is None

    live_review.append_review_ledger(
        [
            {"kind": "hypothesis", "hypothesis_id": "H-001", "action": "approve"},
            {"kind": "hypothesis", "hypothesis_id": "H-002", "action": "reject"},
            {"kind": "hypothesis", "hypothesis_id": "H-003", "action": "reject"},
        ],
        "run-1", "https://fixture.invalid", path, reviewer="bob",
    )
    agreement = compute_inter_reviewer_agreement(path, run_id="run-1")
    assert agreement["reviewers"] == ["alice", "bob"]
    assert agreement["shared_items"] == 3
    assert agreement["pairwise_comparisons"] == 3
    assert agreement["pairwise_agreements"] == 2
    assert agreement["pairwise_agreement_rate"] == round(2 / 3, 4)
    assert agreement["cohens_kappa"] == 0.4


def test_inter_reviewer_agreement_undefined_kappa_when_constant(tmp_path):
    from benchmarking.live_review import compute_inter_reviewer_agreement

    path = tmp_path / "reviews.jsonl"
    for reviewer in ("alice", "bob"):
        live_review.append_review_ledger(
            [{"kind": "hypothesis", "hypothesis_id": "H-001", "action": "approve"}],
            "run-2", "https://fixture.invalid", path, reviewer=reviewer,
        )
    agreement = compute_inter_reviewer_agreement(path, run_id="run-2")
    assert agreement["pairwise_agreement_rate"] == 1.0
    assert agreement["cohens_kappa"] is None
