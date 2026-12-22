import io
import json
import sys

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
        chain_type="credential_login",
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
    )

    row = json.loads(path.read_text().strip())
    assert row["run_id"] == "run-example"
    assert row["hypothesis_id"] == "H-001"
    assert row["target_fingerprint"]
    assert path.stat().st_mode & 0o077 == 0
