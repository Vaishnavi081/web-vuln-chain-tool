import json

import pytest

from reasoning import llm_client
from web_chain_cli.dependency_review import review


@pytest.mark.parametrize("change", [{}, {"joint_assessment": "F1 and E1"}, {"e1_alone_limits": ""},
                                    {"policy_permission": ""}, {"event_observed": ""},
                                    {"attributed_cause": ""}, {"scale_assessment": ""}])
def test_joint_review_contract(monkeypatch, change):
    records = dict(F1="Record one.", F2="Record two.", E1="Event observed.")
    reply = dict(attributed_cause="Unknown.", scale_assessment="Unverified.",
                 policy_permission="No policy specified.", event_observed="Event observed.",
                 decision="abstain", e1_quote="Event observed.", relation_to_f1="Unknown.",
                 relation_to_f2="Unknown.", dependency_explanation="Attribution missing.",
                 joint_assessment="F1 and F2 record findings. E1 gives no attribution.",
                 e1_alone_limits="The event lacks an identity.")
    reply.update(change)
    def respond(prompt, tokens, system, *args, **kwargs):
        for phrase in ("delivery method", "deployment", "rollout", "swagger", "juice shop", "webdecode"):
            assert phrase not in system.lower()
        assert "jointly contributing" in system
        assert "Abstain for mere timing" in system
        return json.dumps(reply)

    monkeypatch.setattr(llm_client, "_call_groq", respond)
    if change:
        with pytest.raises(ValueError):
            review(records, "event record")
    else:
        assert review(records, "event record")["review"] == reply
