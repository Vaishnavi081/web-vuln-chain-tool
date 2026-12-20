from web_chain_cli.dependency_review import redact, consistency, attach_case


def test_scrub():
    assert redact("a@example.com 192.0.2.1 https://example.org/ token=SECRET") == " ".join(["[redacted]"]*4)


def test_inconsistent_abstention():
    reply = dict(decision="abstain",relationship="joint")
    report = dict(review=reply,context=dict(F1="A",F2="B",E1="Event"))
    attach_case(report,b"test",None)
    assert report["reasoning_status"] == "inconsistent_decision"
    assert not report["review_case"]["hypotheses"]
    assert consistency(dict(decision="flag",relationship="insufficient")) == "inconsistent_decision"
    assert consistency(dict(decision="flag",relationship="joint")) == "requires_human_review"
