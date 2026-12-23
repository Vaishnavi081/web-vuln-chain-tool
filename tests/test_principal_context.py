from dataclasses import asdict
import json

from evidence.principal_context import reconstruct_principal_context


def _login_entry(token, subject, status=200):
    return {
        "response": {
            "status": status,
            "content": {
                "mimeType": "application/json",
                "text": json.dumps({"session": {
                    "credentials": {"token": token},
                    "subject": {"key": subject},
                }}),
            },
        },
    }


def _authorized_request_entry(token, scheme="Session"):
    return {"request": {"headers": [
        {"name": "Authorization", "value": f"{scheme} {token}"},
    ]}}


def _finding_ids(entries):
    return {
        index: {"finding_id": f"HAR-{index:04d}"}
        for index in range(len(entries))
    }


def test_explicit_successful_session_response_binds_later_request_without_leaking_values():
    token = "session-secret-123456789"
    subject = "member-private-42"
    entries = [_login_entry(token, subject), _authorized_request_entry(token)]

    result = reconstruct_principal_context(entries, _finding_ids(entries))

    assert result.observation_contexts[0][0] == "HAR-0001"
    principal_ref, session_ref = result.observation_contexts[0][1:]
    (evidence,) = result.evidence
    assert evidence.principal_ref == principal_ref
    assert evidence.session_ref == session_ref
    assert evidence.authentication_response_finding_ids == ("HAR-0000",)
    assert evidence.authentication_response_statuses == (("HAR-0000", 200),)
    assert evidence.subject_locations == ("/session/subject/key",)
    assert evidence.session_token_locations == ("/session/credentials/token",)
    assert evidence.authenticated_request_finding_ids == ("HAR-0001",)
    serialized = json.dumps(asdict(result), sort_keys=True)
    assert token not in serialized
    assert subject not in serialized


def test_successful_session_identity_is_reported_even_before_a_request_uses_it():
    token = "session-issued-123456789"
    subject = "share-recipient-42"
    entries = [_login_entry(token, subject)]

    result = reconstruct_principal_context(entries, _finding_ids(entries))

    assert result.observation_contexts == ()
    (evidence,) = result.evidence
    assert evidence.authentication_response_finding_ids == ("HAR-0000",)
    assert evidence.authenticated_request_finding_ids == ()
    serialized = json.dumps(asdict(result), sort_keys=True)
    assert token not in serialized
    assert subject not in serialized


def test_distinct_tokens_for_one_subject_remain_one_principal():
    entries = [
        _login_entry("session-first-123456", "member-same-42"),
        _login_entry("session-second-987654", "member-same-42"),
        _authorized_request_entry("session-first-123456"),
        _authorized_request_entry("session-second-987654"),
    ]

    result = reconstruct_principal_context(entries, _finding_ids(entries))

    contexts = {finding_id: (principal_ref, session_ref)
                for finding_id, principal_ref, session_ref in result.observation_contexts}
    assert contexts["HAR-0002"][0] == contexts["HAR-0003"][0]
    assert contexts["HAR-0002"][1] != contexts["HAR-0003"][1]
    assert result.diagnostics["principal_context_observation_count"] == 2


def test_reused_session_token_with_conflicting_subjects_is_left_unresolved():
    token = "session-collision-123456"
    entries = [
        _login_entry(token, "member-one-42"),
        _login_entry(token, "member-two-84"),
        _authorized_request_entry(token),
    ]

    result = reconstruct_principal_context(entries, _finding_ids(entries))

    assert result.observation_contexts == ()
    assert result.evidence == ()
    assert result.diagnostics["ambiguous_session_binding_count"] == 1


def test_failed_login_and_cookie_difference_do_not_establish_principals():
    entries = [
        _login_entry("session-failed-123456", "member-unverified-42", status=401),
        {"request": {"headers": [
            {"name": "Cookie", "value": "session=one"},
        ]}},
        {"request": {"headers": [
            {"name": "Cookie", "value": "session=two"},
        ]}},
    ]

    result = reconstruct_principal_context(entries, _finding_ids(entries))

    assert result.observation_contexts == ()
    assert result.evidence == ()
    assert result.diagnostics["cookie_context_unresolved_request_count"] == 2


def test_incomplete_or_ambiguous_session_payloads_do_not_bind_requests():
    incomplete = {
        "response": {
            "status": 200,
            "content": {"mimeType": "application/json", "text": json.dumps({
                "session": {"credentials": {"token": "session-incomplete-123456"}},
            })},
        },
    }
    ambiguous = {
        "response": {
            "status": 200,
            "content": {"mimeType": "application/json", "text": json.dumps({
                "session": {
                    "credentials": {"token": "session-ambiguous-123456"},
                    "subject": {"key": "member-one-42"},
                    "user": {"id": "member-two-84"},
                },
            })},
        },
    }
    entries = [
        incomplete,
        ambiguous,
        _authorized_request_entry("session-incomplete-123456"),
        _authorized_request_entry("session-ambiguous-123456"),
    ]

    result = reconstruct_principal_context(entries, _finding_ids(entries))

    assert result.observation_contexts == ()
    assert result.evidence == ()
    assert result.diagnostics["incomplete_authentication_response_context_count"] == 1
    assert result.diagnostics["ambiguous_authentication_response_count"] == 1
