import json
import pytest

from web_chain_cli.chain_graph import (
    build_graph, normalize_exports, propose_chains, rank_candidate_chains,
)
from web_chain_cli.chain_cli import main as chain_cli_main


def test_build_graph_preserves_observed_findings_and_marks_links_as_candidates():
    nuclei = (
        '{"template-id":"secret-exposure","matched-at":"https://app.test/config",'
        '"info":{"name":"API token exposure","severity":"high","tags":["exposure","token"]}}\n'
        '{"template-id":"login","matched-at":"https://app.test/login",'
        '"info":{"name":"login endpoint","severity":"medium","tags":["auth"]}}\n'
    ).encode()
    graph = build_graph(normalize_exports([("nuclei", nuclei)]))
    assert len(graph["nodes"]) == 2
    assert graph["nodes"][0]["evidence_class"] == "observed"
    assert any(edge["type"] == "candidate_credential_handoff"
               and edge["relationship"] == "hypothesis" for edge in graph["edges"])
    assert all(edge["relationship"] != "enables" for edge in graph["edges"])


def test_candidate_chain_is_explicitly_unverified():
    findings = [
        {"finding_id":"F-001","primary_class":"exposure","asset":{"url":"https://a/x","host":"a","path":"/x"},"parameters":[]},
        {"finding_id":"F-002","primary_class":"authn","asset":{"url":"https://a/login","host":"a","path":"/login"},"parameters":[]},
        {"finding_id":"F-003","primary_class":"authz","asset":{"url":"https://a/admin","host":"a","path":"/admin"},"parameters":[]},
    ]
    graph = {"nodes": findings, "edges": [
        {"from":"F-001","to":"F-002","type":"candidate_credential_handoff","relationship":"hypothesis","evidence_class":"hypothesis","verification_required":True},
        {"from":"F-002","to":"F-003","type":"candidate_precondition","relationship":"hypothesis","evidence_class":"hypothesis","verification_required":True},
    ]}
    result = propose_chains(graph)
    assert result["schema_version"] == 1
    assert result["chains"][0]["status"] == "candidate"
    assert len(result["chains"][0]["verification_required"]) == 2


def test_propose_chains_rejects_unsupported_objective():
    import pytest

    with pytest.raises(ValueError, match="Unsupported planning objective"):
        propose_chains({"nodes": [], "edges": []}, objective="admin-acess")


def test_reviewed_capability_precondition_match_adds_selective_edge():
    findings = [
        {"finding_id": "F-001", "primary_class": "exposure",
         "asset": {"url": "https://a/bundle.js", "host": "a", "path": "/bundle.js"},
         "parameters": [], "capabilities": [{"object_type": "token", "identity": "user", "name": "jwt"}]},
        {"finding_id": "F-002", "primary_class": "authn",
         "asset": {"url": "https://a/login", "host": "a", "path": "/login"},
         "parameters": [], "preconditions": [{"object_type": "token", "identity": "user", "name": "jwt"}]},
    ]
    graph = build_graph(findings)
    edge = next(edge for edge in graph["edges"] if edge["type"] == "capability_transfer")
    assert edge["relationship"] == "hypothesis"
    assert edge["basis"]["matches"] == [["token", "user", "jwt"]]
    assert edge["verification_required"] is True


def test_shared_host_only_pair_has_no_capability_transfer():
    findings = [
        {"finding_id": "F-001", "primary_class": "authz",
         "asset": {"url": "https://a/one", "host": "a", "path": "/one"},
         "parameters": []},
        {"finding_id": "F-002", "primary_class": "authz",
         "asset": {"url": "https://a/two", "host": "a", "path": "/two"},
         "parameters": []},
    ]
    graph = build_graph(findings)
    assert not any(edge["type"] == "capability_transfer" for edge in graph["edges"])


def test_capability_transfer_does_not_cross_hosts():
    producer = {
        "finding_id": "F-001", "primary_class": "configuration",
        "asset": {"url": "https://a.test/config", "host": "a.test", "path": "/config"},
        "parameters": [],
        "capabilities": [{"object_type": "session", "identity": "user", "name": "token"}],
    }
    consumer = {
        "finding_id": "F-002", "primary_class": "authz",
        "asset": {"url": "https://b.test/admin", "host": "b.test", "path": "/admin"},
        "parameters": [],
        "preconditions": [{"object_type": "session", "identity": "user", "name": "token"}],
    }
    graph = build_graph([producer, consumer])
    assert graph["edges"] == []
    assert propose_chains(graph)["chains"] == []


@pytest.mark.parametrize("rule", [
    ("configuration", "authz", "enables", None, False),
    ("unknown", "authz", "candidate_precondition", None, False),
    ("configuration", "authz", "candidate_precondition", "bad label", False),
    ("configuration", "authz", "candidate_precondition", None, "no"),
])
def test_progression_rules_reject_non_candidate_or_malformed_edges(rule):
    with pytest.raises(ValueError, match="progression"):
        build_graph([], progression_rules=[rule])


def test_custom_library_rule_stays_a_candidate_relationship():
    findings = [
        {"finding_id": "F-001", "primary_class": "configuration",
         "asset": {"url": "https://a.test/config", "host": "a.test", "path": "/config"},
         "parameters": []},
        {"finding_id": "F-002", "primary_class": "authz",
         "asset": {"url": "https://a.test/admin", "host": "a.test", "path": "/admin"},
         "parameters": []},
    ]
    graph = build_graph(findings, progression_rules=[
        ("configuration", "authz", "candidate_review_link", "config_to_authz", False),
    ])
    assert len(graph["edges"]) == 1
    assert graph["edges"][0]["type"] == "candidate_review_link"
    assert graph["edges"][0]["relationship"] == "hypothesis"
    assert graph["edges"][0]["verification_required"] is True


def test_offline_cli_uses_supplied_rules_and_capability_goal(tmp_path):
    scanner = tmp_path / "scanner.jsonl"
    scanner.write_text("\n".join([
        json.dumps({"template-id": "configuration", "matched-at": "https://a.test/config",
                    "info": {"name": "Configuration", "tags": ["configuration"]}}),
        json.dumps({"template-id": "authorization", "matched-at": "https://a.test/admin",
                    "info": {"name": "Authorization", "tags": ["authz"]}}),
    ]) + "\n")
    rules = tmp_path / "rules.json"
    rules.write_text(json.dumps([
        ["configuration", "authz", "candidate_review_link", "config_to_authz", False],
    ]))
    graph_path = tmp_path / "graph.json"
    assert chain_cli_main(["build", "--nuclei-report", str(scanner),
                           "--progression-rules", str(rules), "-o", str(graph_path)]) == 0
    graph = json.loads(graph_path.read_text())
    assert [(edge["type"], edge["relationship"]) for edge in graph["edges"]] == [
        ("candidate_review_link", "hypothesis")
    ]
    graph["nodes"][1]["capabilities"] = [
        {"object_type": "admin_access", "identity": "actor", "name": "approved"}
    ]
    graph_path.write_text(json.dumps(graph))
    goal_path = tmp_path / "goal.json"
    goal_path.write_text(json.dumps(graph["nodes"][1]["capabilities"][0]))
    weights_path = tmp_path / "weights.json"
    weights_path.write_text(json.dumps({"candidate_review_link": 0.42}))
    result_path = tmp_path / "chains.json"
    assert chain_cli_main(["propose", "--graph", str(graph_path),
                           "--goal-capability", str(goal_path),
                           "--edge-weights", str(weights_path), "--limit", "1",
                           "-o", str(result_path)]) == 0
    result = json.loads(result_path.read_text())
    assert result["goal_mode"] == "capability"
    assert result["chains"][0]["path"] == ["F-001", "F-002"]
    assert result["chains"][0]["status"] == "candidate"
    assert result["chains"][0]["ranking_score"] == 0.42
    assert result["ranking"]["pruned_by_limit"] == 0


def test_path_ranking_prefers_stronger_generic_evidence_and_limits_output():
    candidates = [
        {"path": ["weak-a", "weak-b"], "edges": [
            {"from": "weak-a", "to": "weak-b", "type": "candidate_precondition",
             "relationship": "hypothesis", "verification_required": True},
        ]},
        {"path": ["strong-a", "strong-b"], "edges": [
            {"from": "strong-a", "to": "strong-b", "type": "capability_transfer",
             "relationship": "hypothesis",
             "basis": {"matches": [["session", "actor", "token"]]},
             "verification_required": True},
        ]},
        {"path": ["middle-a", "middle-b"], "edges": [
            {"from": "middle-a", "to": "middle-b", "type": "shares_parameter",
             "relationship": "co_occurs", "verification_required": False},
        ]},
    ]
    ranked, diagnostics = rank_candidate_chains(candidates, limit=2)
    assert [item["path"] for item in ranked] == [
        ["strong-a", "strong-b"], ["middle-a", "middle-b"],
    ]
    assert ranked[0]["ranking_score"] > ranked[1]["ranking_score"]
    assert "exact annotated capability tuple match" in ranked[0]["ranking_rationale"][0]["reason"]
    assert ranked[0]["ranking_rationale"][0]["verification_required"] is True
    assert diagnostics["pruned_by_limit"] == 1
    custom, _ = rank_candidate_chains(
        candidates, edge_weights={"candidate_precondition": 1.0}, limit=1,
    )
    assert custom[0]["path"] == ["weak-a", "weak-b"]


def test_three_step_capability_path_keeps_hypothesis_edges():
    findings = [
        {"finding_id": "F-001", "primary_class": "exposure",
         "asset": {"url": "https://a/bundle.js", "host": "a", "path": "/bundle.js"},
         "parameters": [], "capabilities": [{"object_type": "token", "identity": "user", "name": "jwt"}]},
        {"finding_id": "F-002", "primary_class": "authn",
         "asset": {"url": "https://a/login", "host": "a", "path": "/login"},
         "parameters": [],
         "preconditions": [{"object_type": "token", "identity": "user", "name": "jwt"}],
         "capabilities": [{"object_type": "session", "identity": "user"}]},
        {"finding_id": "F-003", "primary_class": "authz",
         "asset": {"url": "https://a/admin", "host": "a", "path": "/admin"},
         "parameters": [], "preconditions": [{"object_type": "session", "identity": "user"}]},
    ]
    result = propose_chains(build_graph(findings))
    chain = next(chain for chain in result["chains"] if chain["path"] == ["F-001", "F-002", "F-003"])
    assert [edge["type"] for edge in chain["edges"]] == ["capability_transfer", "capability_transfer"]
    assert all(edge["relationship"] == "hypothesis" and edge["verification_required"] for edge in chain["edges"])


def test_structural_edges_are_traversable_in_both_input_orders():
    def exports(order):
        rows = []
        for name, tags, url in order:
            rows.append(json.dumps({"template-id": name, "matched-at": url,
                                    "info": {"name": name, "severity": "high", "tags": tags}}))
        return ("nuclei", ("\n".join(rows) + "\n").encode())
    first = [("secret", ["token", "exposure"], "https://a/token"),
             ("login", ["auth"], "https://a/login"),
             ("authorization bypass", ["authz"], "https://a/admin")]
    for order in (first, list(reversed(first))):
        graph = build_graph(normalize_exports([exports(order)]))
        result = propose_chains(graph)
        assert result["diagnostics"]["starts"] >= 1
        assert result["diagnostics"]["goals"] >= 1
        assert all(chain["status"] == "candidate" for chain in result["chains"])


def test_build_graph_to_propose_chains_end_to_end():
    rows = [
        {"template-id": "token-exposure", "matched-at": "https://a/token",
         "info": {"name": "Token exposure", "severity": "high", "tags": ["exposure", "token"]}},
        {"template-id": "session-weakness", "matched-at": "https://a/session",
         "info": {"name": "Session weakness", "severity": "high", "tags": ["session"]}},
        {"template-id": "admin-authz", "matched-at": "https://a/admin",
         "info": {"name": "Authorization bypass", "severity": "high", "tags": ["authz"]}},
    ]
    raw = ("\n".join(json.dumps(row) for row in rows) + "\n").encode()
    graph = build_graph(normalize_exports([("nuclei", raw)]))
    result = propose_chains(graph)
    assert len(result["chains"]) > 0
    assert all(chain["status"] == "candidate" for chain in result["chains"])


def test_structured_misconfig_tag_wins_over_authorization_text():
    item = {"type": "access_control", "detail": "authorization header missing",
            "tags": ["misconfig", "headers"]}
    from web_chain_cli.chain_graph import _primary_class
    assert _primary_class(item) == "configuration"


def test_graph_accepts_structured_live_detail_metadata():
    from web_chain_cli.chain_graph import _params

    findings = [{
        "finding_id": "F-001", "primary_class": "configuration",
        "asset": {"url": "https://a/form", "host": "a", "path": "/form"},
        "parameters": [],
        "detail": {"input_names": ["code"], "body_fields": ["formula"]},
    }]
    assert _params("https://a/form", findings[0]["detail"]) == ["code", "formula"]


def test_configuration_tag_wins_over_login_route_text():
    from web_chain_cli.chain_graph import _primary_class
    assert _primary_class({"type": "access_control", "detail": "login route observation",
                           "tags": ["configuration"]}) == "configuration"


def test_discovered_url_is_not_classified_as_sensitive_exposure():
    from web_chain_cli.chain_graph import _primary_class
    assert _primary_class({"type": "hidden_endpoint", "detail": "status=200"}) == "configuration"


def test_denied_ffuf_route_preserves_authorization_boundary_signal():
    nuclei = json.dumps({"template-id": "login", "matched-at": "https://a/login",
                         "info": {"name": "Authentication finding", "tags": ["authn"]}}) + "\n"
    ffuf = json.dumps({"results": [{"url": "https://a/admin", "status": 403,
                                    "length": 0}]})
    graph = build_graph(normalize_exports([("nuclei", nuclei), ("ffuf", ffuf)]))
    assert graph["nodes"][1]["primary_class"] == "authz"
    assert graph["nodes"][1]["what_this_does_not_establish"]


def test_authentication_to_authorization_candidate_edge():
    findings = [
        {"finding_id": "F-001", "primary_class": "authn", "asset": {"url": "https://a/login", "host": "a", "path": "/login"}, "parameters": []},
        {"finding_id": "F-002", "primary_class": "authz", "asset": {"url": "https://a/admin", "host": "a", "path": "/admin"}, "parameters": []},
    ]
    graph = build_graph(findings)
    assert [(e["from"], e["to"], e["type"]) for e in graph["edges"]] == [("F-001", "F-002", "candidate_precondition")]


def test_injection_can_start_a_candidate_path():
    findings = [
        {"finding_id": "F-001", "primary_class": "injection", "asset": {"url": "https://a/search", "host": "a", "path": "/search"}, "parameters": []},
        {"finding_id": "F-002", "primary_class": "authz", "asset": {"url": "https://a/admin", "host": "a", "path": "/admin"}, "parameters": []},
    ]
    result = propose_chains(build_graph(findings))
    assert len(result["chains"]) == 1
    assert result["chains"][0]["edges"][0]["basis"]["progression"] == "injection_to_authz"


def test_candidate_path_stops_at_first_impact_goal():
    findings = [
        {"finding_id": "F-001", "primary_class": "authn", "asset": {"url": "https://a/login", "host": "a", "path": "/login"}, "parameters": []},
        {"finding_id": "F-002", "primary_class": "authz", "asset": {"url": "https://a/admin", "host": "a", "path": "/admin"}, "parameters": []},
        {"finding_id": "F-003", "primary_class": "configuration", "asset": {"url": "https://a/admin", "host": "a", "path": "/admin"}, "parameters": []},
    ]
    result = propose_chains(build_graph(findings))
    assert result["chains"]
    assert all(chain["path"] == ["F-001", "F-002"] for chain in result["chains"])


def test_client_policy_links_to_session_without_linking_generic_configuration():
    findings = [
        {"finding_id": "F-001", "primary_class": "client_policy", "asset": {"url": "https://a/api", "host": "a", "path": "/api"}, "parameters": []},
        {"finding_id": "F-002", "primary_class": "session", "asset": {"url": "https://a/session", "host": "a", "path": "/session"}, "parameters": []},
        {"finding_id": "F-003", "primary_class": "configuration", "asset": {"url": "https://a/headers", "host": "a", "path": "/headers"}, "parameters": []},
    ]
    graph = build_graph(findings)
    assert [(e["from"], e["to"], e["type"]) for e in graph["edges"]] == [
        ("F-001", "F-002", "candidate_precondition")
    ]
    assert graph["edges"][0]["basis"]["progression"] == "client_policy_to_session"
    result = propose_chains(graph)
    assert len(result["chains"]) == 1
    assert result["chains"][0]["path"] == ["F-001", "F-002"]


def test_capability_transfer_generalizes_start_classes_beyond_defaults():
    findings = [
        {
            "finding_id": "F-001",
            "primary_class": "configuration",
            "asset": {"url": "https://a/cfg", "host": "a", "path": "/cfg"},
            "parameters": [],
            "capabilities": [{"object_type": "token", "identity": "user", "name": "api"}],
        },
        {
            "finding_id": "F-002",
            "primary_class": "authz",
            "asset": {"url": "https://a/admin", "host": "a", "path": "/admin"},
            "parameters": [],
            "preconditions": [{"object_type": "token", "identity": "user", "name": "api"}],
        },
    ]
    graph = build_graph(findings)
    result = propose_chains(graph)
    assert len(result["chains"]) == 1
    assert result["chains"][0]["path"] == ["F-001", "F-002"]
    assert result["chains"][0]["edges"][0]["type"] == "capability_transfer"
