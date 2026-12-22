"""Build an evidence-labelled graph from saved scanner exports.

This module deliberately treats scanner overlap as a candidate relationship.
It never upgrades a structural edge to ``enables`` and never sends scanner
content to an LLM.
"""
from __future__ import annotations

from collections import defaultdict
import re
from urllib.parse import parse_qsl, urlsplit

from normalize import normalizer
from normalize.interpretation import classify_primary, interpret_finding


CHAIN_CLASSES = {"exposure", "authn", "authz", "session", "injection", "data_flow", "configuration", "availability", "client_policy"}


def _host(value):
    try:
        return urlsplit(value).netloc.lower()
    except ValueError:
        return ""


def _path(value):
    try:
        return urlsplit(value).path or "/"
    except ValueError:
        return ""


def _params(value, detail=""):
    names = {key for key, _ in parse_qsl(urlsplit(value).query, keep_blank_values=True)}
    if isinstance(detail, dict):
        for key in ("input_names", "body_fields", "parameter_names"):
            values = detail.get(key) or []
            if isinstance(values, str):
                values = [values]
            names.update(str(item) for item in values)
        detail = str(detail)
    if str(detail).startswith("param="):
        names.add(str(detail).split("=", 1)[1])
    return sorted(names)


def _primary_class(item):
    return classify_primary(item)


def _secret_bearing(item):
    text = f"{item.get('type', '')} {item.get('detail', '')}".lower()
    return item.get("type") == "token_leak" or any(
        re.search(rf"\b{word}\b", text)
        for word in ("secret", "token", "credential", "password", "api-key", "jwt")
    )


def _capability_key(value):
    """Return a comparable object/identity key for reviewed annotations."""
    if not isinstance(value, dict):
        return None
    object_type = str(value.get("object_type", "")).strip().lower()
    identity = str(value.get("identity", "")).strip().lower()
    name = str(value.get("name", "")).strip().lower()
    if not object_type:
        return None
    return object_type, identity, name


def _capability_matches(producer, consumer):
    produced = {_capability_key(item) for item in producer.get("capabilities", [])}
    required = {_capability_key(item) for item in consumer.get("preconditions", [])}
    produced.discard(None)
    required.discard(None)
    return sorted(produced & required)


def normalize_exports(exports):
    """Return stable finding records from ``[(tool, raw_bytes), ...]``."""
    records = []
    for tool, raw in exports:
        text = raw.decode("utf-8-sig") if isinstance(raw, bytes) else str(raw)
        if tool in {"nuclei", "katana"}:
            rows = [__import__("json").loads(line) for line in text.splitlines() if line.strip()]
        else:
            data = __import__("json").loads(text)
            if tool == "ffuf":
                rows = [data]
            else:
                rows = [data]
        if tool == "nuclei": items = normalizer.nuclei_records(rows)
        elif tool == "katana": items = normalizer.katana_records(rows)
        elif tool == "ffuf": items = normalizer.ffuf_records(rows[0])
        elif tool == "arjun": items = normalizer.arjun_records(rows[0])
        else: raise ValueError(f"Unsupported scanner export: {tool}")
        for index, item in enumerate(items, 1):
            if item.get("spa_fallback") or item.get("type") == "spa_fallback_group":
                continue
            value = item.get("value", "")
            record = {
                "finding_id": f"F-{len(records)+1:03d}", "source_tool": tool,
                "source_rule": item.get("rule", ""), "matcher": item.get("matcher", ""),
                "tags": item.get("tags", []),
                "primary_class": _primary_class(item), "asset": {"url": value, "host": _host(value), "path": _path(value)},
                "parameters": _params(value, item.get("detail", "")), "severity": item.get("severity", "info"),
                "detail": item.get("detail", ""), "response_context": item.get("response_context", {}),
                "evidence_class": "observed", "source_index": index,
            }
            record.update(interpret_finding(item, finding_id=record["finding_id"]))
            records.append(record)
    return records


DEFAULT_START_CLASSES = frozenset({"exposure", "injection", "authn", "session", "client_policy"})

# Declarative host-scoped class progression rules:
# (source_class, target_class, edge_type, progression_label, require_secret_bearing)
CLASS_PROGRESSION_RULES = (
    ("exposure", "authn", "candidate_credential_handoff", None, True),
    ("session", "authz", "candidate_precondition", None, False),
    ("authn", "authz", "candidate_precondition", "authn_to_authz", False),
    ("injection", "authn", "candidate_precondition", "injection_to_authn", False),
    ("injection", "authz", "candidate_precondition", "injection_to_authz", False),
    ("client_policy", "authn", "candidate_precondition", "client_policy_to_authn", False),
    ("client_policy", "session", "candidate_precondition", "client_policy_to_session", False),
    ("client_policy", "authz", "candidate_precondition", "client_policy_to_authz", False),
)

# Relative ranking priors are configurable through the offline CLI. They are
# ordering hints, not calibrated probabilities or evidence grades.
DEFAULT_EDGE_RANKING_WEIGHTS = {
    "capability_transfer": 0.95,
    "shares_parameter": 0.75,
    "shares_asset": 0.60,
    "candidate_credential_handoff": 0.45,
    "candidate_precondition": 0.35,
    "default": 0.20,
}


def _checked_progression_rules(rules):
    """Keep caller-supplied class links within the graph's candidate vocabulary."""
    if not isinstance(rules, (list, tuple)) or len(rules) > 32:
        raise ValueError("progression_rules must be a bounded list of rules")
    checked = []
    for rule in rules:
        if not isinstance(rule, (list, tuple)) or len(rule) != 5:
            raise ValueError("each progression rule needs five fields")
        source_class, target_class, edge_type, progression, need_secret = rule
        if (not isinstance(source_class, str) or not isinstance(target_class, str)
                or source_class not in CHAIN_CLASSES or target_class not in CHAIN_CLASSES):
            raise ValueError("progression rule uses an unsupported finding class")
        if (not isinstance(edge_type, str)
                or re.fullmatch(r"candidate_[a-z][a-z0-9_]{0,63}", edge_type) is None):
            raise ValueError("progression rule must remain a candidate edge")
        if progression is not None and (
                not isinstance(progression, str)
                or re.fullmatch(r"[a-z][a-z0-9_]{0,63}", progression) is None):
            raise ValueError("progression label must be a bounded identifier or null")
        if type(need_secret) is not bool:
            raise ValueError("progression rule secret requirement must be boolean")
        checked.append(tuple(rule))
    return tuple(checked)


def _candidate_pairs(findings, progression_rules):
    """Index observable relationships before constructing graph edges."""
    by_url = defaultdict(list)
    by_host = defaultdict(list)
    for index, finding in enumerate(findings):
        asset = finding["asset"]
        if asset["url"]:
            by_url[asset["url"]].append(index)
        if asset["host"]:
            by_host[asset["host"]].append(index)

    pairs = set()

    def add_pairs(left, right=None):
        if right is None:
            for offset, first in enumerate(left):
                for second in left[offset + 1:]:
                    pairs.add((min(first, second), max(first, second)))
        else:
            for first in left:
                for second in right:
                    if first != second:
                        pairs.add((min(first, second), max(first, second)))

    for indexes in by_url.values():
        add_pairs(indexes)
    for indexes in by_host.values():
        by_parameter = defaultdict(list)
        by_produced = defaultdict(list)
        by_required = defaultdict(list)
        by_class = defaultdict(list)
        for index in indexes:
            finding = findings[index]
            by_class[finding["primary_class"]].append(index)
            for parameter in set(finding["parameters"]):
                by_parameter[parameter].append(index)
            for capability in finding.get("capabilities", []):
                key = _capability_key(capability)
                if key is not None:
                    by_produced[key].append(index)
            for precondition in finding.get("preconditions", []):
                key = _capability_key(precondition)
                if key is not None:
                    by_required[key].append(index)
        for related in by_parameter.values():
            add_pairs(related)
        for key in by_produced.keys() & by_required.keys():
            add_pairs(by_produced[key], by_required[key])
        for source_class, target_class, *_ in progression_rules:
            if source_class == target_class:
                add_pairs(by_class[source_class])
            else:
                add_pairs(by_class[source_class], by_class[target_class])
    return sorted(pairs)


def build_graph(findings, progression_rules=CLASS_PROGRESSION_RULES):
    progression_rules = _checked_progression_rules(progression_rules)
    nodes = {item["finding_id"]: item for item in findings}
    edges = []
    for left_index, right_index in _candidate_pairs(findings, progression_rules):
        left, right = findings[left_index], findings[right_index]
        same_host = bool(left["asset"]["host"] and
                         left["asset"]["host"] == right["asset"]["host"])
        transfers = _capability_matches(left, right) if same_host else []
        if transfers:
            edges.append(_edge(left, right, "capability_transfer", "hypothesis",
                               {"matches": [list(item) for item in transfers],
                                "annotation_status": "human_review_required"}))
        common = sorted(set(left["parameters"]) & set(right["parameters"]))
        if same_host and common:
            edges.append(_edge(left, right, "shares_parameter", "co_occurs", {"parameters": common}))
        if left["asset"]["url"] and left["asset"]["url"] == right["asset"]["url"]:
            edges.append(_edge(left, right, "shares_asset", "co_occurs", {"url": left["asset"]["url"]}))
        if same_host:
            for src_cls, tgt_cls, edge_type, progression, need_secret in progression_rules:
                if left["primary_class"] == src_cls and right["primary_class"] == tgt_cls:
                    source, target = left, right
                elif right["primary_class"] == src_cls and left["primary_class"] == tgt_cls:
                    source, target = right, left
                else:
                    continue
                if transfers and source is left and target is right:
                    continue
                if need_secret and not (_secret_bearing(source) or _secret_bearing(target)):
                    continue
                basis = {"shared_host": source["asset"]["host"]}
                if progression:
                    basis["progression"] = progression
                edges.append(_edge(source, target, edge_type, "hypothesis", basis))
    edges = _dedupe(edges)
    return {"schema_version": 1, "status": "normalized", "nodes": list(nodes.values()),
            "edges": edges,
            "diagnostics": {"edge_types": {kind: sum(edge["type"] == kind for edge in edges)
                                            for kind in sorted({edge["type"] for edge in edges})},
                            "finding_classes": {kind: sum(node["primary_class"] == kind for node in nodes.values())
                                                 for kind in sorted({node["primary_class"] for node in nodes.values()})}},
            "claims": "Structural edges are co_occurrence or hypotheses. None are enables."}


def _edge(source, target, edge_type, label, basis):
    return {"from": source["finding_id"], "to": target["finding_id"], "type": edge_type,
            "relationship": label, "evidence_class": "observed" if label == "co_occurs" else "hypothesis",
            "confidence": 0.5 if label == "hypothesis" else 1.0, "basis": basis,
            "verification_required": label == "hypothesis"}


def _dedupe(edges):
    seen = set(); result = []
    for edge in edges:
        key = (edge["from"], edge["to"], edge["type"])
        if key not in seen: seen.add(key); result.append(edge)
    return result


def rank_candidate_chains(chains, *, edge_weights=None, limit=None):
    """Rank candidate paths by their weakest supported hop.

    The score is a configurable ranking prior. It is not a probability and
    does not make hypothesis edges verified.
    """
    weights = dict(DEFAULT_EDGE_RANKING_WEIGHTS)
    if edge_weights is not None:
        if not isinstance(edge_weights, dict):
            raise ValueError("edge_weights must be a JSON object")
        for edge_type, value in edge_weights.items():
            if not isinstance(edge_type, str) or not edge_type.strip():
                raise ValueError("edge weight names must be nonempty strings")
            if type(value) not in (int, float) or not 0 <= value <= 1:
                raise ValueError("edge weights must be numbers between zero and one")
            weights[edge_type] = float(value)
    if limit is not None and (type(limit) is not int or limit < 1):
        raise ValueError("limit must be a positive integer")

    ranked = []
    for chain in chains:
        path = chain.get("path") if isinstance(chain, dict) else None
        edges = chain.get("edges") if isinstance(chain, dict) else None
        if not isinstance(path, list) or not isinstance(edges, list):
            continue
        hop_scores = []
        rationale = []
        for source, target in zip(path, path[1:]):
            supports = [edge for edge in edges if isinstance(edge, dict) and (
                (edge.get("from") == source and edge.get("to") == target)
                or (edge.get("relationship") == "co_occurs"
                    and edge.get("from") == target and edge.get("to") == source)
            )]
            if not supports:
                hop_scores.append(0.0)
                rationale.append({"from": source, "to": target,
                                  "ranking_strength": 0.0,
                                  "reason": "no supporting edge was retained"})
                continue
            best = max(supports, key=lambda edge: (
                weights.get(edge.get("type"), weights["default"]),
                str(edge.get("type", "")),
            ))
            strength = weights.get(best.get("type"), weights["default"])
            hop_scores.append(strength)
            rationale.append({
                "from": source, "to": target, "edge_type": best.get("type"),
                "ranking_strength": strength,
                "reason": _edge_ranking_reason(best),
                "relationship": best.get("relationship"),
                "verification_required": best.get("verification_required", True),
                "supporting_edge_count": len(supports),
            })
        score = min(hop_scores) if hop_scores else 0.0
        mean_strength = sum(hop_scores) / len(hop_scores) if hop_scores else 0.0
        ranked.append({**chain, "ranking_score": round(score, 6),
                       "mean_hop_strength": round(mean_strength, 6),
                       "ranking_method": "weakest_supported_hop",
                       "ranking_rationale": rationale})
    ranked.sort(key=lambda item: (-item["ranking_score"],
                                  -item["mean_hop_strength"],
                                  len(item.get("path", [])),
                                  tuple(item.get("path", []))))
    for position, item in enumerate(ranked, 1):
        item["rank"] = position
    total = len(ranked)
    selected = ranked[:limit] if limit is not None else ranked
    diagnostics = {"ranking_method": "weakest_supported_hop",
                   "ranking_score_kind": "relative_prior_not_probability",
                   "total_candidate_paths": total, "returned_candidate_paths": len(selected),
                   "pruned_by_limit": total - len(selected),
                   "edge_weights": weights}
    if selected:
        diagnostics["last_returned_score"] = selected[-1]["ranking_score"]
    return selected, diagnostics


def _edge_ranking_reason(edge):
    edge_type = edge.get("type")
    if edge_type == "capability_transfer":
        matches = edge.get("basis", {}).get("matches", [])
        return f"exact annotated capability tuple match ({len(matches)} matched tuple(s)), with verification still required"
    if edge_type == "shares_parameter":
        return "findings share an exact parameter name; relationship remains co-occurrence"
    if edge_type == "shares_asset":
        return "findings share an exact asset URL; relationship remains co-occurrence"
    if edge_type in {"candidate_precondition", "candidate_credential_handoff"}:
        return "class progression supports a candidate hypothesis and requires validation"
    return "configured relative edge weight; evidence requires review"


def propose_chains(graph, max_depth=3, objective="security-impact", *, goal_capability=None,
                   edge_weights=None, limit=None):
    goals_by_objective = {
        "admin-access": {"authz", "session"},
        "data-access": {"data_flow", "session"},
        "security-impact": {"authz", "session", "data_flow"},
    }
    if objective not in goals_by_objective:
        raise ValueError(f"Unsupported planning objective: {objective}")
    target_cap = _capability_key(goal_capability) if goal_capability is not None else None
    if goal_capability is not None and target_cap is None:
        raise ValueError("goal_capability must be a mapping with a non-empty object_type")

    adjacency = defaultdict(list)
    for edge in graph["edges"]:
        adjacency[edge["from"]].append(edge)
        if edge["relationship"] == "co_occurs":
            adjacency[edge["to"]].append({**edge, "from": edge["to"], "to": edge["from"]})
    nodes = {item["finding_id"]: item for item in graph["nodes"]}
    progression_starts = {
        edge["from"] for edge in graph["edges"]
        if edge.get("relationship") == "hypothesis"
    }
    starts = [
        n for n in nodes.values()
        if n["primary_class"] in DEFAULT_START_CLASSES or n["finding_id"] in progression_starts
    ]
    goals = goals_by_objective[objective]

    def _is_goal(node):
        if target_cap is not None:
            produced = {_capability_key(item) for item in node.get("capabilities", [])}
            return target_cap in produced
        return node["primary_class"] in goals

    chains = []
    def walk(path):
        if len(path) > max_depth: return
        current = path[-1]
        if len(path) > 1 and _is_goal(nodes[current]):
            links = []
            for index in range(len(path) - 1):
                left, right = path[index], path[index + 1]
                links.extend(e for e in graph["edges"]
                             if (e["from"] == left and e["to"] == right)
                             or (e["relationship"] == "co_occurs" and e["from"] == right and e["to"] == left))
            chains.append({"chain_id": f"C-{len(chains)+1:03d}", "path": path[:], "objective": objective, "edges": links,
                           "status": "candidate", "verification_required": [f"E1 for {e['from']}→{e['to']}" for e in links]})
            # A chain is reported at its first impact goal. Continuing through
            # same-asset/co-occurrence edges creates redundant, less-specific
            # paths that do not add a new hypothesised progression.
            return
        for edge in adjacency[current]:
            if edge["to"] not in path: walk(path + [edge["to"]])
    for start in starts: walk([start["finding_id"]])
    chains, ranking_diagnostics = rank_candidate_chains(
        chains, edge_weights=edge_weights, limit=limit,
    )
    from web_chain_cli.finding_search import score_choke_points
    choke_points = score_choke_points(chains)
    goal_count = sum(_is_goal(node) for node in nodes.values())
    return {"schema_version": 2 if target_cap is not None else 1,
            "objective": objective, "chains": chains, "status": "candidate_only",
            "goal_mode": "capability" if target_cap is not None else "class",
            "choke_points": choke_points,
            "ranking": ranking_diagnostics,
            "diagnostics": {"starts": len(starts), "goals": goal_count,
                            "paths": len(chains), "choke_point_count": len(choke_points)}}
