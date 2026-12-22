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


CHAIN_CLASSES = {"exposure", "authn", "authz", "session", "injection", "data_flow", "configuration", "availability"}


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


def build_graph(findings):
    nodes = {item["finding_id"]: item for item in findings}
    edges = []
    for left_index, left in enumerate(findings):
        for right in findings[left_index + 1:]:
            transfers = _capability_matches(left, right)
            if transfers:
                edges.append(_edge(left, right, "capability_transfer", "hypothesis",
                                   {"matches": [list(item) for item in transfers],
                                    "annotation_status": "human_review_required"}))
            common = sorted(set(left["parameters"]) & set(right["parameters"]))
            if left["asset"]["host"] and left["asset"]["host"] == right["asset"]["host"] and common:
                edges.append(_edge(left, right, "shares_parameter", "co_occurs", {"parameters": common}))
            if left["asset"]["url"] and left["asset"]["url"] == right["asset"]["url"]:
                edges.append(_edge(left, right, "shares_asset", "co_occurs", {"url": left["asset"]["url"]}))
            if ({left["primary_class"], right["primary_class"]} == {"exposure", "authn"}
                    and left["asset"]["host"] == right["asset"]["host"]
                    and (_secret_bearing(left) or _secret_bearing(right))):
                source, target = (left, right) if left["primary_class"] == "exposure" else (right, left)
                edges.append(_edge(source, target, "candidate_credential_handoff", "hypothesis", {"shared_host": source["asset"]["host"]}))
            if {left["primary_class"], right["primary_class"]} == {"authz", "session"} and left["asset"]["host"] == right["asset"]["host"]:
                # A session weakness is the candidate precondition for an authorization impact.
                source, target = (left, right) if left["primary_class"] == "session" else (right, left)
                edges.append(_edge(source, target, "candidate_precondition", "hypothesis", {"shared_host": source["asset"]["host"]}))
            if (not transfers and {left["primary_class"], right["primary_class"]} == {"authn", "authz"}
                    and left["asset"]["host"] == right["asset"]["host"]):
                source, target = (left, right) if left["primary_class"] == "authn" else (right, left)
                edges.append(_edge(source, target, "candidate_precondition", "hypothesis", {"shared_host": source["asset"]["host"], "progression": "authn_to_authz"}))
            if {left["primary_class"], right["primary_class"]} & {"injection"} and {left["primary_class"], right["primary_class"]} & {"authn", "authz"} and left["asset"]["host"] == right["asset"]["host"]:
                source, target = (left, right) if left["primary_class"] == "injection" else (right, left)
                if target["primary_class"] in {"authn", "authz"}:
                    edges.append(_edge(source, target, "candidate_precondition", "hypothesis", {"shared_host": source["asset"]["host"], "progression": f"injection_to_{target['primary_class']}"}))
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


def propose_chains(graph, max_depth=3, objective="security-impact"):
    goals_by_objective = {
        "admin-access": {"authz", "session"},
        "data-access": {"data_flow", "session"},
        "security-impact": {"authz", "session", "data_flow"},
    }
    if objective not in goals_by_objective:
        raise ValueError(f"Unsupported planning objective: {objective}")

    adjacency = defaultdict(list)
    for edge in graph["edges"]:
        adjacency[edge["from"]].append(edge)
        if edge["relationship"] == "co_occurs":
            adjacency[edge["to"]].append({**edge, "from": edge["to"], "to": edge["from"]})
    nodes = {item["finding_id"]: item for item in graph["nodes"]}
    starts = [n for n in nodes.values() if n["primary_class"] in {"exposure", "injection", "authn", "session"}]
    goals = goals_by_objective[objective]
    chains = []
    def walk(path):
        if len(path) > max_depth: return
        current = path[-1]
        if len(path) > 1 and nodes[current]["primary_class"] in goals:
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
    return {"schema_version": 1, "objective": objective, "chains": chains, "status": "candidate_only",
            "diagnostics": {"starts": len(starts), "goals": sum(node["primary_class"] in goals for node in nodes.values()),
                            "paths": len(chains)}}
