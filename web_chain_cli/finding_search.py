"""Bounded candidate search over reviewed, target-specific finding annotations.

This module never generates requests or upgrades a candidate to a verified chain.
The pairwise function is an evaluation baseline; it deliberately ignores the
full set of prerequisites needed along a path.
"""

from __future__ import annotations

from collections import defaultdict, deque
from urllib.parse import urlsplit


def _predicate(value):
    if not isinstance(value, dict):
        return None
    fields = [value.get(key, "") for key in ("object_type", "identity", "name")]
    if any(not isinstance(item, str) for item in fields):
        return None
    parts = tuple(item.strip().casefold() for item in fields)
    return parts if parts[0] else None


def _known_identity(predicate):
    """An empty identity is unknown, so it cannot establish object continuity."""
    return bool(predicate[1])


def _host(finding):
    asset = finding.get("asset") if isinstance(finding.get("asset"), dict) else {}
    url = asset.get("url") or finding.get("value") or finding.get("url") or ""
    try:
        return urlsplit(str(url)).netloc.casefold()
    except ValueError:
        return ""


def _components(findings):
    components = []
    skipped = defaultdict(int)
    seen = set()
    for finding in findings or []:
        if not isinstance(finding, dict):
            skipped["malformed_finding"] += 1
            continue
        finding_id = str(finding.get("finding_id") or "").strip()
        annotation = finding.get("chain_annotation")
        if not finding_id or finding_id in seen:
            skipped["missing_or_duplicate_id"] += 1
            continue
        seen.add(finding_id)
        if not isinstance(annotation, dict) or annotation.get("status") != "reviewed":
            skipped["not_reviewed"] += 1
            continue
        evidence = annotation.get("evidence_refs")
        if not isinstance(evidence, list) or not evidence or not all(
                isinstance(item, str) and item.strip() for item in evidence):
            skipped["missing_evidence_refs"] += 1
            continue
        spans = finding.get("evidence_spans")
        if not isinstance(spans, dict) or not spans:
            skipped["missing_evidence_spans"] += 1
            continue
        if any(not isinstance(spans.get(ref), str) or not spans[ref].strip()
               for ref in evidence):
            skipped["unresolved_evidence_refs"] += 1
            continue
        host = _host(finding)
        if not host:
            skipped["missing_host"] += 1
            continue
        raw_pre = annotation.get("preconditions")
        raw_cap = annotation.get("capabilities")
        if not isinstance(raw_pre, list) or not isinstance(raw_cap, list) or not raw_cap:
            skipped["missing_predicates"] += 1
            continue
        pre = [_predicate(item) for item in raw_pre]
        cap = [_predicate(item) for item in raw_cap]
        if None in pre or None in cap:
            skipped["malformed_predicate"] += 1
            continue
        components.append({
            "finding_id": finding_id, "host": host,
            "preconditions": frozenset(pre), "capabilities": frozenset(cap),
            "evidence_refs": sorted(set(evidence)),
        })
    return components, dict(sorted(skipped.items()))


def _candidate(path, goal, producers):
    transfers = []
    for component in path:
        for predicate in sorted(component["preconditions"]):
            transfers.append({
                "from": producers[predicate], "to": component["finding_id"],
                "predicate": list(predicate),
            })
        for predicate in component["capabilities"]:
            producers.setdefault(predicate, component["finding_id"])
    return {
        "path": [item["finding_id"] for item in path],
        "goal": list(goal), "transfers": transfers,
        "evidence_refs": sorted({ref for item in path for ref in item["evidence_refs"]}),
        "status": "candidate", "actionable": False,
        "block_reason": "validation_recipe_unavailable", "http_steps": [],
    }


def _required_path(path, goal):
    """Discard explored components that did not contribute to the goal."""
    needed = {goal}
    selected = []
    for component in reversed(path):
        if component["capabilities"] & needed:
            selected.append(component)
            needed.difference_update(component["capabilities"])
            needed.update(component["preconditions"])
    return tuple(reversed(selected))


def search_finding_chains(findings, *, goal, max_depth=5, max_states=256, max_results=20):
    """Return candidate paths; only reviewed annotations contribute state."""
    target = _predicate(goal)
    if target is None:
        raise ValueError("goal must be a predicate with object_type")
    if min(max_depth, max_states, max_results) < 1:
        raise ValueError("search bounds must be positive")
    components, skipped = _components(findings)
    by_host = defaultdict(list)
    for component in components:
        by_host[component["host"]].append(component)
    results = []
    result_paths = set()
    states_explored = 0
    truncated = False
    for host, actions in sorted(by_host.items()):
        queue = deque([(frozenset(), tuple(), frozenset())])
        seen = {(frozenset(), frozenset())}
        while queue and len(results) < max_results:
            if states_explored >= max_states:
                truncated = True
                break
            state, path, used = queue.popleft()
            states_explored += 1
            if target in state and path:
                required = _required_path(path, target)
                signature = (host, tuple(item["finding_id"] for item in required))
                if signature not in result_paths:
                    result_paths.add(signature)
                    results.append({"host": host, **_candidate(required, target, {})})
                continue
            if len(path) >= max_depth:
                continue
            for action in actions:
                finding_id = action["finding_id"]
                if finding_id in used or not action["preconditions"] <= state:
                    continue
                # Unknown identities remain visible in source annotations but
                # cannot satisfy or establish a cross-finding transition.
                next_state = state | {item for item in action["capabilities"] if _known_identity(item)}
                if next_state == state:
                    continue
                next_used = used | {finding_id}
                key = (next_state, next_used)
                if key in seen:
                    continue
                seen.add(key)
                queue.append((next_state, path + (action,), next_used))
        if truncated or len(results) >= max_results:
            truncated = truncated or bool(queue)
            break
    return {
        "schema_version": 1, "status": "candidate_only", "goal": list(target),
        "candidates": results,
        "diagnostics": {"eligible_findings": len(components), "skipped": skipped,
                        "states_explored": states_explored, "truncated": truncated,
                        "blocked_from_live_validation": len(results)},
    }


def pairwise_path_baseline(findings, *, goal, max_depth=5, max_states=256,
                           max_results=20):
    """Traverse pairwise matches without checking all prerequisites on a path."""
    target = _predicate(goal)
    if target is None:
        raise ValueError("goal must be a predicate with object_type")
    components, _ = _components(findings)
    paths = []
    explored = 0
    for start in components:
        if start["preconditions"]:
            continue
        queue = deque([(start,)])
        while queue and explored < max_states and len(paths) < max_results:
            path = queue.popleft()
            explored += 1
            if _known_identity(target) and target in path[-1]["capabilities"]:
                paths.append([item["finding_id"] for item in path])
                continue
            if len(path) >= max_depth:
                continue
            last = path[-1]
            for next_item in components:
                if (next_item["host"] != start["host"] or next_item in path
                        or not any(_known_identity(predicate) and predicate in next_item["preconditions"]
                                   for predicate in last["capabilities"])):
                    continue
                queue.append(path + (next_item,))
        if explored >= max_states or len(paths) >= max_results:
            break
    return paths
