"""Bounded candidate search over reviewed, target-specific finding annotations.

This module never generates requests or upgrades a candidate to a verified chain.
The pairwise function is an evaluation baseline; it deliberately ignores the
full set of prerequisites needed along a path.
"""

from __future__ import annotations

from collections import defaultdict, deque
from urllib.parse import urlsplit


OBJECT_DOMAINS = frozenset({
    "credential",
    "session",
    "object_record",
    "config",
    "file_resource",
    "browser_state",
    "network_target",
    "runtime_component",
})
NODE_KINDS = frozenset({"vulnerability", "functional_gadget"})
PREDICATE_STATUSES = frozenset({"observed", "inferred", "assumed"})

# Relative evidence-status ordering for candidate ranking. These values are
# configurable and are not probabilities or automatic verification claims.
DEFAULT_EVIDENCE_STATUS_WEIGHTS = {
    "observed": 1.0,
    "inferred": 0.55,
    "assumed": 0.25,
    "unspecified": 0.40,
}

# Target-agnostic, object-centered chaining hints for demand-driven recon.
# Maps normalized object domain/type hints to bounded HTTP follow-up checks.
OBJECT_RECON_HINTS = {
    "credential": {
        "direction": "producer",
        "suggestion": "Check auth/login/reset routes and exposed config/backup endpoints for credential surfaces.",
        "recommended_scanners": ["katana", "arjun"],
    },
    "session": {
        "direction": "producer",
        "suggestion": "Inspect login, OAuth/SSO callback, token refresh, and cookie-issuing endpoints.",
        "recommended_scanners": ["katana"],
    },
    "object_record": {
        "direction": "consumer_or_producer",
        "suggestion": "Look for object ID parameters and CRUD/export/import routes that may lack owner checks.",
        "recommended_scanners": ["arjun", "katana"],
    },
    "config": {
        "direction": "producer_or_gadget",
        "suggestion": "Inspect settings, admin configuration, environment, and template-option endpoints.",
        "recommended_scanners": ["ffuf", "katana"],
    },
    "file_resource": {
        "direction": "producer_or_gadget",
        "suggestion": "Check upload, download, preview, log, backup, and CSV/JSON import endpoints (functional gadgets).",
        "recommended_scanners": ["ffuf", "katana", "arjun"],
    },
    "browser_state": {
        "direction": "consumer",
        "suggestion": "Review client-side rendering, CORS/Referrer headers, and cross-origin form/click flows via browser observe.",
        "recommended_scanners": ["katana"],
    },
    "network_target": {
        "direction": "producer",
        "suggestion": "Inspect URL-taking parameters (webhook, fetch, proxy, redirect, preview) for server-side request behavior.",
        "recommended_scanners": ["arjun"],
    },
    "runtime_component": {
        "direction": "producer",
        "suggestion": "Fingerprint server/framework versions passively from response headers and JS bundles before hypothesizing runtime flaws.",
        "recommended_scanners": ["nuclei"],
    },
}


def _predicate(value):
    if not isinstance(value, dict):
        return None
    fields = [value.get(key, "") for key in ("object_type", "identity", "name")]
    if any(not isinstance(item, str) for item in fields):
        return None
    parts = tuple(item.strip().casefold() for item in fields)
    return parts if parts[0] else None


def _predicate_meta(value):
    """Extract optional v2 metadata (domain, status) without altering tuple matching."""
    if not isinstance(value, dict):
        return {}
    meta = {}
    domain = value.get("domain")
    if isinstance(domain, str) and domain.strip().casefold() in OBJECT_DOMAINS:
        meta["domain"] = domain.strip().casefold()
    status = value.get("status")
    if isinstance(status, str) and status.strip().casefold() in PREDICATE_STATUSES:
        meta["status"] = status.strip().casefold()
    return meta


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
    used_v2 = False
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

        raw_neg = annotation.get("negative_preconditions")
        raw_consumes = annotation.get("consumes")
        neg = []
        consumes = []
        if raw_neg is not None:
            if not isinstance(raw_neg, list):
                skipped["malformed_predicate"] += 1
                continue
            neg = [_predicate(item) for item in raw_neg]
            if None in neg:
                skipped["malformed_predicate"] += 1
                continue
            if neg:
                used_v2 = True
        if raw_consumes is not None:
            if not isinstance(raw_consumes, list):
                skipped["malformed_predicate"] += 1
                continue
            consumes = [_predicate(item) for item in raw_consumes]
            if None in consumes:
                skipped["malformed_predicate"] += 1
                continue
            if consumes:
                used_v2 = True

        node_kind = annotation.get("node_kind", "vulnerability")
        if not isinstance(node_kind, str) or node_kind.strip().casefold() not in NODE_KINDS:
            skipped["invalid_node_kind"] += 1
            continue
        node_kind = node_kind.strip().casefold()
        if "node_kind" in annotation:
            used_v2 = True

        pred_meta = {}
        for item, pred in list(zip(raw_pre, pre)) + list(zip(raw_cap, cap)):
            meta = _predicate_meta(item)
            if meta:
                used_v2 = True
                pred_meta[pred] = {**pred_meta.get(pred, {}), **meta}

        components.append({
            "finding_id": finding_id, "host": host,
            "node_kind": node_kind,
            "preconditions": frozenset(pre), "capabilities": frozenset(cap),
            "negative_preconditions": frozenset(neg),
            "consumes": frozenset(consumes),
            "predicate_meta": pred_meta,
            "evidence_refs": sorted(set(evidence)),
        })
    return components, dict(sorted(skipped.items())), used_v2


def _candidate(path, goal, producers, *, include_v2=False):
    transfers = []
    entry_assumptions = []
    gadget_count = 0
    for component in path:
        if component.get("node_kind") == "functional_gadget":
            gadget_count += 1
        meta_map = component.get("predicate_meta") or {}
        for predicate in sorted(component["preconditions"]):
            producer_id = producers[predicate]
            producer_component = next(
                item for item in path
                if item["finding_id"] == producer_id and predicate in item["capabilities"]
            )
            source_status = ((producer_component.get("predicate_meta") or {})
                             .get(predicate, {}).get("status", "unspecified"))
            target_status = meta_map.get(predicate, {}).get("status", "unspecified")
            transfer = {
                "from": producer_id, "to": component["finding_id"],
                "predicate": list(predicate),
            }
            if source_status != "unspecified":
                transfer["source_status"] = source_status
            if target_status != "unspecified":
                transfer["target_status"] = target_status
            meta = meta_map.get(predicate) or {}
            if meta.get("domain"):
                transfer["domain"] = meta["domain"]
            if meta.get("status"):
                transfer["status"] = meta["status"]
            transfers.append(transfer)
        for predicate in sorted(component.get("negative_preconditions") or ()):
            entry_assumptions.append({"absent": list(predicate), "required_by": component["finding_id"]})
        for predicate in component["capabilities"]:
            producers.setdefault(predicate, component["finding_id"])
    record = {
        "path": [item["finding_id"] for item in path],
        "goal": list(goal), "transfers": transfers,
        "evidence_refs": sorted({ref for item in path for ref in item["evidence_refs"]}),
        "status": "candidate", "actionable": False,
        "block_reason": "validation_recipe_unavailable", "http_steps": [],
    }
    if include_v2:
        record["node_kinds"] = {item["finding_id"]: item.get("node_kind", "vulnerability") for item in path}
        record["uses_functional_gadget"] = gadget_count > 0
        record["entry_assumptions"] = entry_assumptions
    return record


def score_search_candidates(candidates, *, status_weights=None):
    """Rank reviewed-annotation paths by their weakest evidence transfer."""
    weights = dict(DEFAULT_EVIDENCE_STATUS_WEIGHTS)
    if status_weights is not None:
        if not isinstance(status_weights, dict):
            raise ValueError("status_weights must be a mapping")
        for status, value in status_weights.items():
            if status not in PREDICATE_STATUSES | {"unspecified"}:
                raise ValueError("unsupported predicate evidence status")
            if type(value) not in (int, float) or not 0 <= value <= 1:
                raise ValueError("status weights must be numbers between zero and one")
            weights[status] = float(value)
    ranked = []
    for candidate in candidates:
        transfer_scores = []
        rationale = []
        for transfer in candidate.get("transfers", []):
            source_status = transfer.get("source_status", "unspecified")
            target_status = transfer.get("target_status", "unspecified")
            strength = min(weights[source_status], weights[target_status])
            transfer_scores.append(strength)
            rationale.append({
                "from": transfer["from"], "to": transfer["to"],
                "predicate": transfer["predicate"],
                "source_status": source_status, "target_status": target_status,
                "ranking_strength": strength,
                "reason": "exact reviewed capability/precondition tuple with linked evidence references",
            })
        score = min(transfer_scores) if transfer_scores else 0.0
        mean_strength = (sum(transfer_scores) / len(transfer_scores)
                         if transfer_scores else 0.0)
        ranked.append({**candidate, "ranking_score": round(score, 6),
                       "mean_transfer_strength": round(mean_strength, 6),
                       "ranking_method": "weakest_evidence_transfer",
                       "ranking_rationale": rationale})
    ranked.sort(key=lambda item: (-item["ranking_score"],
                                  -item["mean_transfer_strength"],
                                  len(item.get("path", [])),
                                  tuple(item.get("path", []))))
    for rank, candidate in enumerate(ranked, 1):
        candidate["rank"] = rank
    return ranked, {"ranking_method": "weakest_evidence_transfer",
                    "ranking_score_kind": "relative_prior_not_probability",
                    "candidate_count": len(ranked),
                    "evidence_status_weights": weights}


def _required_path(path, goal):
    """Discard explored components that did not contribute to the goal."""
    needed = {goal}
    selected = []
    for component in reversed(path):
        if component["capabilities"] & needed:
            selected.append(component)
            needed.difference_update(component["capabilities"])
            needed.update(component["preconditions"])
            needed.update(component.get("consumes") or ())
    return tuple(reversed(selected))


def reduce_dominated_candidates(candidates):
    """Drop strictly dominated candidates sharing the same host and goal.

    A candidate A dominates B when A achieves the same (host, goal) with a
    subset of B's entry assumptions (and no longer path when assumptions tie).
    Incomparable assumption sets are retained.
    """
    if not candidates:
        return []
    groups = defaultdict(list)
    for candidate in candidates:
        key = (candidate.get("host", ""), tuple(candidate.get("goal") or ()))
        groups[key].append(candidate)
    kept = []
    for group in groups.values():
        def assumptions(item):
            return frozenset(
                (tuple(a.get("absent") or ()), a.get("required_by", ""))
                for a in (item.get("entry_assumptions") or []) if isinstance(a, dict)
            )
        ranked = sorted(group, key=lambda c: (len(assumptions(c)), len(c.get("path") or ())))
        survivors = []
        for candidate in ranked:
            cand_assumptions = assumptions(candidate)
            cand_len = len(candidate.get("path") or ())
            dominated = any(
                assumptions(other) <= cand_assumptions
                and (assumptions(other) < cand_assumptions or len(other.get("path") or ()) < cand_len)
                for other in survivors
            )
            if not dominated:
                survivors.append(candidate)
        kept.extend(survivors)
    return kept


def score_choke_points(candidates, *, path_key="path"):
    """Rank nodes appearing across the most goal-reaching candidate paths.

    Fixing or validating a high-scoring node affects the largest fraction of
    candidate attack paths. Returns an ordered list of node dicts.
    """
    valid = [c for c in (candidates or []) if isinstance(c, dict) and c.get(path_key)]
    total = len(valid)
    if not total:
        return []
    counts = defaultdict(int)
    for candidate in valid:
        for node_id in set(candidate[path_key]):
            counts[str(node_id)] += 1
    return [
        {
            "finding_id": node_id,
            "path_count": count,
            "total_paths": total,
            "coverage": round(count / total, 4),
            "is_universal_choke_point": count == total and total >= 1,
        }
        for node_id, count in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    ]


def suggest_followup_recon(findings, *, goal, missing_predicates=None):
    """Report unmet preconditions using the same host boundary as chain search."""
    components, _, _ = _components(findings)
    produced_by_host = defaultdict(set)
    finding_hosts = {}
    for comp in components:
        host = comp["host"]
        finding_hosts[comp["finding_id"]] = host
        produced_by_host[host].update(
            pred for pred in comp["capabilities"] if _known_identity(pred)
        )
    multi_host = len(produced_by_host) > 1
    unmet = []
    seen = set()
    candidates = []
    for entry in missing_predicates or ():
        if isinstance(entry, tuple) and len(entry) == 3:
            pred, meta, needed_by = entry
            host = finding_hosts.get(needed_by)
        else:
            pred = _predicate(entry)
            meta = _predicate_meta(entry)
            needed_by = "unknown"
            host = entry.get("host") if isinstance(entry, dict) else None
            if host not in produced_by_host:
                host = None
        candidates.append((pred, meta, needed_by, host))
    if not candidates:
        for comp in components:
            meta_map = comp.get("predicate_meta") or {}
            host = comp["host"]
            for pred in comp["preconditions"]:
                key = (host, pred)
                if pred not in produced_by_host[host] and key not in seen:
                    seen.add(key)
                    candidates.append((pred, meta_map.get(pred) or {}, comp["finding_id"], host))
        goal_pred = _predicate(goal)
        for host in sorted(produced_by_host):
            key = (host, goal_pred)
            if goal_pred and goal_pred not in produced_by_host[host] and key not in seen:
                seen.add(key)
                candidates.append((goal_pred, _predicate_meta(goal), "GOAL", host))

    for pred, meta, needed_by, host in candidates:
        if pred is None:
            continue
        domain = meta.get("domain") or (pred[0] if pred[0] in OBJECT_DOMAINS else None)
        if domain is None:
            hint_text = pred[0]
            if any(k in hint_text for k in ("cred", "pass", "key")):
                domain = "credential"
            elif any(k in hint_text for k in ("sess", "tok", "jwt", "auth", "cookie")):
                domain = "session"
            elif any(k in hint_text for k in ("file", "upload", "log", "path")):
                domain = "file_resource"
            elif any(k in hint_text for k in ("conf", "setting", "env")):
                domain = "config"
            elif any(k in hint_text for k in ("url", "ssrf", "hook", "fetch")):
                domain = "network_target"
            else:
                domain = "object_record"
        hint = OBJECT_RECON_HINTS[domain]
        passive_only = multi_host or host is None
        unmet.append({
            "predicate": list(pred),
            "needed_by": needed_by,
            "host": host,
            "domain": domain,
            "direction": "review_evidence" if passive_only else hint["direction"],
            "suggestion": ("Review saved evidence for this host to determine whether the prerequisite is established."
                           if passive_only else hint["suggestion"]),
            "recommended_scanners": [] if passive_only else list(hint["recommended_scanners"]),
            "auto_executed": False,
        })
    return unmet


def search_finding_chains(findings, *, goal, max_depth=5, max_states=256, max_results=20,
                          reduce_alternatives=False, status_weights=None):
    """Return candidate paths; only reviewed annotations contribute state."""
    target = _predicate(goal)
    if target is None:
        raise ValueError("goal must be a predicate with object_type")
    if min(max_depth, max_states, max_results) < 1:
        raise ValueError("search bounds must be positive")
    components, skipped, used_v2 = _components(findings)
    used_v2 = used_v2 or bool(_predicate_meta(goal)) or reduce_alternatives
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
                    results.append({"host": host, **_candidate(required, target, {}, include_v2=used_v2)})
                continue
            if len(path) >= max_depth:
                continue
            for action in actions:
                finding_id = action["finding_id"]
                if finding_id in used or not action["preconditions"] <= state:
                    continue
                if action["negative_preconditions"] & state:
                    continue
                if action["consumes"] and not action["consumes"] <= state:
                    continue
                # Unknown identities remain visible in source annotations but
                # cannot satisfy or establish a cross-finding transition.
                base_state = state - action["consumes"]
                next_state = base_state | {item for item in action["capabilities"] if _known_identity(item)}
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

    raw_count = len(results)
    if reduce_alternatives:
        results = reduce_dominated_candidates(results)
    results, ranking = score_search_candidates(results, status_weights=status_weights)
    choke_points = score_choke_points(results)
    followup_recon = [] if results else suggest_followup_recon(findings, goal=goal)
    diagnostics = {
        "eligible_findings": len(components), "skipped": skipped,
        "states_explored": states_explored, "truncated": truncated,
        "blocked_from_live_validation": len(results),
    }
    if used_v2:
        diagnostics["dominated_alternatives_pruned"] = raw_count - len(results)
        diagnostics["functional_gadgets_eligible"] = sum(
            comp["node_kind"] == "functional_gadget" for comp in components
        )
        diagnostics["choke_points"] = choke_points
        if followup_recon:
            diagnostics["followup_recon"] = followup_recon
    return {
        "schema_version": 2 if used_v2 else 1, "status": "candidate_only", "goal": list(target),
        "candidates": results,
        "ranking": ranking,
        "diagnostics": diagnostics,
    }


def pairwise_path_baseline(findings, *, goal, max_depth=5, max_states=256,
                           max_results=20):
    """Traverse pairwise matches without checking all prerequisites on a path."""
    target = _predicate(goal)
    if target is None:
        raise ValueError("goal must be a predicate with object_type")
    components, _, _ = _components(findings)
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
