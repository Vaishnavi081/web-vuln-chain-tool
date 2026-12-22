"""Bounded, in-memory planning for the live pipeline.

This is deliberately PDDL-style rather than an external PDDL runtime.  It
builds predicates only from normalized findings, searches a small closed set of
hand-defined actions, and emits candidate plans for comparison with the
existing finding graph.  It never creates HTTP requests or upgrades evidence.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from urllib.parse import urlsplit

from .chain_graph import build_graph, propose_chains


SEMANTICS_VERSION = "hand_defined_taxonomy_v2"

# Normalized finding classes are observations.  They must not silently become
# exploitable preconditions merely because a route was discovered or a label
# mentions authentication.  The first tier records what was observed.
PREDICATE_CLASSES = {
    "exposure": "exposed_resource",
    "injection": "input_surface",
    "authn": "authn_surface",
    "authz": "authz_surface",
    "session": "session_attribute",
    "client_policy": "client_policy_observed",
    "data_flow": "dataflow_observed",
    "availability": "availability_observed",
    "configuration": "configuration_observed",
}

# Only an explicit, independently graded confirmation may add one of these
# action-enabling predicates.  A generic ``primary_class`` or a partial
# validator finding is intentionally insufficient.
CONFIRMED_PREDICATE_CLASSES = {
    "exposure": "exposed_secret",
    "injection": "injectable",
    "authn": "authn_weak",
    "authz": "authz_weak",
    "session": "session_weak",
    "client_policy": "client_policy_weak",
    "data_flow": "dataflow_weak",
    "availability": "availability_weak",
    "configuration": "misconfigured",
}

Predicate = tuple[str, str]


@dataclass(frozen=True)
class PlannerAction:
    """A closed, auditable state transition.

    ``precondition_groups`` expresses OR between groups and AND within each
    group.  Effects are predicate names; the host is bound when planning.
    """

    action_id: str
    precondition_groups: tuple[frozenset[str], ...]
    add_effects: frozenset[str]
    remove_effects: frozenset[str]
    source_classes: tuple[str, ...]

    def applicable(self, state: frozenset[Predicate], host: str) -> bool:
        return bool(self.matching_groups(state, host))

    def matching_groups(self, state: frozenset[Predicate], host: str) -> tuple[frozenset[str], ...]:
        return tuple(
            group for group in self.precondition_groups
            if all((predicate, host) in state for predicate in group)
        )

    def apply(self, state: frozenset[Predicate], host: str) -> frozenset[Predicate]:
        updated = set(state)
        updated.difference_update((predicate, host) for predicate in self.remove_effects)
        updated.update((predicate, host) for predicate in self.add_effects)
        return frozenset(updated)


ACTION_LIBRARY = (
    PlannerAction(
        "handoff_credential", (frozenset({"exposed_secret"}),),
        frozenset({"credential"}), frozenset({"exposed_secret"}), ("exposure",),
    ),
    PlannerAction(
        "bypass_authn", (frozenset({"credential"}), frozenset({"authn_weak"})),
        frozenset({"authenticated"}), frozenset(), ("authn",),
    ),
    PlannerAction(
        "bypass_authz", (frozenset({"authenticated", "authz_weak"}),),
        frozenset({"admin_access"}), frozenset(), ("authz",),
    ),
    PlannerAction(
        "hijack_session", (frozenset({"session_weak", "authenticated"}),),
        frozenset({"admin_access", "session_hijack"}), frozenset({"session_weak"}),
        ("session",),
    ),
    PlannerAction(
        "exploit_injection", (frozenset({"injectable"}),),
        frozenset({"code_execution"}), frozenset(), ("injection",),
    ),
    PlannerAction(
        "exploit_client_policy", (frozenset({"client_policy_weak", "authenticated"}),),
        frozenset({"admin_access"}), frozenset(), ("client_policy",),
    ),
    PlannerAction(
        "exfiltrate_data", (frozenset({"dataflow_weak", "authenticated"}),),
        frozenset({"data_exposed"}), frozenset(), ("data_flow",),
    ),
)

ACTION_ALLOWLIST = frozenset(action.action_id for action in ACTION_LIBRARY)

GOALS = {
    # These predicates mirror every graph goal class for the corresponding
    # objective: authz→admin_access, session→session_hijack, and
    # data_flow→data_exposed.
    "security-impact": frozenset({
        "admin_access", "code_execution", "session_hijack", "data_exposed",
    }),
    "admin-access": frozenset({"admin_access", "session_hijack"}),
    "data-access": frozenset({"data_exposed", "session_hijack"}),
}


def _host(value: str | None, fallback: str = "target") -> str:
    try:
        parsed = urlsplit(str(value or ""))
        if parsed.netloc:
            return parsed.netloc.casefold()
    except ValueError:
        pass
    return fallback


def _finding_id(finding: dict, index: int) -> str:
    return str(finding.get("finding_id") or finding.get("id") or f"F-{index:03d}")


def _explicitly_confirmed(finding: dict) -> bool:
    """Return whether a finding carries an explicit confirmation attestation.

    Scanner labels, ``candidate_surface`` roles, E0/E1 observations, and
    partial validator effects are not enough to unlock planner actions.  E2 or
    an equivalent explicit verified/confirmed field is required.
    """
    statuses = {
        str(finding.get(key) or "").casefold()
        for key in ("evidence_status", "verification_state", "evidence_grade")
    }
    if statuses & {"confirmed", "verified", "e2"}:
        return True
    if finding.get("oracle_verified") is True or finding.get("lab_oracle_verified") is True:
        return True
    roles = finding.get("chain_roles") or []
    if isinstance(roles, str):
        roles = [roles]
    return any(str(role).casefold() in {"confirmed", "verified", "confirmed_effect"}
               for role in roles)


def build_initial_state(findings: list[dict], target: str | None = None):
    """Build observation predicates and explicitly confirmed preconditions."""
    fallback_host = _host(target)
    state: set[Predicate] = set()
    provenance: dict[Predicate, set[str]] = {}
    for index, finding in enumerate(findings or [], 1):
        if not isinstance(finding, dict):
            continue
        primary_class = str(finding.get("primary_class") or "").casefold()
        predicate = PREDICATE_CLASSES.get(primary_class)
        if not predicate:
            continue
        bound = (predicate, _host(finding.get("value") or finding.get("url"), fallback_host))
        state.add(bound)
        provenance.setdefault(bound, set()).add(_finding_id(finding, index))
        if _explicitly_confirmed(finding):
            confirmed = CONFIRMED_PREDICATE_CLASSES[primary_class]
            confirmed_bound = (confirmed, bound[1])
            state.add(confirmed_bound)
            provenance.setdefault(confirmed_bound, set()).add(_finding_id(finding, index))
    return frozenset(state), {key: sorted(value) for key, value in provenance.items()}


def _state_view(state: frozenset[Predicate]) -> list[dict]:
    return [
        {"predicate": predicate, "host": host}
        for predicate, host in sorted(state)
    ]


def _plan_one_host(initial_state: frozenset[Predicate], host: str, goal_names,
                   *, max_depth: int, max_states: int, provenance: dict[Predicate, list[str]]):
    goals = {(name, host) for name in goal_names}
    queue = deque([(initial_state, tuple(), [_state_view(initial_state)])])
    visited = {(initial_state, 0)}
    plans = []
    explored = 0
    while queue and explored < max_states:
        state, path, trace = queue.popleft()
        explored += 1
        if path and state & goals:
            supporting = set()
            for action, preconditions in path:
                for predicate in preconditions:
                    supporting.update(provenance.get((predicate, host), []))
            plans.append({
                "plan_id": f"P-{len(plans) + 1:03d}",
                "host": host,
                "actions": [action.action_id for action, _ in path],
                "chain_signature": [
                    source_class for action, _ in path for source_class in action.source_classes
                ],
                "goal_reached": sorted(name for name, _ in state & goals),
                "supporting_finding_ids": sorted(supporting),
                "state_trace": trace,
                "label": "candidate",
                "semantics": SEMANTICS_VERSION,
                "verification_required": True,
                "http_steps": [],
            })
            continue
        if len(path) >= max_depth:
            continue
        used = {action.action_id for action, _ in path}
        for action in ACTION_LIBRARY:
            matching_groups = action.matching_groups(state, host)
            if action.action_id in used or not matching_groups:
                continue
            selected_group = matching_groups[0]
            next_state = action.apply(state, host)
            key = (next_state, len(path) + 1)
            if key in visited:
                continue
            visited.add(key)
            queue.append((next_state, path + ((action, selected_group),), trace + [_state_view(next_state)]))
    return plans, explored


def _graph_view(findings: list[dict], target: str | None) -> list[dict]:
    """Adapt live normalized findings to the graph module's stable shape."""
    fallback_host = _host(target)
    rows = []
    for index, finding in enumerate(findings or [], 1):
        if not isinstance(finding, dict):
            continue
        value = str(finding.get("value") or finding.get("url") or "")
        host = _host(value, fallback_host)
        try:
            path = urlsplit(value).path or "/"
        except ValueError:
            path = "/"
        row = dict(finding)
        row["finding_id"] = _finding_id(finding, index)
        row["primary_class"] = finding.get("primary_class", "configuration")
        row["asset"] = {"url": value, "host": host, "path": path}
        row.setdefault("parameters", [])
        rows.append(row)
    return rows


def _graph_signatures(graph: dict, objective: str) -> set[tuple[str, ...]]:
    nodes = {node["finding_id"]: node for node in graph.get("nodes", [])}
    signatures = set()
    for chain in propose_chains(graph, objective=objective).get("chains", []):
        classes = tuple(
            str(nodes[item].get("primary_class", "unknown"))
            for item in chain.get("path", []) if item in nodes
        )
        if classes:
            first = nodes.get(chain.get("path", [None])[0], {})
            host = str((first.get("asset") or {}).get("host") or "target")
            signatures.add((host, *classes))
    return signatures


def build_live_planning_report(findings: list[dict], target: str | None = None,
                               *, objective: str = "security-impact",
                               max_depth: int = 3, max_states: int = 1024) -> dict:
    """Return advisory planner output and graph comparison metadata."""
    findings = [finding for finding in (findings or [])
                if isinstance(finding, dict)
                and not finding.get("spa_fallback")
                and finding.get("type") != "spa_fallback_group"]
    if objective not in GOALS:
        raise ValueError(f"Unsupported planning objective: {objective}")
    initial_state, provenance = build_initial_state(findings, target)
    hosts = sorted({host for _, host in initial_state}) or [_host(target)]
    plans = []
    explored = 0
    for host in hosts:
        host_state = frozenset(item for item in initial_state if item[1] == host)
        host_provenance = {key: value for key, value in provenance.items() if key[1] == host}
        host_plans, count = _plan_one_host(
            host_state, host, GOALS[objective], max_depth=max_depth,
            max_states=max_states, provenance=host_provenance,
        )
        plans.extend(host_plans)
        explored += count
    for index, plan in enumerate(plans, 1):
        plan["plan_id"] = f"P-{index:03d}"

    graph = build_graph(_graph_view(findings, target))
    graph_signatures = _graph_signatures(graph, objective)
    pddl_signatures = {
        (str(plan.get("host") or "target"), *tuple(plan["chain_signature"]))
        for plan in plans
    }
    comparison = {
        "graph_chain_count": len(graph_signatures),
        "pddl_chain_count": len(pddl_signatures),
        "overlap": sorted(graph_signatures & pddl_signatures),
        "graph_only": sorted(graph_signatures - pddl_signatures),
        "pddl_only": sorted(pddl_signatures - graph_signatures),
        "graph_edge_count": len(graph.get("edges", [])),
        "comparison_scope": "host_and_class_pattern",
        "states_explored": explored,
    }
    predicate_provenance_complete = all(
        predicate in provenance for predicate in initial_state
    )
    planner_actions_execute_http = any(
        bool(plan.get("http_steps")) for plan in plans
    )
    return {
        "schema_version": 1,
        "status": "candidate_only",
        "objective": objective,
        "semantics": SEMANTICS_VERSION,
        "initial_predicates": _state_view(initial_state),
        "plans": plans,
        "comparison": comparison,
        "invariants": {
            "planner_output_candidate_only": all(plan["label"] == "candidate" for plan in plans),
            "planner_actions_execute_http": planner_actions_execute_http,
            "closed_action_allowlist": frozenset(
                action.action_id for action in ACTION_LIBRARY
            ) == ACTION_ALLOWLIST,
            "predicates_from_findings_only": predicate_provenance_complete,
        },
    }
