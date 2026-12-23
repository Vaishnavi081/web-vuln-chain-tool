"""Build bounded temporal neighborhoods from the same passive HAR evidence."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta
from hashlib import sha256
import json
from pathlib import Path

from ai.reasoning import build_reasoning_input
from ai.schemas import RelevantOperationGroup, SemanticReasoningInput
from evidence.passive_dependencies import PassiveDependencyResult


def _timed_operations(path: Path, result: PassiveDependencyResult) -> list[tuple[datetime, datetime, str]]:
    entries = json.loads(path.read_text(encoding="utf-8")).get("log", {}).get("entries", [])
    operation_by_observation = {observation_id: operation.operation_id
                                for operation in result.inventory.operations
                                for observation_id in operation.observation_ids}
    rows = []
    for observation in result.inventory.observations:
        reference = observation.source_reference or ""
        if not reference.startswith("HAR-") or not reference[4:].isdigit():
            continue
        index = int(reference[4:])
        if index >= len(entries):
            continue
        entry = entries[index]
        try:
            started = datetime.fromisoformat(entry["startedDateTime"].replace("Z", "+00:00"))
            duration = entry["time"]
            if started.tzinfo is None or type(duration) not in (int, float) or not 0 <= duration <= 86_400_000:
                continue
        except (KeyError, ValueError, TypeError, AttributeError):
            continue
        operation_id = operation_by_observation.get(observation.observation_id)
        if operation_id:
            rows.append((started, started + timedelta(milliseconds=duration), operation_id))
    return sorted(rows)


def build_discovery_input(path: Path, result: PassiveDependencyResult, *, mode: str
                          ) -> SemanticReasoningInput:
    """Prepare AI-only or combined input without passing raw HAR values to a model.

    Temporal proximity selects pairs for consideration. It never establishes
    producer-consumer direction or evidence support by itself.
    """
    if mode not in {"ai_only", "combined"}:
        raise ValueError("mode must be ai_only or combined")
    if mode == "ai_only":
        inventory_input = build_reasoning_input(result.inventory)
        passive_input = build_reasoning_input(result)
        correlation_groups = tuple(replace(
            group, dependency_candidate_ids=(),
            grouping_reasons=tuple(reason for reason in group.grouping_reasons
                                   if reason != "deterministic_dependency"),
        ) for group in passive_input.groups if group.correlation_ids)
        base = replace(inventory_input,
                       groups=correlation_groups + inventory_input.groups,
                       correlations=passive_input.correlations,
                       resource_evidence=passive_input.resource_evidence)
    else:
        base = build_reasoning_input(result)
    included = {operation.operation_id: operation for operation in base.operations}
    timed = _timed_operations(path, result)
    existing = {tuple(group.operation_ids) for group in base.groups}
    temporal = []
    for left, right in zip(timed, timed[1:]):
        if left[2] == right[2] or left[1] >= right[0] or right[0] - left[1] > timedelta(seconds=30):
            continue
        if left[2] not in included or right[2] not in included:
            continue
        if included[left[2]].origin != included[right[2]].origin:
            continue
        pair = (left[2], right[2])
        if pair in existing:
            continue
        digest = sha256(json.dumps(pair).encode()).hexdigest()[:12]
        temporal.append(RelevantOperationGroup(
            "OG-time-" + digest, pair,
            grouping_reasons=("recorded_temporal_neighborhood_only",),
        ))
        existing.add(pair)
    # Prefer groups with a recorded temporal window, then keep the existing
    # evidence groups. Each selected operation is still represented in the
    # flat operation metadata list that the prompt serializes.
    groups = tuple((temporal + list(base.groups))[:32])
    selected = {operation_id for group in groups for operation_id in group.operation_ids}
    operations = tuple(item for item in base.operations if item.operation_id in selected)
    truncation = dict(base.truncation)
    if len(temporal) + len(base.groups) > len(groups):
        truncation["operation_groups_omitted"] = (
            truncation.get("operation_groups_omitted", 0)
            + len(temporal) + len(base.groups) - len(groups)
        )
    omitted = len(result.inventory.operations) - len(operations)
    if omitted:
        truncation["operations_omitted"] = max(truncation.get("operations_omitted", 0), omitted)
    return replace(base, operations=operations, groups=groups,
                   truncation=tuple(sorted(truncation.items())))


def input_coverage(reasoning_input: SemanticReasoningInput, result: PassiveDependencyResult
                   ) -> dict[str, object]:
    referenced = {observation_id for operation in reasoning_input.operations
                  for observation_id in operation.observation_ids}
    referenced.update(participant.observation_id
                      for correlation in reasoning_input.correlations
                      for participant in correlation.participants if participant.observation_id)
    uncertain = lambda status: status.startswith("ambiguous_") or status in {
        "temporal_overlap", "capture_order_only", "timestamp_completion_unknown",
        "entry_order_conflict",
    }
    ambiguous_total = sum(uncertain(item.status) for item in result.correlations)
    ambiguous_included = sum(uncertain(item.status) for item in reasoning_input.correlations)
    return {
        "operations_available": len(result.inventory.operations),
        "operations_included": len(reasoning_input.operations),
        "observations_available": len(result.inventory.observations),
        "observations_included": len(referenced),
        "observations_omitted": len(result.inventory.observations) - len(referenced),
        "ambiguous_relationships_available": ambiguous_total,
        "ambiguous_relationships_omitted": ambiguous_total - ambiguous_included,
        "truncation_reasons": dict(reasoning_input.truncation),
        "context_truncated": bool(reasoning_input.truncation),
    }
