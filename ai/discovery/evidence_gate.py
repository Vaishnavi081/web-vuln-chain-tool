"""Local evidence gate for proposed workflow direction in a recorded HAR."""

from __future__ import annotations

from datetime import datetime, timedelta
import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from evidence.passive_dependencies import PassiveDependencyResult


_FIXTURE_SPECS = Path(__file__).resolve().parents[2] / "data/ai_discovery_v1/fixture_api_specs.json"


def _values(value):
    if isinstance(value, dict):
        for child in value.values():
            yield from _values(child)
    elif isinstance(value, list):
        for child in value:
            yield from _values(child)
    elif isinstance(value, (str, int)) and not isinstance(value, bool):
        yield str(value)


def _body(text):
    try:
        return json.loads(text) if isinstance(text, str) else None
    except (ValueError, TypeError):
        return None


def _start(entry):
    try:
        return datetime.fromisoformat(entry["startedDateTime"].replace("Z", "+00:00"))
    except (KeyError, ValueError, TypeError, AttributeError):
        return None


def _completed(entry):
    start = _start(entry)
    duration = entry.get("time")
    if start is None or type(duration) not in (int, float) or not 0 <= duration <= 86_400_000:
        return None
    return start + timedelta(milliseconds=duration)


def _request_values(entry):
    request = entry.get("request", {})
    values = set()
    try:
        values.update(value for items in parse_qs(urlsplit(request.get("url", "")).query).values()
                      for value in items)
        values.update(segment for segment in urlsplit(request.get("url", "")).path.split("/") if segment)
    except ValueError:
        pass
    post = request.get("postData") or {}
    values.update(_values(_body(post.get("text"))))
    values.update(str(item["value"]) for item in post.get("params", [])
                  if isinstance(item, dict) and "value" in item)
    return values


def _response_values(entry):
    content = entry.get("response", {}).get("content", {})
    return set(_values(_body(content.get("text"))))


def _json_locations(value, prefix=""):
    if isinstance(value, dict):
        for key, child in value.items():
            yield from _json_locations(child, prefix + "/" + str(key))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _json_locations(child, prefix + "/" + str(index))
    elif isinstance(value, (str, int)) and not isinstance(value, bool):
        yield str(value), prefix or "/"


def _response_locations(entry):
    return list(_json_locations(_body(entry.get("response", {}).get("content", {}).get("text"))))


def _request_locations(entry):
    request = entry.get("request", {})
    url = urlsplit(request.get("url", ""))
    found = [(value, "query/" + key) for key, values in parse_qs(url.query).items()
             for value in values]
    found.extend((part, "path/" + str(index)) for index, part in enumerate(url.path.split("/")) if part)
    post = request.get("postData") or {}
    found.extend((value, "json" + location) for value, location in _json_locations(_body(post.get("text"))))
    found.extend((str(item["value"]), "form/" + str(item.get("name", "")))
                 for item in post.get("params", []) if isinstance(item, dict) and "value" in item)
    return found


def _controlled_fixture(record):
    """Evaluate a local pure fixture; no HTTP request or production target."""
    if record.get("fixture") != "resource_lookup":
        return False
    produced = record.get("produced_value")
    varied = record.get("varied_value")
    if not isinstance(produced, str) or not isinstance(varied, str) or produced == varied:
        return False
    resources = {produced: {"ok": True}}
    def consume(reference):
        return resources.get(reference, {"ok": False})
    baseline, variation = consume(produced), consume(varied)
    if baseline == variation:
        return None
    return {"fixture": "resource_lookup", "baseline_observation": baseline,
            "varied_observation": variation, "input_varied": True}


def _independent_support(records, source_ref, target_ref, source_location,
                         target_location, value, allow_controlled_fixture,
                         source_route, target_route):
    for record in records:
        if (record.get("producer_observation_id") != source_ref
                or record.get("consumer_observation_id") != target_ref
                or record.get("producer_location") != source_location
                or record.get("consumer_location") != target_location):
            continue
        if record.get("kind") == "documented_dataflow" and record.get("document_ref"):
            specs = json.loads(_FIXTURE_SPECS.read_text(encoding="utf-8"))
            spec = specs.get(record["document_ref"])
            if spec == {"producer_route": source_route, "consumer_route": target_route,
                        "producer_location": source_location,
                        "consumer_location": target_location}:
                return "structural_dependency", "documented", None
        if (allow_controlled_fixture and record.get("kind") == "controlled_fixture"
                and record.get("produced_value") == value
                and (trace := _controlled_fixture(record))):
            return "causal_dependency", "controlled", trace
    return None, None, None


def _context(item):
    return (item.principal_ref, item.session_ref)


def assess_proposed_pair(path: Path, result: PassiveDependencyResult,
                         source_operation_id: str, target_operation_id: str,
                         evidence_refs: tuple[str, ...] = (),
                         support_records: tuple[dict, ...] = (),
                         *, allow_controlled_fixture: bool = False) -> dict:
    """Check exact recurrence, temporal direction and competing producers.

    Supported means a bounded value handoff has independent local evidence.
    It does not establish resource identity or application meaning.
    """
    entries = json.loads(path.read_text(encoding="utf-8")).get("log", {}).get("entries", [])
    observations = {item.source_reference: item for item in result.inventory.observations}
    operation_by_observation = {observation_id: operation.operation_id
                                for operation in result.inventory.operations
                                for observation_id in operation.observation_ids}
    rows = []
    for index, entry in enumerate(entries):
        observation = observations.get(f"HAR-{index:04d}")
        if observation and observation.observation_id in operation_by_observation:
            rows.append((index, entry, observation,
                         operation_by_observation[observation.observation_id]))
    source_rows = [row for row in rows if row[3] == source_operation_id]
    target_rows = [row for row in rows if row[3] == target_operation_id]
    context_relation = "unknown"
    if source_rows and target_rows:
        source_context, target_context = _context(source_rows[0][2]), _context(target_rows[0][2])
        if any(source_context) and any(target_context):
            context_relation = "shared" if source_context == target_context else "distinct"
    reasons = set()
    explanations = set()
    supported = False
    evidence_level = "none"
    evidence_provenance = None
    controlled_trace = None
    candidate_producers = set()
    matching_occurrences = 0
    for source_index, source, source_observation, _ in source_rows:
        if source_observation.observation_id not in evidence_refs:
            continue
        produced = _response_values(source)
        for _, target, target_observation, _ in target_rows:
            if target_observation.observation_id not in evidence_refs:
                continue
            shared = produced & _request_values(target)
            for value in shared:
                candidate_producers.update(row[0] for row in rows
                                           if value in _response_values(row[1]))
                matching_occurrences = max(matching_occurrences, sum(
                    value in _response_values(row[1]) or value in _request_values(row[1])
                    for row in rows
                ))
                source_locations = [location for found, location in _response_locations(source)
                                    if found == value]
                target_locations = [location for found, location in _request_locations(target)
                                    if found == value]
                for source_location in source_locations:
                    for target_location in target_locations:
                        explanations.add((source_location, target_location))
                evidence_level = "value_recurrence"
                completed, started = _completed(source), _start(target)
                if completed is None or started is None:
                    reasons.add("TIMING_UNKNOWN")
                    continue
                if completed >= started:
                    source_started = _start(source)
                    reasons.add("TEMPORAL_REVERSE" if source_started and source_started > started
                                else "TEMPORAL_OVERLAP_OR_REVERSE")
                    continue
                evidence_level = "temporal_handoff"
                competitors = [row for row in rows if row[0] != source_index
                               and value in _response_values(row[1])
                               and (_completed(row[1]) is None or _completed(row[1]) < started)]
                if competitors:
                    # A distinct recorded context can disambiguate only when
                    # the selected producer and consumer share a complete
                    # principal/session reference.
                    source_context = _context(source_observation)
                    target_context = _context(target_observation)
                    if (not all(source_context) or source_context != target_context
                            or any(not all(_context(row[2]))
                                   or _context(row[2]) == target_context for row in competitors)):
                        reasons.add("COMPETING_PRODUCERS")
                        continue
                for source_location in source_locations:
                    for target_location in target_locations:
                        level, provenance, trace = _independent_support(
                            support_records, source_observation.observation_id,
                            target_observation.observation_id, source_location,
                            target_location, value, allow_controlled_fixture,
                            urlsplit(source["request"]["url"]).path,
                            urlsplit(target["request"]["url"]).path,
                        )
                        if level:
                            supported = True
                            evidence_level, evidence_provenance = level, provenance
                            controlled_trace = trace
                if not supported:
                    reasons.add("NO_INDEPENDENT_DEPENDENCY_EVIDENCE")
    if supported:
        state = "supported"
        reasons.add("EXACT_TEMPORAL_HANDOFF")
    elif reasons:
        state = "rejected" if reasons == {"TEMPORAL_REVERSE"} else "unresolved"
    elif not source_rows or not target_rows:
        state = "invalid"
        reasons.add("UNKNOWN_OPERATION")
    elif not evidence_refs or not any(row[2].observation_id in evidence_refs for row in source_rows) or not any(row[2].observation_id in evidence_refs for row in target_rows):
        state = "invalid"
        reasons.add("UNCITED_ENDPOINT_OBSERVATION")
    else:
        state = "rejected"
        reasons.add("NO_MATCHING_HANDOFF")
    return {"state": state, "reason_codes": sorted(reasons),
            "evidence_level": evidence_level, "evidence_provenance": evidence_provenance,
            "candidate_location_pairs": [list(item) for item in sorted(explanations)],
            "competing_explanation_count": len(explanations),
            "candidate_producer_count": len(candidate_producers),
            "value_characterization": (
                "repeated_in_capture" if matching_occurrences > 2
                else "uniqueness_unknown" if matching_occurrences else "no_matching_value"
            ),
            "controlled_fixture_trace": controlled_trace,
            "context_relation": context_relation}
