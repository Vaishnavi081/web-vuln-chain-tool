"""Derive opaque response-to-request links from recorded interaction evidence."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
import json
import re

from evidence.records import OperationInventory


_VALUE_REF = re.compile(r"(?:R|VC)-[A-Za-z0-9_-]{1,64}\Z")
_LINK_ID = re.compile(r"(?:IL|DC)-[A-Za-z0-9_-]{1,64}\Z")
_SOURCES = {"response_json", "request_path_segment", "request_query_parameter"}


@dataclass(frozen=True)
class InteractionValueOccurrence:
    """A value location with a one-run opaque reference and request timing."""

    observation_id: str
    value_ref: str
    source: str
    location: str
    request_started_at: str
    request_completed_at: str


@dataclass(frozen=True)
class InteractionLink:
    link_id: str
    producer_operation_id: str
    consumer_operation_id: str
    producer_observation_id: str
    consumer_observation_id: str
    producer_location: str
    consumer_location: str
    value_ref: str
    capture_order_relation: str
    producer_completed_at: str
    consumer_started_at: str
    evidence_kind: str = "observed_value_flow"
    resource_identity_status: str = "not_established"

    def __post_init__(self):
        if not _LINK_ID.fullmatch(self.link_id) or not _VALUE_REF.fullmatch(self.value_ref):
            raise ValueError("interaction link IDs and value references must be opaque")
        producer_locations = self.producer_location.split(",")
        consumer_locations = self.consumer_location.split(",")
        consumer_is_supported = all(
            re.fullmatch(r"request_path_segment\[\d+\]", location)
            or re.fullmatch(r"request_query_parameter\[\d+\]", location)
            for location in consumer_locations
        )
        if (not all(location.startswith("response_json:") for location in producer_locations)
                or not consumer_is_supported):
            raise ValueError("interaction link must connect a response value to a request value")
        if self.evidence_kind != "observed_value_flow":
            raise ValueError("interaction links can establish value flow only")
        if self.resource_identity_status != "not_established":
            raise ValueError("value flow cannot establish resource identity")


@dataclass(frozen=True)
class InteractionLinkDerivation:
    links: tuple[InteractionLink, ...]
    diagnostics: dict[str, int]


def _timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("interaction timestamps must include a timezone")
    return parsed


def derive_response_to_path_links(
    inventory: OperationInventory,
    occurrences: tuple[InteractionValueOccurrence, ...]
    | list[InteractionValueOccurrence],
) -> InteractionLinkDerivation:
    """Link a unique completed response value to a later request value.

    Exact value recurrence alone is insufficient. A link is emitted only when
    one recorded response and one later request occurrence share an opaque value
    reference, belong to different operations on the same origin, and have
    non-overlapping request lifetimes. No route or field-name vocabulary is
    used to select the resource identifier.
    """
    observations = {item.observation_id: item for item in inventory.observations}
    operation_by_observation = {
        observation_id: operation
        for operation in inventory.operations
        for observation_id in operation.observation_ids
    }
    unique: dict[tuple[str, str, str, str], InteractionValueOccurrence] = {}
    for item in occurrences:
        if not isinstance(item, InteractionValueOccurrence):
            raise TypeError("interaction occurrences must be typed records")
        if item.source not in _SOURCES or not _VALUE_REF.fullmatch(item.value_ref):
            raise ValueError(
                "interaction occurrence has an invalid source or opaque reference"
            )
        if (
            not isinstance(item.location, str)
            or not item.location
            or len(item.location) > 200
        ):
            raise ValueError("interaction occurrence location is invalid")
        if item.source == "response_json" and not item.location.startswith(
            "response_json:"
        ):
            raise ValueError("response occurrence needs a response JSON location")
        if item.source == "request_path_segment" and not re.fullmatch(
            r"request_path_segment\[\d+\]", item.location
        ):
            raise ValueError("path occurrence needs a request path segment location")
        if item.source == "request_query_parameter" and not re.fullmatch(
            r"request_query_parameter\[\d+\]", item.location
        ):
            raise ValueError("query occurrence needs a request query parameter location")
        observation = observations.get(item.observation_id)
        operation = operation_by_observation.get(item.observation_id)
        if (
            observation is None
            or operation is None
            or observation.observation_mode != "recorded_transaction"
        ):
            raise ValueError(
                "interaction occurrence must cite a recorded bound observation"
            )
        if item.source == "response_json":
            response_path = item.location.removeprefix("response_json:")
            if response_path not in observation.response_fields:
                raise ValueError(
                    "response occurrence must cite an observed response field"
                )
        else:
            segment_index = int(
                item.location.removeprefix("request_path_segment[").removesuffix("]")
            )
            if segment_index >= len((observation.route_template or "").split("/")):
                raise ValueError(
                    "path occurrence segment is outside its route template"
                )
        started = _timestamp(item.request_started_at)
        completed = _timestamp(item.request_completed_at)
        if completed < started:
            raise ValueError("request completion cannot precede request start")
        key = (item.observation_id, item.value_ref, item.source, item.location)
        unique[key] = item

    by_reference: dict[str, list[InteractionValueOccurrence]] = {}
    for item in unique.values():
        by_reference.setdefault(item.value_ref, []).append(item)

    links: list[InteractionLink] = []
    ambiguous_reference_count = 0
    overlapping_or_unordered_pair_count = 0
    unrelated_or_same_operation_pair_count = 0
    for value_ref, records in sorted(by_reference.items()):
        producers = [item for item in records if item.source == "response_json"]
        consumers = [item for item in records if item.source != "response_json"]
        if not producers or not consumers:
            continue
        candidates = []
        for producer in producers:
            producer_operation = operation_by_observation[producer.observation_id]
            producer_completed = _timestamp(producer.request_completed_at)
            for consumer in consumers:
                consumer_operation = operation_by_observation[consumer.observation_id]
                consumer_started = _timestamp(consumer.request_started_at)
                if producer_operation.origin != consumer_operation.origin:
                    unrelated_or_same_operation_pair_count += 1
                    continue
                if producer_operation.operation_id == consumer_operation.operation_id:
                    unrelated_or_same_operation_pair_count += 1
                    continue
                if producer_completed > consumer_started:
                    overlapping_or_unordered_pair_count += 1
                    continue
                candidates.append(
                    (producer, consumer, producer_operation, consumer_operation)
                )
        if len(candidates) != 1:
            if len(candidates) > 1:
                ambiguous_reference_count += 1
            continue
        producer, consumer, producer_operation, consumer_operation = candidates[0]
        record = [
            value_ref,
            producer.observation_id,
            consumer.observation_id,
            producer.location,
            consumer.location,
        ]
        link_id = (
            "IL-"
            + sha256(json.dumps(record, separators=(",", ":")).encode()).hexdigest()[
                :16
            ]
        )
        links.append(
            InteractionLink(
                link_id=link_id,
                producer_operation_id=producer_operation.operation_id,
                consumer_operation_id=consumer_operation.operation_id,
                producer_observation_id=producer.observation_id,
                consumer_observation_id=consumer.observation_id,
                producer_location=producer.location,
                consumer_location=consumer.location,
                value_ref=value_ref,
                capture_order_relation="producer_before_consumer",
                producer_completed_at=producer.request_completed_at,
                consumer_started_at=consumer.request_started_at,
            )
        )

    return InteractionLinkDerivation(
        links=tuple(links),
        diagnostics={
            "occurrence_count": len(unique),
            "opaque_reference_count": len(by_reference),
            "derived_response_to_path_link_count": len(links),
            "ambiguous_reference_count": ambiguous_reference_count,
            "overlapping_or_unordered_pair_count": overlapping_or_unordered_pair_count,
            "unrelated_or_same_operation_pair_count": unrelated_or_same_operation_pair_count,
        },
    )
