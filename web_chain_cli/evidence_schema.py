"""Local inventory v2. Do not add these fields to retrieval or model input."""
from datetime import datetime, timezone

VERSION = 2
VERDICTS = {"expected_sharing", "needs_investigation", "unresolved"}
KINDS = {"browser": "kind", "scanner": "type", "page": None, "human_review": "verdict"}


def timestamp(value):
    """Accept epoch seconds or an explicitly zoned ISO timestamp."""
    try:
        if type(value) in (int, float):
            date = datetime.fromtimestamp(value, timezone.utc)
        elif isinstance(value, str):
            date = datetime.fromisoformat(value.removesuffix("Z") + ("+00:00" if value.endswith("Z") else ""))
            if date.tzinfo is None:
                return None
        else:
            return None
        return date.astimezone(timezone.utc).isoformat()
    except (ValueError, OverflowError, OSError):
        return None


def confidence(value):
    if type(value) in (int, float) and 0 <= value <= 1:
        return value
    if isinstance(value, str) and value.lower() in ("low", "medium", "high"):
        return value.lower()
    return None


def record(source, pointer, category, row, metadata):
    verdict = metadata.get("verdict") if category == "human_review" else None
    status = verdict if isinstance(verdict, str) and verdict in VERDICTS else "unknown"
    route = metadata.get("route_id")
    observation = metadata.get(KINDS[category]) if KINDS[category] else "page_snapshot"
    return dict(id=f"{source}#{pointer}", category=category, source=source, pointer=pointer,
                original_id=row.get("id"), metadata=metadata, raw_location=None,
                timestamp=timestamp(row.get("timestamp")), confidence=confidence(row.get("confidence")),
                resource=route if isinstance(route, str) and route else None,
                observation=observation if isinstance(observation, str) else None,
                review_status=status)


def validate(item):
    fields = ("id", "category", "source", "metadata", "timestamp", "confidence", "resource", "observation", "review_status",
              "pointer", "raw_location", "original_id")
    if (not isinstance(item, dict) or any(k not in item for k in fields)
            or not isinstance(item["source"], str) or not isinstance(item["category"], str)
            or item["category"] not in KINDS
            or not isinstance(item["metadata"], dict) or not isinstance(item["pointer"], str)):
        raise ValueError("Incomplete v2 evidence record")
    original = dict(id=item["original_id"], timestamp=item["timestamp"], confidence=item["confidence"])
    expected = record(item["source"], item["pointer"], item["category"], original, item["metadata"])
    if (any(item[k] != v for k, v in expected.items() if k != "raw_location")
            or (item["raw_location"] is not None and not isinstance(item["raw_location"], str))):
        raise ValueError("Inconsistent v2 evidence record")
