"""Typed facts and provenance references; fact records never carry secret values."""
from dataclasses import dataclass
from enum import Enum


class TruthValue(str, Enum):
    TRUE = "true"
    FALSE = "false"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class Provenance:
    source: str
    record_id: str | None = None
    field: str | None = None

    def to_dict(self) -> dict:
        return {key: value for key, value in {
            "source": self.source, "record_id": self.record_id, "field": self.field,
        }.items() if value is not None}


@dataclass(frozen=True, slots=True)
class BeliefFact:
    subject: str
    predicate: str
    truth: TruthValue
    provenance: tuple[Provenance, ...]
    explanation: str

    @property
    def fact_id(self) -> str:
        return f"{self.subject}:{self.predicate}"

    def to_dict(self) -> dict:
        return {
            "id": self.fact_id,
            "subject": self.subject,
            "predicate": self.predicate,
            "truth": self.truth.value,
            "provenance": [item.to_dict() for item in self.provenance],
            "explanation": self.explanation,
        }
