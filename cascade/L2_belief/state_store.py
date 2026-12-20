"""Small per-run fact store with explicit three-valued queries."""
from collections import Counter

from cascade.L2_belief.facts import BeliefFact, TruthValue


class BeliefStore:
    def __init__(self):
        self._facts: dict[tuple[str, str], BeliefFact] = {}

    def add(self, fact: BeliefFact) -> None:
        if not isinstance(fact, BeliefFact):
            raise TypeError("BeliefStore accepts BeliefFact records only")
        self._facts[(fact.subject, fact.predicate)] = fact

    def query(self, subject: str, predicate: str) -> BeliefFact | None:
        return self._facts.get((subject, predicate))

    def for_subject(self, subject: str) -> list[BeliefFact]:
        return sorted((fact for (key, _), fact in self._facts.items() if key == subject),
                      key=lambda fact: fact.predicate)

    def facts(self) -> list[BeliefFact]:
        return sorted(self._facts.values(), key=lambda fact: (fact.subject, fact.predicate))

    def counts(self) -> dict[str, int]:
        counts = Counter(fact.truth.value for fact in self._facts.values())
        return {truth.value: counts[truth.value]
                for truth in (TruthValue.TRUE, TruthValue.FALSE, TruthValue.UNKNOWN)}

    def to_dict(self) -> dict:
        return {"schema_version": 1, "truth_counts": self.counts(),
                "facts": [fact.to_dict() for fact in self.facts()]}
