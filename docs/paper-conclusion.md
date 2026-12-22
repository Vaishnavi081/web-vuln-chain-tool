# Conclusion

This work delivers an auditable protocol for assessing relationships between
web vulnerability findings: typed evidence claims, minimum-support rules,
source-grouped variants, citation and provenance checks, contamination
diagnostics, human review, and a graph that keeps candidate structure separate
from verified exploit relationships. The development records show why those
boundaries matter: incomplete evidence can be over-claimed, citation coverage
can fail even when a relationship label looks plausible, corpus construction
can make specificity metrics undefined, and classifier or graph bugs can
produce attractive but unsupported paths. These are diagnostic findings, not
population estimates. No held-out web-application source survived development
exposure in this round. A later local Basket IDOR E1 positive-control replay
recovers one known path, but its case-specific annotations were authored after
the outcome was known and provide no negative controls. Future work therefore
requires a fresh source cohort and the documented annotation procedure for an
independently labelled chain fixture. The protocol, its correction history,
and its explicit limitations remain the paper's result.
