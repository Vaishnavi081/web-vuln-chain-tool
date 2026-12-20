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
exposure in this round, and no known-ground-truth chain fixture is available.
Future work therefore requires a fresh source cohort and the documented
annotation procedure for a labelled chain fixture. Until then, the protocol,
its correction history, and its explicit limitations are the result.
