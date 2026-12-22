# Abstract

Web vulnerability scanners report findings, but do not establish whether one
finding supplies the state, privilege, token, or data required by another. We
ask five questions: what each finding establishes, what it leaves unproven,
whether two findings are related, whether the evidence is incomplete or
contradictory, and what a human reviewer can approve. We build an
evidence-grounded relationship-analysis methodology consisting of a typed
finding and relationship taxonomy with minimum-support rules, a source-grouped
four-variant protocol, a frozen assessment prompt, exact citation validation,
provenance and prompt hashes, a memorization diagnostic, and append-only human
adjudication. An offline graph emits co-occurrence and candidate hypothesis
edges but never labels them as verified `enables` relationships.

Applied to development data, the protocol exposed four bounded negative
findings: an incomplete bridge was over-claimed in the pilot; fresh Django
assessments failed required citation coverage; the acquired corpus contained
zero eligible same-pair four-variant groups; and classifier, label, and
duplicate-edge corrections were required and caught by audit. The integration
loop was demonstrated end-to-end on a synthetic fixture, with execution
disabled. All current sources were discussed during development, so no held-out
web-application source exists in this round and held-out metrics are not
computable. The paper's evaluation performed no active exploitation, target
probing, or exploit-payload generation. A later local Basket IDOR E1
positive-control replay exercises capability search on one known path. Its
annotations were written after the outcome was known and do not add a held-out
result to this paper. The contribution is the auditable protocol and the
failure modes it makes visible, not a claim of broad chain discovery.
