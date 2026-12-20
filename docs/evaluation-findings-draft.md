This draft reports a completed development pilot and a deferred evaluation
candidate. Five adjudicated development packets and one candidate with seven
inspectable assessment attempts provide the evidence. The candidate remains
unadjudicated, unsealed and unscored. Human adjudication is
[deferred until 2027-01-02](../research/evaluation/acquisition-sources/packet-7e29-r2-deferral.json)
because no human adjudicator is assigned. These observations concern retrospective
relationship assessment of supplied excerpts. Live vulnerability-chain discovery
performance has not been measured by this exercise.

The CLI implements a three-record packet contract, frozen assessment
instructions, citation checks, report hashes, source provenance and an append-only
human review workflow. Local tests and saved development runs exercise those
components. Software checks do not establish the semantic correctness of model
reasoning. The fresh-candidate review path has no completed human adjudication.

The frozen assessment uses Groq openai/gpt-oss-20b with prompt SHA-256
d10e7c8ad7e727aa625782ccb11abd37a0957ee9243cc4e3c725dd8eb948b4fc.
The full instructions expressly require citations from F1, F2 and E1.
They state, "Cite exact nonempty substrings from F1, F2 and E1." The local
prompt-coverage audit verified this wording against the assembled instructions
and frozen hash. This establishes that citation coverage was instructed.
It does not establish that the prompt is optimal or that another prompt
would produce the same behavior.

The development pilot has five packets from five source groups. Decisions were
supplied by the user and entered by the assistant. The recorded design is
single-authority human adjudication with AI-assisted extraction and review
preparation. No independent second human extractor or adjudicator was assigned,
and no independent overlap review was completed. The records do not establish
that extraction and adjudication were both performed by the same human.
The five-packet pilot provides case descriptions and no inter-rater reliability
estimate. Each single-negative result has a denominator of one.

| Development measure | Groq | Always-enables baseline |
| --- | --- | --- |
| Dependency class matches | 2/2 | 2/2 |
| Co-occurrence false positives | 0/1 | 1/1 |
| Incomplete-bridge false positives | 1/1 | 1/1 |
| Scope-separation false positives | 0/1 | 1/1 |

The LastPass development packet documents an over-claim under the supplied
adjudication. Okta and Codecov account for the two dependency matches. Drupal
and npm account for the co-occurrence and scope-separation results. npm required
two assessment attempts, one of which passed citation checks. npm is development
data and is excluded from fresh-candidate counts. Adding its two attempts to
the seven preserved Django attempts yields nine attempts across different
provenance and validator conditions. Such a total does not describe a held-out
cohort.

The Django candidate concerns two availability weaknesses in one release
announcement. Exact source snapshots, extracted text, offsets and packet hashes
are saved. Revision r2 removes the second entry's trailing credit and severity.
Human adjudication of r2 is deferred. Its proposed variant label is
cooccurrence_only and its provisional expected relationship class is co_occurs.
Neither is a completed human adjudication decision.

| Django revision | Preserved attempts | Proposed classes | Original-validator acceptance |
| --- | --- | --- | --- |
| r1, exact-match v1 | 3 | co_occurs 3 | 0/3 |
| r2, whitespace-normalized v2 | 4 | co_occurs 3, unknown 1 | 0/4 |

An earlier r1 failure lacks its original response and is excluded from these
inspectable-response counts. It remains recorded in provenance. Six co_occurs
proposals and one unknown proposal are descriptive observations against a
provisional expected relationship class. No scored replication of a pilot
finding is available because the fresh candidate produced zero qualifying
citation-valid assessments. Human ground truth remains unassigned.

The r1 failures differ. One quote omitted intervening words. One response
passes a retrospective v2 check because its only quoting differences are
whitespace. Another response has whitespace differences and lacks F1/F2
citations. All four r2 responses lack F1/F2 citation coverage despite the
explicit instruction. The unknown proposal also cited only E1. Coverage failed
for both proposed classes observed on r2. These attempts do not establish
statistical independence between classification and citation compliance.
This establishes a compliance failure on this candidate
under the observed conditions. Its frequency across unfamiliar packets and
other models remains unmeasured.

Citation v2 collapses whitespace runs before contiguous substring checking.
It retains record-identity and coverage requirements and rejects omitted
intervening words. The original quotes and records remain saved. Historical
rechecks are diagnostic-only. The follow-up plan, recorded after initial
observations and before three additional r2 calls, permits only fresh,
citation-compliant r2 responses to qualify for later scoring. Citation-invalid
outputs do not contribute classification accuracy. The plan is an exploratory
follow-up decision, rather than an original pre-registration. The citation
coverage requirement predates these outcomes in the frozen prompt and
validator. The later decision makes its consequence for scoring explicit.
That timing remains disclosed. An existing output requirement alone does not
prove that every subsequent scoring choice was pre-registered.

Both Django revisions received source-identification diagnostics classified as
identified. Visible CVEs and function names reveal the source. Recognition is
a covariate and does not establish training-data memorization. Packet amendments
invalidate earlier diagnostics; r2 has its own completed diagnostic.

Zero eligible same-pair four-variant groups have been established in the
acquired material. Specificity-constrained precision is therefore not
computable for this corpus. The bounded convenience screen, which includes
excluded browser-software advisories and correlated CVEs, cannot establish
that such groups are absent from the wider security literature.

The present disposition is a protocol and limitations report based on the
existing records. All current sources are development-only: the Django packet
was revised after observed citation failures, and AA25-022A was named and
quoted before packet extraction. No held-out web-application source exists in
this round. Zero qualifying fresh assessments and deferred human adjudication
prevent scored held-out results. Model-wide citation failure,
generalization, operational exploit synthesis performance and population
accuracy claims remain unsupported. Further automatic retries are stopped.

Human adjudication establishes the packet's variant label and expected
relationship class independently of model output. It can be completed even
if every assessment fails citation validation. Scoring requires both human
ground truth and a qualifying citation-valid assessment under the recorded
selection rule. An adjudicated packet with no qualifying assessment supplies
a ground-truth label and contributes no model score. The current candidate
has neither completed human adjudication nor a qualifying assessment.

For the manuscript introduction, the proposed contribution is an auditable
evidence-relationship assessment protocol and the bounded observations it
exposed, including the LastPass over-claim under the transfer-point rubric.
The discussion must retain the small denominators, development exposure,
prompt sensitivity and scoring-rule timing. Before submission, the human
researcher must supply a verified author name or role for adjudication
attribution, and document links must be checked in the submission format.

Supporting records are the
[pilot scores](../research/evaluation/pilot-baseline-results.json),
[availability table](../research/evaluation/availability-table.json),
[citation compliance summary](../research/evaluation/acquisition-sources/packet-7e29-compliance-summary.json),
[prompt audit](../research/evaluation/acquisition-sources/packet-7e29-prompt-coverage-audit.json)
and [r2 provenance](../research/evaluation/acquisition-sources/packet-7e29-r2.provenance.json).
