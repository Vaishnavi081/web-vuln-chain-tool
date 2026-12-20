# Week 2 corpus replan

The existing ten outage documents are development material. Complete their
availability screening, then use at most three suitable sources for a pilot.
The forty slots remain proposals. The full forty-packet outage pass is retired.

The security candidate list is in
[security-candidates.json](../research/evaluation/security-candidates.json).
Eight titles have been located. Source existence alone does not establish
two distinct weaknesses, a supported dependency, variant availability, or
independence from previous project work. Storm-0558 was already used and is
development-only. The target remains eight to ten eligible security sources.

One article can report several incidents. SRC04 concerns October 21, 2018.
SRC09 reports four February 2020 events. SRC07 reports two independent events.
Keep provenance at document level, assign incident groups during screening,
and keep related incidents and source derivatives in the same evaluation split.
The effective incident count is pending that grouping.

Extraction and adjudication currently have no assigned independent reviewer.
The design is single-extractor and single-rater. Independent overlap is zero.
The planned Groq model is openai/gpt-oss-20b. Its availability and diagnostic
results remain unverified for this cohort.

## Scoring

The local scorer runs with an adjudicated JSON array containing incident_id,
variant, expected, and predicted fields per packet:

```bash
python -m research.evaluation.relationship_scores path/to/adjudicated-predictions.json
```

It prints dependency class accuracy, negative-variant false-positive rates,
unknown responses on insufficient-bridge packets, complete-incident accuracy,
per-incident correctness vectors, and over-claim counts. Every rate carries a
numerator and denominator. Missing variants remain null in correctness vectors.
The always-enables baseline uses the identical rows. Adjudicated unknown is a
class label; missing or unresolved adjudication must be withheld from scorer
input and reported in coverage counts.

All-positive dependency packets cannot establish binary precision across
incidents. Negative-variant performance supplies discrimination evidence.
The complete-incident metric requires all four variants and exact class matches.
Historical Week 1/2 schedules and metric text are superseded by this replan
where they conflict. No cohort has been frozen or adjudicated under this plan.
