# Week 2 execution plan

The corpus split, staffing, and scoring changes in
[week2-replan.md](week2-replan.md) supersede the original schedule below.

Week 1 is closed. Week 2 completes the primary incident cohort while the
expansion cohort is screened in parallel. Labels remain sealed from model
inputs.

Packet construction is governed by
[week2-extraction-protocol.md](week2-extraction-protocol.md). Three sources
must pass the pilot gate before the remaining primary packets are written.
The availability artifact is
[`research/evaluation/availability-table.json`](../research/evaluation/availability-table.json).
Its cells remain pending until a reviewer records source sections and reasons.
Validate edits with `research/evaluation/availability_schema.py`. Once the
cohort decision is made, freeze the table with a timestamp. Any later change
must be recorded as an amendment with a new source hash and access date.

## Cohorts

| Cohort | Scope | Week 2 state | Freeze |
| --- | --- | --- | --- |
| Primary | 10 incident sources, 40 repeated-measure packets | Extract, run diagnostics, adjudicate | End of Week 2 |
| Expansion | Benign behaviour, partial-evidence controls, unrelated co-occurrence | Identify and screen 6–10 sources, target at least two per missing category | Week 3 |

Expansion packets join evaluation only after extraction and adjudication. A
source is not counted merely because it appears in the register.

Each metric reports its own effective denominator. Incidents with unavailable
variants are excluded only from metrics that require those variants, and the
per-metric `n` is printed beside the result.

## Required sequence

1. Use the recorded single-rater design unless an independent reviewer is
   assigned before packet selection. The planned overlap is eight packets for
   extraction QC, and it is not reported as inter-rater reliability.
2. Run variant-availability screening across all ten sources. Extract and
   quality-check the three-source pilot using blind class selection. Continue
   only after the pilot construction checklist passes.
3. Extract the 40 primary packets using the neutral task and opaque packet-local
   pointers.
4. Run the memorization diagnostic on all 40 packets for every configured
   evaluation model. Store the verbatim
   response and one of `identified`, `not_identified`, or `ambiguous` in the
   sealed manifest. Do not remove identified cases.
5. Complete the primary adjudication pass. The second reviewer independently
   reviews at least eight packets, or sixteen if they commit to a 40% overlap.
6. Screen expansion sources in parallel. Record provenance and category
   eligibility before extracting any packet.
7. Freeze the primary cohort at the end of Week 2. Freeze the expanded cohort
   only after its Week 3 adjudication.

## Agreement reporting

For an eight-packet overlap, report raw agreement and the disagreement count.
Treat reliability statistics as descriptive because the subset is small. A
larger overlap may support a reliability estimate, but the overlap size and
denominator must be reported with it. Agreement is computed on the adjudicated
finding and relationship decisions separately.

## End-of-Week 2 acceptance criteria

- 10 primary sources have extracted packets and sealed adjudication records.
- 40 memorization diagnostic records exist.
- The second-reviewer overlap has a named reviewer, date, denominator, raw
  agreement, and disagreement list.
- Expansion candidates have provenance, category, and screening status.
- No model input contains a source URL, vendor name, incident date, or sealed
  label.
