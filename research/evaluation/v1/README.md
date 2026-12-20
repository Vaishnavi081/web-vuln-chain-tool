# Historical incident review dataset v1

Six first-party incident accounts, twelve English packets. The unit of evaluation is the incident pair. Sources and section locators are in [the local scoring key](scoring/key.json). Treat the key as evaluator-only. It sits outside the packet directory and is readable by anyone with repository access.

Each packet contains two fixed findings and one event excerpt paraphrased for the study. The positive supplies a documented connection. The matched negative retains the same findings and substitutes a constructed observation based on other reported details, withholding the event-level connection. A negative represents insufficient evidence in the packet. It makes no claim that the relationship was absent in production.

The positive label means flag for human assessment. The negative label means abstain. A reviewer should also check the explanation against the required link and limits in the key. An accurate decision can still have unsupported reasoning.

## Evaluation protocol

Freeze the model, prompt, retrieval settings and packet hashes before opening the key. From the project root with the CLI environment active, the following commands run live reviews and then score them locally.

    python research/evaluation/v1/run.py reports/incident-v1-run1
    python research/evaluation/v1/score.py reports/incident-v1-run1

The runner uses a fresh output directory and random order, calling each packet in a separate process. Only the three fields enter the model context. Keep each pair together in any future split. Score both decisions correctly for pair success. Missing and invalid outputs remain visible and fail the pair. The scorer verifies input hashes, report context, decisions and event quotations. Explanation quality requires manual scoring.

## Scope

These cases were absent from the checked development case inventory. The labels were assigned from the accounts by the dataset author and await independent adjudication. Public incidents may appear in model training. The handcrafted observations, small sample, and shared incident language limit generalization. This evaluates retrospective evidence sufficiency with supplied findings. It cannot measure automatic finding discovery, multi-vulnerability exploitation, or retrieval from a large collection.

## Phase 7 comparison

Run from the repository root with the semantic extra and Groq configured. The first command sends 60 independent requests. Reuse the same directory to resume an interrupted run or choose a fresh directory for a replication. The second command is local.

    python -m research.evaluation.v1.phase7 reports/phase7-live
    python -m research.evaluation.v1.compare reports/phase7-live > reports/phase7-live/results.json

This experiment isolates the effect of supplemental guidance on a short structured decision. It uses a common classification prompt separate from the verbose dependency-review command. Every request includes the full F1, F2 and E1. LLM-only receives an empty guidance list. The other methods use all three fields as one query over twelve author-written review notes. Each selects up to two positive-scoring notes using the project's ranker. Hybrid combines BM25 and semantic ranks. The notes are advice, not additional evidence. No labels, packet filenames, scores, paired examples or source references go to Groq.

The runner saves protocol.json before inference with the full inputs, order, prompt and retrieval choices. Each successful response is checkpointed. Use the comparison output to inspect individual errors and pair outcomes. Flag is positive. Precision is TP/(TP+FP), recall is TP/(TP+FN) and F1 is 2TP/(2TP+FP+FN). Undefined ratios and incomplete runs return null. Both decisions must be correct for pair credit. Quotation checks verify text inclusion, not reasoning quality. One pass over six pairs cannot establish superiority or measure retrieval of missing evidence.

### Joint contribution rerun

The benchmark and the historical dependency-review command now share a rule for direct dependencies and joint contributions. The event must show how the findings interacted. A shared symptom alone remains insufficient. The short benchmark prompt and the full CLI output contract remain distinct.

    python -m research.evaluation.v1.phase7 reports/phase7-joint-v2
    python -m research.evaluation.v1.compare reports/phase7-joint-v2 > reports/phase7-joint-v2/results.json

Compare against the archived reports/phase7-live run. The original prompt is in that run's protocol.json. The joint prompt was informed by earlier errors on these same packets. Treat this comparison as a regression test even though the inference requests remain label-blind. A new held-out sample is required for an independent estimate.

The earlier prompt-only attempt in reports/phase7-joint stopped at the provider quota. The v2 experiment changes both prompt and schema. It requests an outcome and a role for each finding before the decision. Keep the two runs separate.
