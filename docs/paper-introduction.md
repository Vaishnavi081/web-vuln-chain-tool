# Introduction

Web scanners produce many useful findings, but a list of findings does not say
whether one finding supplies the state, privilege, token, or data required by
another. A relationship assessment can therefore fail in two directions: it can
miss a documented dependency, or it can turn co-occurrence into a causal chain
claim. For practical review, a proposed relationship must identify the evidence
that supports it and the uncertainty that remains.

This project studies five questions: what each finding establishes; what it
does not establish; whether two findings are related; whether the evidence is
missing, contradictory, or incomplete; and what a human reviewer can approve.
The system treats these as evidence and adjudication questions before treating
them as graph-search questions.

The contribution is an evidence-grounded relationship-analysis methodology for
web vulnerability findings. It combines a typed finding and relationship
taxonomy with minimum-support rules, a four-variant evaluation protocol, a
frozen assessment prompt, exact citation validation, source and prompt hashes,
a memorization diagnostic, and human adjudication. Its offline graph uses
co-occurrence, class-based hypotheses, and reviewed capability/precondition
matches to produce candidate paths while refusing to label structural edges as
verified `enables` relationships.

Unlike ChainAgent and TAILOR, which search or plan over exploit capabilities,
this work evaluates whether supplied evidence supports a relationship before
any chain-search claim and keeps structural graph edges distinct from verified
dependency edges. The system performs no active exploitation, sends no probes
to targets, and generates no exploit payloads.

The saved development records expose concrete failure modes: an incomplete
bridge was over-claimed, fresh responses failed required citation coverage, the
available corpus did not contain an eligible same-pair four-variant group, and
classifier and duplicate-edge bugs were caught and corrected. The local fixture
correction followed `0 → 2 → 0` candidate paths after unsupported labels were
introduced and then removed. These are bounded observations, not population
rates.

The paper describes the system and protocol, reports the saved pilot findings,
and states the limitations of the current evidence. A later local Basket IDOR
E1 positive-control replay exercises exact capability composition on one
known path. Its annotations were authored after the outcome was known, so it
does not provide independent discovery evidence. An external benchmark case
with blind annotations and negative examples remains pending.
