"""Defines the Hypothesis structure -- a candidate exploit chain proposed
by the reasoning module, before it's been validated against the real target."""

from dataclasses import dataclass, field


@dataclass
class Hypothesis:
    chain_type: str                # one of config.settings.CHAIN_TYPES
    findings_used: list[dict]      # which normalized findings this draws on
    reasoning: str                 # the LLM's explanation of the theory
    steps: list[dict] = field(default_factory=list)
    # steps example: [{"method": "GET", "path": "/rest/user/whoami",
    #                   "headers": {"Authorization": "Bearer <token>"},
    #                   "body": null}]

    validated: bool | None = None  # None = not yet checked, True/False after validation.py runs

    # ── New fields for confidence-based scoring ──────────────────────
    confidence: float = 0.0        # LLM-assessed confidence (0.0 – 1.0)
    source: str = "fallback"       # "llm", "fallback", or "llm+fallback" (hybrid)
    fallback_steps: list[dict] = field(default_factory=list)  # curated fallback steps (kept for retry)
    extracted_context: dict = field(default_factory=dict)     # captured variables/tokens from execution
    # Non-secret identity facts carried from a prior authenticated workflow.
    principal_context: dict = field(default_factory=dict)
    # Runtime-only candidate values. Hypothesis.to_dict deliberately excludes
    # this field so credentials cannot enter prompts, logs, or report JSON.
    runtime_secrets: dict = field(default_factory=dict, repr=False)

    status: str = "pending"
    validation_reason: str = ""
    evidence: list[dict] = field(default_factory=list)
    oracle_evidence: list[dict] = field(default_factory=list)
    # Explain which observations the in-memory RAG retriever supplied to the
    # model.  This is provenance, not evidence and never contains raw bodies.
    rag_context: dict = field(default_factory=dict)
    # Human decisions are stored separately from machine validation status.
    human_review: dict = field(default_factory=dict)
    # Bounded model decisions made from validation observations.
    react_trace: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        """Serialise to a plain dict for JSON export / logging."""
        from validation.evidence import evidence_assessment, has_partial_evidence, sanitize_assertions
        from reasoning.proposals import family_proposal
        from validation.principal_controls import principal_summary
        assessment = evidence_assessment(self.evidence, status=self.status)
        if self.status == "confirmed":
            outcome = "confirmed"
        elif has_partial_evidence(self.evidence) and self.status not in {"pending", "inconclusive"}:
            outcome = "partial"
        elif self.status in {"observed", "suspected"}:
            outcome = "observed"
        elif self.status == "inconclusive":
            outcome = "inconclusive"
        else:
            outcome = "failed"
        review_status = self.human_review.get("status") if isinstance(self.human_review, dict) else None
        if review_status in {"rejected", "deferred"}:
            outcome = "not_validated_by_review"
        automated_review = isinstance(self.human_review, dict) and (
            review_status in {"approved_automated", "held_automated", "approved_tier_a_auto"}
            or str(self.human_review.get("approval_mode", "")).startswith("automatic")
        )
        return {
            "chain_type": self.chain_type,
            "proposal": family_proposal(self),
            "findings_used": self.findings_used,
            "reasoning": self.reasoning,
            "steps": self.steps,
            "validated": self.validated,
            "status": self.status,
            "outcome": outcome,
            "validation_reason": self.validation_reason,
            "evidence": self.evidence,
            "oracle_evidence": self.oracle_evidence,
            "confidence": self.confidence,
            "source": self.source,
            "extracted_context": self.extracted_context,
            "principal_context": principal_summary(self.principal_context),
            "assertion_strengths": sanitize_assertions(assessment["assertions"]),
            "evidence_grade": assessment["grade"],
            "verification_state": assessment["verification_state"],
            "evidence_review_requirements": assessment["review_requirements"],
            "rag_context": self.rag_context,
            "human_review": {} if automated_review else self.human_review,
            "validation_control": self.human_review if automated_review else {},
            "react_trace": self.react_trace,
        }
