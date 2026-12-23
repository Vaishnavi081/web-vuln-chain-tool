"""Opt-in, evidence-bounded semantic discovery.

The :mod:`ai` package is deliberately separate from the legacy scanner
reasoning client.  It consumes the normalized evidence inventory and returns
inferred proposals; it never turns a model response into an observed
relationship or an executable validation plan.
"""

from ai.config import AIConfig, config_from_env
from ai.reasoning import (
    SemanticDiscoveryResult,
    SemanticReasoner,
    build_reasoning_input,
    run_semantic_discovery,
    verify_proposal,
)
from ai.schemas import (
    SemanticProposal,
    SemanticReasoningInput,
    ProposalVerification,
    SchemaValidationError,
    parse_semantic_response,
)

__all__ = [
    "AIConfig",
    "ProposalVerification",
    "SchemaValidationError",
    "SemanticDiscoveryResult",
    "SemanticProposal",
    "SemanticReasoner",
    "SemanticReasoningInput",
    "build_reasoning_input",
    "config_from_env",
    "parse_semantic_response",
    "run_semantic_discovery",
    "verify_proposal",
]
