"""Agentic / RAG reasoning layer — drop-in replacement for react_loop.generate_hypotheses.

The two live automated families are routed through deterministic chain
contracts before model generation. RAG and model-authored steps remain for
other catalog families used through the research API, outside the live
limited-scope pipeline.

Design goals
------------
1. **Real retrieval, not keyword counting.**  Uses TF-IDF (via scikit-learn, which is already
   installed) to represent each Finding as a sparse vector and retrieves the top-K most
   semantically related findings per chain definition.  This beats the previous bag-of-words
   intersection approach because TF-IDF down-weights common security terms that appear in
   every finding (e.g. "endpoint", "status", "http") and promotes discriminating terms that
   actually distinguish one vulnerability class from another (e.g. "redirect", "ssrf", "jwt").

2. **Fallback steps are preserved for research families.**  The original react_loop builds curated
   _get_fallback_hypotheses() per chain type.  The previous agentic_loop discarded those,
   silently breaking the validator's primary/backup mechanism.  This version always attaches
   the curated fallback steps to every Hypothesis, exactly as react_loop does.

3. **Same Hypothesis schema.**  Steps, fallback_steps, confidence, source, reasoning — all
   fields are populated identically to react_loop so the validator (validate_all) works
   without any changes.

4. **Toggle semantics.**  AGENTIC_RAG_ENABLED=false (default) → proxy to react_loop unchanged.
   AGENTIC_RAG_ENABLED=true → TF-IDF retrieval + LLM generation + curated fallback backup.

5. **Confidence-based primary/backup selection.**  Mirrors react_loop strategy:
   - LLM confidence ≥ threshold → LLM steps are PRIMARY, curated steps are BACKUP.
   - LLM confidence <  threshold → curated steps are PRIMARY, LLM steps are BACKUP.
   - LLM returned no steps      → curated steps only (no LLM backup).

For pentesters & CTF players
-----------------------------
The TF-IDF retrieval step means the LLM only sees the N most relevant findings for each chain
pattern, not the full dump of everything Nuclei/ffuf/Katana/Arjun found.  This:
  - Reduces prompt token count (cheaper / faster on rate-limited APIs).
  - Reduces hallucination because the LLM cannot invent paths that aren't in the filtered set.
  - Improves recall because the retrieved set is semantically matched, not keyword-matched.

The curated fallback steps (from react_loop._get_fallback_hypotheses) are still always
present as a safety net, so even if the LLM produces garbage, the validator tries empirically
correct HTTP step sequences derived from the actual discovered endpoints.
"""

import json
import re
import time
from typing import List

from config.settings import (
    CHAIN_TYPES,
    CHAIN_DEFINITIONS,
    LIMITED_AUTOMATED_CHAIN_TYPES,
    LLM_CONFIDENCE_THRESHOLD,
    LLM_RATE_LIMIT_DELAY,
    LLM_MAX_TOKENS,
    AGENTIC_RAG_ENABLED,
)
from reasoning.llm_client import ask_llm
from reasoning.hypothesis import Hypothesis
from reasoning.stack_compat import filter_stack_incompatible_chains
from reasoning.route_constraints import unobserved_step_paths
from reasoning.react_loop import (
    _build_prompt,
    _extract_json,
    _parse_confidence,
    _sanitize_steps,
    _ensure_login_steps_have_email,
    _get_fallback_hypotheses,
    _chain_is_supported,
    _family_has_llm_signal,
    _fallback_is_route_bound,
)
from validation.principal_controls import (
    IDOR_FAMILIES, ensure_chain_controls, principal_summary, privilege_rank,
)
from reasoning.guidance import retrieve_guidance


# ---------------------------------------------------------------------------
# TF-IDF retriever
# ---------------------------------------------------------------------------

def _build_tfidf_corpus(findings: List[dict]) -> List[str]:
    """Convert each Finding dict into a single searchable text string.

    We concatenate the most informative fields — type, value, detail, source,
    severity — into one string per finding so TF-IDF can weight all of them.

    Example output:
        "endpoint /session nuclei info status=200 login auth authentication"
    """
    docs = []
    for f in findings:
        parts = [
            f.get("type", ""),
            f.get("value", ""),
            f.get("source", ""),
            f.get("severity", ""),
            f.get("detail", ""),
        ]
        # Katana form discovery and later validator observations intentionally
        # carry structured metadata.  Convert all fields deterministically so
        # RAG remains compatible with both scalar and structured findings.
        normalized_parts = []
        for part in parts:
            if part is None:
                continue
            if isinstance(part, (dict, list, tuple, set)):
                normalized_parts.append(json.dumps(part, sort_keys=True, default=str))
            else:
                text = str(part)
                if text:
                    normalized_parts.append(text)
        docs.append(" ".join(normalized_parts))
    return docs


def _fit_tfidf_model(findings: List[dict]):
    """Fits the TF-IDF vectorizer and transforms the findings corpus once."""
    if not findings:
        return None, None
    try:
        from sklearn.feature_extraction.text import TfidfVectorizer
    except ImportError:
        return None, None

    corpus = _build_tfidf_corpus(findings)
    try:
        vectorizer = TfidfVectorizer(
            sublinear_tf=True,
            min_df=1,
            ngram_range=(1, 2),
            stop_words=None,
            max_features=5000,
        )
        doc_matrix = vectorizer.fit_transform(corpus)
        return vectorizer, doc_matrix
    except Exception as e:
        print(f"[agentic_loop] Failed to fit TF-IDF vectorizer ({e}).")
        return None, None


def _tfidf_retrieve(
    findings: List[dict],
    query: str,
    top_k: int = 25,
    vectorizer=None,
    doc_matrix=None,
) -> List[dict]:
    """Return the top_k findings most relevant to *query* using TF-IDF cosine similarity.

    Falls back to returning all findings if scikit-learn is unavailable or the
    corpus is too small to fit.
    """
    if not findings:
        return findings

    try:
        from sklearn.metrics.pairwise import cosine_similarity
        import numpy as np
    except ImportError:
        print("[agentic_loop] ⚠  scikit-learn not found, using all findings without retrieval.")
        return findings[:top_k]

    if vectorizer is None or doc_matrix is None:
        vectorizer, doc_matrix = _fit_tfidf_model(findings)
        if vectorizer is None or doc_matrix is None:
            return findings[:top_k]

    try:
        query_vec = vectorizer.transform([query])
        semantic_scores = cosine_similarity(query_vec, doc_matrix).flatten()

        # Combine TF-IDF similarity with direct token overlap. Endpoint names
        # and scanner tags are often short, so pure TF-IDF can under-rank a
        # highly relevant route such as /graphql or /redirect.
        def tokens(value: str) -> set[str]:
            return {token for token in re.findall(r"[a-z0-9]+", value.lower()) if len(token) > 2}

        query_tokens = tokens(query)
        lexical_scores = []
        for document in _build_tfidf_corpus(findings):
            doc_tokens = tokens(document)
            lexical_scores.append(
                len(query_tokens & doc_tokens) / max(1, len(query_tokens))
            )
        scores = 0.7 * semantic_scores + 0.3 * np.asarray(lexical_scores)
        top_indices = np.argsort(scores)[::-1][:top_k]
        retrieved = [findings[i] for i in top_indices if scores[i] > 0.0]
        if retrieved:
            return retrieved
        return findings[:top_k]
    except Exception as e:
        print(f"[agentic_loop] TF-IDF retrieval failed ({e}), using all findings.")
        return findings[:top_k]


def _retrieval_context(chain_type: str, findings: list[dict], retrieved: list[dict],
                       *, enabled: bool = True, guidance: list[dict] | None = None) -> dict:
    """Return small, report-safe RAG provenance for a hypothesis."""
    def finding_id(item):
        return str(item.get("finding_id") or item.get("id") or "unknown")
    return {
        "enabled": bool(enabled),
        "method": "tfidf_cosine_plus_token_overlap" if enabled else "none",
        "chain_type": chain_type,
        "candidate_count": len(findings),
        "retrieved_count": len(retrieved),
        "retrieved_finding_ids": [finding_id(item) for item in retrieved[:25]],
        "guidance_sources": list(guidance or []),
    }


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def generate_hypotheses(
    findings: List[dict],
    use_rag: bool | None = None,
    threshold: float | None = None,
    target_chains: list[str] | None = None,
    profile: str = "generic",
    use_llm: bool = True,
    principal_context: dict | None = None,
) -> List[Hypothesis]:
    """Generate exploit-chain hypotheses with TF-IDF retrieval + curated fallback backup.

    When AGENTIC_RAG_ENABLED is False (and use_rag is not explicitly True) this proxies
    straight to react_loop so behaviour is unchanged for users who haven't opted in to RAG mode.

    When RAG mode is active:
      1. Build curated fallback hypotheses from discovered endpoints (same as react_loop).
      2. For each chain type:
         a. Retrieve the most relevant findings via TF-IDF cosine similarity.
         b. Build the LLM prompt with ONLY those retrieved findings.
         c. Call the LLM and parse the response.
         d. Apply confidence-based primary/backup selection (identical logic to react_loop).
         e. Always attach curated fallback steps as a safety net.
    """
    findings = [finding for finding in (findings or [])
                if isinstance(finding, dict)
                and not finding.get("spa_fallback")
                and finding.get("type") != "spa_fallback_group"]
    rag_active = use_rag if use_rag is not None else AGENTIC_RAG_ENABLED
    active_threshold = threshold if threshold is not None else LLM_CONFIDENCE_THRESHOLD
    active_chains = target_chains if target_chains is not None else CHAIN_TYPES
    active_chains, excluded = filter_stack_incompatible_chains(findings, active_chains)
    known_principal = principal_summary(principal_context)
    known_rank = privilege_rank(known_principal.get("principal_role"))
    if known_rank is not None:
        blocked = [chain for chain in active_chains
                   if (chain == "jwt_forgery_to_admin"
                       and known_rank >= privilege_rank("admin"))
                   or (chain in IDOR_FAMILIES and known_rank != privilege_rank("regular"))]
        active_chains = [chain for chain in active_chains if chain not in blocked]
        for chain in blocked:
            reason = ("current principal is not a regular-user baseline"
                      if chain in IDOR_FAMILIES
                      else "current principal already has admin-level role")
            print(f"[agentic_loop] skipping {chain}: {reason}")
    for chain in excluded:
        print(f"[agentic_loop] skipping {chain}: incompatible with observed stack metadata")

    if not rag_active:
        # Proxy unchanged — no behavioral difference.
        from reasoning.react_loop import generate_hypotheses as _original
        return _original(findings, threshold=active_threshold, target_chains=active_chains,
                         profile=profile, use_llm=use_llm,
                         principal_context=known_principal)

    if not findings:
        return []

    deterministic_chains = [chain for chain in active_chains
                            if chain in LIMITED_AUTOMATED_CHAIN_TYPES]
    deterministic = []
    if deterministic_chains:
        from reasoning.chain_contracts import generate_deterministic_hypotheses
        deterministic = generate_deterministic_hypotheses(
            findings, profile=profile, target_chains=deterministic_chains,
        )
        for hypothesis in deterministic:
            hypothesis.principal_context = dict(known_principal)
        active_chains = [chain for chain in active_chains
                         if chain not in LIMITED_AUTOMATED_CHAIN_TYPES]
    if not active_chains:
        return deterministic

    # Step 1 — build the curated fallback map once (derived from discovered endpoints).
    fallback_by_type = _get_fallback_hypotheses(findings, profile=profile)
    if not use_llm:
        output = []
        for chain in active_chains:
            hypothesis = fallback_by_type.get(chain)
            if (hypothesis and _fallback_is_route_bound(hypothesis, findings)
                    and _chain_is_supported(chain, findings, profile)):
                hypothesis.rag_context = _retrieval_context(chain, findings, [], enabled=False)
                hypothesis.principal_context = dict(known_principal)
                hypothesis.steps = ensure_chain_controls(hypothesis.chain_type, hypothesis.steps)
                hypothesis.fallback_steps = ensure_chain_controls(
                    hypothesis.chain_type, hypothesis.fallback_steps,
                )
                output.append(hypothesis)
        return deterministic + output
    vectorizer, doc_matrix = _fit_tfidf_model(findings)

    hypotheses: List[Hypothesis] = []

    for chain_type in active_chains:
        if chain_type not in CHAIN_DEFINITIONS:
            continue
        if not _chain_is_supported(chain_type, findings, profile):
            print(f"[agentic_loop] skipping {chain_type}: no supporting recon signal")
            continue
        if chain_type in {"nosql_injection_login", "credential_login", "python_eval_to_rce"}:
            bounded = fallback_by_type.get(chain_type)
            if bounded and _fallback_is_route_bound(bounded, findings):
                if chain_type in {"mass_assignment_to_admin", "multi_session_idor_read"}:
                    bounded.source = "deterministic_contract"
                    bounded.confidence = 0.0
                guidance = retrieve_guidance(chain_type, findings) if rag_active else []
                bounded.rag_context = _retrieval_context(
                    chain_type, findings, findings[:25], guidance=guidance,
                )
                hypotheses.append(bounded)
                print(f"[agentic_loop] {chain_type}: using bounded evidence-bound template")
            else:
                print(f"[agentic_loop] {chain_type}: no observed route binds the bounded template")
            continue
        if not _family_has_llm_signal(chain_type, findings):
            print(f"[agentic_loop] skipping {chain_type}: no supporting finding class or marker")
            continue
        definition = CHAIN_DEFINITIONS[chain_type]

        # Step 2 — TF-IDF retrieval: only send semantically relevant findings to the LLM.
        relevant_findings = _tfidf_retrieve(
            findings, query=definition, top_k=25,
            vectorizer=vectorizer, doc_matrix=doc_matrix,
        )
        retrieved_count = len(relevant_findings)
        print(
            f"[agentic_loop] {chain_type}: retrieved {retrieved_count}/{len(findings)} "
            f"findings via TF-IDF"
        )
        guidance = retrieve_guidance(chain_type, relevant_findings) if rag_active else []

        # Step 3 — Build the prompt with the retrieved subset.
        prompt = _build_prompt(chain_type, relevant_findings, profile=profile,
                               principal_context=known_principal)
        if guidance:
            guidance_text = "\n".join(
                f"[{item['id']}] {item['title']} — {item['summary']} "
                f"Limit: {item['limit']} Source: {item['url']}"
                for item in guidance
            )
            prompt += (
                "\n\nRelevant cited guidance, which is general background and not evidence "
                "about this target:\n" + guidance_text
                + "\nUse source IDs when the explanation relies on guidance. Keep target observations "
                "separate from general guidance."
            )

        # Step 4 — Query the LLM.
        llm_steps = None
        llm_reasoning = None
        llm_confidence = 0.0

        try:
            raw_response = ask_llm(prompt, max_tokens=LLM_MAX_TOKENS)
            parsed = _extract_json(raw_response)
            if parsed:
                llm_confidence = _parse_confidence(parsed)
                llm_reasoning = parsed.get("reasoning", "")
                raw_steps = parsed.get("steps")
                if isinstance(raw_steps, list) and raw_steps:
                    llm_steps = _sanitize_steps(raw_steps, findings=findings, profile=profile)
                    llm_steps = _ensure_login_steps_have_email(llm_steps, profile=profile)
                    unobserved = unobserved_step_paths(llm_steps, findings)
                    if unobserved:
                        print(f"[agentic_loop] {chain_type}: rejected LLM plan; path not in recon output: {unobserved[0]}")
                        llm_steps = None
                if isinstance(raw_steps, list) and raw_steps and llm_steps:
                    print(f"[agentic_loop] LLM assessed {chain_type}: confidence={llm_confidence:.2f}, {len(llm_steps)} steps proposed.")
                else:
                    print(
                        f"[agentic_loop] LLM assessed {chain_type}: "
                        f"confidence={llm_confidence:.2f}, no steps proposed."
                    )
                    if llm_reasoning:
                        print(f"[agentic_loop] reasoning: {llm_reasoning[:120]}…")
            else:
                print(
                    f"[agentic_loop] could not parse LLM response for "
                    f"{chain_type} — will use curated fallback."
                )
                if raw_response:
                    preview = raw_response.strip().replace("\n", " ")[:120]
                    print(f"[agentic_loop] raw response preview: {preview}…")
        except RuntimeError as e:
            print(
                f"[agentic_loop] LLM call failed for {chain_type}: {e} — "
                f"will use curated fallback."
            )

        # Step 5 — Confidence-based primary/backup selection (mirrors react_loop exactly).
        fallback = fallback_by_type.get(chain_type)
        if fallback and not _fallback_is_route_bound(fallback, findings):
            print(f"[agentic_loop] {chain_type}: deterministic fallback skipped; no observed route binds every step")
            fallback = None

        if llm_steps and llm_confidence >= active_threshold:
            # High confidence: LLM steps are PRIMARY, curated steps are BACKUP.
            primary_steps = llm_steps
            primary_source = "rag"
            backup_steps = fallback.steps if fallback else []
            reasoning = llm_reasoning or (fallback.reasoning if fallback else "")
            print(
                f"[agentic_loop] → {chain_type}: RAG/LLM steps PRIMARY "
                f"(confidence {llm_confidence:.2f} ≥ {active_threshold})"
            )

        elif llm_steps and llm_confidence < active_threshold:
            # Low confidence: curated steps are PRIMARY, LLM steps are BACKUP.
            primary_steps = fallback.steps if fallback else llm_steps
            primary_source = "fallback" if fallback else "rag"
            backup_steps = llm_steps if fallback else []
            reasoning = llm_reasoning or (fallback.reasoning if fallback else "")
            print(
                f"[agentic_loop] → {chain_type}: curated fallback PRIMARY "
                f"(LLM confidence {llm_confidence:.2f} < {active_threshold}), "
                f"RAG/LLM steps kept as backup"
            )

        else:
            # No usable LLM steps: use the fallback only when its routes were
            # observed; otherwise emit no executable plan.
            primary_steps = fallback.steps if fallback else []
            primary_source = "fallback"
            backup_steps = []
            reasoning = fallback.reasoning if fallback else "No steps available."
            if fallback:
                print(f"[agentic_loop] → {chain_type}: curated fallback only (no LLM steps available)")
            else:
                print(f"[agentic_loop] → {chain_type}: no executable plan (no observed route binds the fallback)")

        if primary_steps or backup_steps:
            primary_steps = ensure_chain_controls(chain_type, primary_steps)
            backup_steps = ensure_chain_controls(chain_type, backup_steps)
            h = Hypothesis(
                chain_type=chain_type,
                findings_used=findings,       # keep full set for transparency/logging
                reasoning=reasoning,
                steps=primary_steps,
                confidence=llm_confidence,
                source=primary_source,
                fallback_steps=backup_steps,  # ← restored: validator's backup mechanism works
                principal_context=dict(known_principal),
                # Profile-bound workflows can carry runtime-only values used by
                # their steps (for example, two fresh test-account credentials).
                # The agentic path rebuilds the hypothesis after choosing the
                # LLM/fallback steps, so preserve those values from the fallback.
                runtime_secrets=dict(fallback.runtime_secrets) if fallback else {},
                rag_context=_retrieval_context(
                    chain_type, findings, relevant_findings, guidance=guidance,
                ),
            )
            hypotheses.append(h)

        # Respect rate limits — same guard as react_loop.
        if LLM_RATE_LIMIT_DELAY > 0:
            time.sleep(LLM_RATE_LIMIT_DELAY)

    # Final safety net: should never be needed given the logic above.
    if not hypotheses:
        print("[agentic_loop] No executable hypotheses generated — all fallback routes were unbound.")
        hypotheses = []
        for chain in active_chains:
            hypothesis = fallback_by_type.get(chain)
            if (hypothesis and _fallback_is_route_bound(hypothesis, findings)
                    and _chain_is_supported(chain, findings, profile)):
                guidance = retrieve_guidance(chain, findings) if rag_active else []
                hypothesis.rag_context = _retrieval_context(
                    chain, findings, findings[:25], enabled=rag_active,
                    guidance=guidance,
                )
                hypothesis.principal_context = dict(known_principal)
                hypothesis.steps = ensure_chain_controls(hypothesis.chain_type, hypothesis.steps)
                hypothesis.fallback_steps = ensure_chain_controls(
                    hypothesis.chain_type, hypothesis.fallback_steps,
                )
                hypotheses.append(hypothesis)

    return deterministic + hypotheses
