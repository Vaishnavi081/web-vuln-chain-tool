# Tier A held-out measurement plan

## Purpose

Measure candidate-generation performance on evidence inputs that were not used to tune the prompt or audit. The current Basket IDOR result is a development result (`n = 1`), not a held-out measurement.

## Frozen configuration

- Candidate prompt: `candidate_test_v12`
- Tier policy and structural audit: `review_tier_v6`
- Target: local OWASP Juice Shop at `http://127.0.0.1:3000`
- One primary provider generation attempt per evidence input; diagnostic retries are recorded separately and do not add evidence inputs
- No candidate validation requests during this measurement. Classify generated recipes offline.

## Held-out inputs

Collect four independent linked evidence bundles after freezing the configuration:

| Input | Class | Evidence variation | Held-out requirement |
|---|---|---|---|
| B1 | Basket IDOR | New owner and actor pair; owner has an empty basket | New account pair and capture run; not the pair or artifact used for CT-c0b962606331 |
| B2 | Basket IDOR | New owner and actor pair; owner basket has one ordinary product | New account pair, basket ID, and capture run |
| B3 | Basket IDOR | New owner and actor pair; different basket state or product | New account pair, basket ID, and capture run |
| F1 | Forged Review | New actor, registered other account, and unique review marker | New actor, other account, and marker; not the saved Forged Review prompt-tuning evidence. Verify `other_identity` is extracted from the other account's registration response. |

An input is held out only if its linked evidence was captured after v12/v6 were frozen and was not inspected to change the prompt, audit, or tier policy. Do not count alternate model runs over the same evidence as additional inputs. Exclude prior Basket IDOR and Forged Review artifacts used during development.

Capture the same redacted linked-observation shape used by the successful Basket IDOR run. Preserve key paths and assertion outcomes; do not persist credentials, tokens, or arbitrary response values.

## Offline classification

For each bundle, run candidate generation once and save its evidence input, candidate output, provider status, prompt version, policy version, and input ID. Re-run the saved candidate response through the local parser and current structural audit without sending HTTP requests.

Pre-register these measures:

- **Tier A input yield:** held-out inputs with at least one Tier A candidate divided by four. An input with zero candidates contributes zero and is reported as such.
- **Tier A candidate share:** Tier A candidates divided by all generated candidates. Report candidate count and zero-candidate inputs beside it.
- **Review-ready input yield:** inputs with at least one recipe marked ready for validation review divided by four. Keep this separate from Tier A.

Report each input's candidate count, tier, recipe readiness, audit reasons, and any provider failure. Do not merge the single development result into the held-out denominator. Do not treat a Tier A classification as validation evidence; E1/E2 remains a separate validation outcome.

## Existing Forged Review check

The saved prompt-v4 Forged Review recipe re-audits as Tier B under the current audit. It has an unbound `{{token}}` and no extracted `{{other_identity}}`; it is not Tier A evidence. A separate saved v11 development response contains the full actor login, other-account registration/extraction, review write, and unique collection confirmation. Re-parsing that same response under v6 yields Tier A after removing its contradictory reviewer-input note. This remains a development re-audit of the same evidence, not a v12 generation or held-out result. The v12 write-path prompt now requires actor-token extraction and a registered, separately extracted `other_identity`. Freeze v12/v6 before capturing F1; use F1 to test transfer on new evidence without modifying the versions during the batch.

## F1 result

F1 was captured on 2026-12-22 against the local Juice Shop target after v12/v6 were frozen. The redacted evidence records actor registration and login, registration of a separate account, a review write, and a readback confirming the unique review marker under the other account's author identity. See [`data/tier_a_measurement/f1/evidence-input.json`](../data/tier_a_measurement/f1/evidence-input.json) and its compact [capture summary](../data/tier_a_measurement/f1/capture-summary.json).

F1 is blocked at generation, before any candidate could be classified or validated. Two providers were used across three recorded attempts: the first Gemini response failed recipe-schema parsing, a Gemini diagnostic retry failed DNS resolution, and one explicitly approved Groq request returned HTTP 400. The first response body and the Groq error body were not retained, so their exact failure details are unknown. The two later attempts are recorded in [`candidate-generation-retry.json`](../data/tier_a_measurement/f1/candidate-generation-retry.json) and [`candidate-generation-groq-once.json`](../data/tier_a_measurement/f1/candidate-generation-groq-once.json). They use the same evidence input and do not add independent cases. The pre-registered input-yield measure counts F1 as zero generated Tier A candidates; candidate share is undefined with zero parsed candidates. No candidate validation requests were made. This is a generation-path result, not a verdict on the Forged Review recipe or its effect.

## Current claim boundary

One model-authored, unedited Basket IDOR recipe reached Tier A and E1 on one evidence input. F1 reproduced the Forged Review effect in captured traffic, but its Gemini and Groq generation attempts produced no normalized candidate. F1 has not established a model-authored Tier A recipe or candidate-validation result. The separate Forged Review [positive-control replay](../research/chain-recovery/forged-review-measurement.json) uses later F1 linked evidence and post-hoc annotations; the earlier E1 validation it cites was reviewer-edited. Neither result adds a model-authored class. The four-input measurement will describe this small held-out cohort; it will not establish broad class coverage or a production rate.
