# Evidence and confidence review

## Phase 6

Run summaries count evidence grades and flag confirmations needing review. Use `--summary-only` with an output file when you only need aggregate results. Detailed reports and raw files can contain private data. Existing files remain unchanged.

Run these commands from the project folder.

    python -m main --offline data/benchmark_demo/mixed.json --explain
    python -m main --offline --retention-days 30

The second command counts run folders by directory modification time. It skips links and deletes nothing. Directory age can differ from the age of individual files.

| Grade | Meaning |
| --- | --- |
| NA | Transport-only inconclusive run: no HTTP response with a valid status (100–599) was recorded, so the hypothesis was not assessable. |
| E0 | No strong, specific passing assertion was recorded (`unsubstantiated`). |
| E1 | At least one strong, specific passing assertion was recorded, without a distinct corroborating observation (`observed`). |
| E2 | A strong final-effect confirmation assertion passed on a valid response (status below 500, excluding 429 and events with errors) **plus** a distinct successful independent/corroborating observation (`verified`). Even an error page can match an overly broad check. |
| E3 | A reviewer reports independent reproduction in a controlled setting (manual attestation layered on confirmed E2 rows). |
| E4 | A reviewer reports independent verification of the claimed outcome using separate evidence (manual attestation layered on confirmed E2 rows). |

Automated grading (`validation/evidence.py`) assigns `NA` and `E0`–`E2`; `E3` and `E4` come only from separate manual review files. E2 alone cannot prove impact. An earlier pass followed by a transport error needs review (marked `inconclusive_network` when partial responses exist). A recorded confirmation below E2 stays visible in the original counts. The separate `evidence_filtered_benchmark` counts only confirmed E2 families as positive. Compare both against independent labels.

For manual review, use the one-based row numbers shown by offline review. Obtain the exact report digest with `shasum -a 256 report.json`. Save a separate review.json like this, replacing the placeholder with the digest.

    {"sha256":"REPLACE_WITH_DIGEST","grades":{"1":"E3"}}

    python -m benchmarking.evaluate report.json labels.json --review review.json

Only confirmed E2 rows can receive these extra grades. The digest binds the review to the exact file. It cannot authenticate the reviewer. Attestations appear separately and never change benchmark labels or scores.

## Phase 8

    python -m benchmarking.evaluate data/benchmark_demo/mixed.json data/benchmark_demo/mixed-labels.json
    python -m benchmarking.evaluate first.json labels.json --compare second.json

The demo has a passing check for a family labelled absent. Its false positive illustrates why independent labels matter. The demo lacks confidence values, so its Brier score is null.

Compare reports from the same application version with matching inputs, scanner settings and labels. To study RAG, vary only the retrieval setting. Both targets must match the label file. The tool displays saved settings and subtracts the first report's original rates from the second's when both have complete scanner coverage. Undefined rates stay null. A setting records intent and cannot show which retrieved documents contributed or whether a model invented an explanation.

Confidence diagnostics use the highest recorded score per proposed, labelled family across all statuses. Missing scores are excluded and counted separately. A stored zero counts as zero, including default values. Low means below 0.5, medium means 0.5 to below 0.8, and high means 0.8 or above. Compare mean confidence with the fraction labelled present in each group. The Brier score averages squared differences from the labels, with zero best and one worst. Heuristic scores may not represent probabilities. Compare coverage and sample sizes before interpreting differences. Missing proposals affect recall separately.

All review and evaluation commands work locally without calling a model or a target.
