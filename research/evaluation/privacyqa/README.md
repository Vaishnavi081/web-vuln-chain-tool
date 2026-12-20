# Offline PrivacyQA comparison

This is a separate policy-text experiment. The requested mixed benchmark of real security reports and benign browser observations remains unscored. No matched judgments for that collection were available. A published policy does not establish actual browser behavior.

Source: [Ravichander et al., EMNLP 2019](https://aclanthology.org/D19-1500/), [test files and license](https://github.com/AbhilashaRavichander/PrivacyQA_EMNLP/tree/5178ff3eaf61cbdaea03d85ff23b676b3fea451f). Two test TSV files are stored losslessly compressed with their original license. The loader verifies SHA-256 after decompression.

Run from the project root with the local encoder installed.

    HF_HUB_OFFLINE=1 .venv/bin/python -m research.evaluation.privacyqa.benchmark

[Comparison](comparison.md) and [per-question outputs](results.json) are overwritten on rerun. Each question ranks only the sentences from its associated policy. The test set spans eight policies. Only question and sentence text go into scoring with sentence IDs breaking ties. The published Any_Relevant label gives binary gain 1 if at least one expert indicated relevance. Unanswered questions with no positive judgments are listed separately and excluded from all four means. This measures ranking conditional on a known answer, not abstention. The Data Security subset uses the published datasecurity category and overlaps the overall sample.

Macro means use the Phase 10 evaluator, positive scores only, fixed Precision denominator K, recall against all marked positives, full-list reciprocal rank and binary nDCG at 1, 3, 5 and 10. The earlier Cranfield experiment used graded gains and a different candidate pool. Cross-collection scores are not directly comparable. The small number of policies limits generalization.

For a future mixed evaluation, independent reviewers should judge each query against both kinds of redacted records before seeing any ranking. Keep benign observations eligible as relevant evidence, including evidence that contradicts a claim. Record disagreements, provenance and adjudication. Separate application groups across development and test. A record's source or benign status alone cannot determine relevance.
