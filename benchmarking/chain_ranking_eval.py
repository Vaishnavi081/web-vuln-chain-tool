"""Score a saved candidate ranking against explicit, provenance-tagged labels."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


def _canonical_path(value, description):
    if (not isinstance(value, list) or not value
            or any(not isinstance(item, str) or not item.strip() for item in value)
            or len(set(value)) != len(value)):
        raise ValueError(f"{description} must be a nonempty path of distinct string IDs")
    return tuple(value)


def _path_key(path):
    return json.dumps(list(path), ensure_ascii=False, separators=(",", ":"))


def _stratified_metrics(rows, judged, path_key, cutoffs, fields):
    """Compute judged-prefix precision separately for each observed row group."""
    result = {}
    for field in fields:
        groups = {}
        values = {}
        for row in rows:
            present = field in row
            value = row.get(field)
            group_key = json.dumps(
                {"present": present, "value": value}, sort_keys=True,
                ensure_ascii=False, allow_nan=False, separators=(",", ":"),
            )
            groups.setdefault(group_key, []).append(row)
            values[group_key] = {"present": present, "value": value if present else None}
        strata = []
        for group_key, group_rows in sorted(groups.items()):
            paths = [_canonical_path(row.get(path_key), "Stratified ranking path")
                     for row in group_rows]
            metrics = {}
            for cutoff in cutoffs:
                top = paths[:cutoff]
                keys = [_path_key(path) for path in top]
                judged_top = [key for key in keys if key in judged]
                relevant_top = sum(judged.get(key) is True for key in judged_top)
                metrics[str(cutoff)] = {
                    "returned_count": len(top),
                    "judged_count": len(judged_top),
                    "unjudged_count": len(top) - len(judged_top),
                    "relevant_count": relevant_top,
                    "precision": (round(relevant_top / len(top), 6)
                                  if top and len(judged_top) == len(top) else None),
                }
            strata.append({"value": values[group_key], "candidate_count": len(group_rows),
                           "metrics_at_k": metrics})
        result[field] = strata
    return result


def evaluate(ranking_path: Path, labels_path: Path, *, results_key="chains",
             path_key="path", score_field="ranking_score", cutoffs=(1, 5, 10),
             stratify_by=()):
    """Evaluate one saved ranking without treating unjudged paths as negatives.

    Precision is returned only when every candidate in the requested prefix is
    judged. Recall is explicitly over the positive paths present in the label
    file, which may include known positives that did not appear in the ranking.
    """
    ranking_bytes = ranking_path.read_bytes()
    label_bytes = labels_path.read_bytes()
    ranking = json.loads(ranking_bytes.decode("utf-8-sig"))
    labels = json.loads(label_bytes.decode("utf-8-sig"))
    if not isinstance(ranking, dict):
        raise ValueError("Ranking input must be a JSON object")
    if not isinstance(results_key, str) or not results_key.strip():
        raise ValueError("results_key must be a nonempty string")
    if not isinstance(path_key, str) or not path_key.strip():
        raise ValueError("path_key must be a nonempty string")
    if not isinstance(score_field, str) or not score_field.strip():
        raise ValueError("score_field must be a nonempty string")
    if (not isinstance(stratify_by, (list, tuple))
            or any(not isinstance(field, str) or not field.strip() for field in stratify_by)
            or len(set(stratify_by)) != len(stratify_by)):
        raise ValueError("stratify_by must contain unique nonempty field names")
    if not isinstance(labels, dict) or labels.get("schema_version") != 1:
        raise ValueError("Labels must use schema_version 1")
    dataset_id = labels.get("dataset_id")
    if not isinstance(dataset_id, str) or not dataset_id.strip():
        raise ValueError("Labels require a nonempty dataset_id")
    ranking_digest = hashlib.sha256(ranking_bytes).hexdigest()
    if labels.get("ranking_sha256") != ranking_digest:
        raise ValueError("Labels do not match the ranking SHA-256")

    rows = ranking.get(results_key)
    if not isinstance(rows, list):
        raise ValueError(f"Ranking is missing its {results_key!r} list")
    if not isinstance(cutoffs, (list, tuple)) or not cutoffs:
        raise ValueError("At least one positive cutoff is required")
    if any(type(k) is not int or k < 1 for k in cutoffs) or len(set(cutoffs)) != len(cutoffs):
        raise ValueError("Cutoffs must be unique positive integers")

    ranked_paths = []
    ranked_rows = []
    seen_ranked = set()
    for index, row in enumerate(rows, 1):
        if not isinstance(row, dict):
            raise ValueError(f"Ranking row {index} must be an object")
        path = _canonical_path(row.get(path_key), f"Ranking row {index} path")
        key = _path_key(path)
        if key in seen_ranked:
            raise ValueError(f"Ranking contains duplicate path at row {index}")
        seen_ranked.add(key)
        ranked_paths.append(path)
        ranked_rows.append(row)

    judgments = labels.get("judgments")
    if not isinstance(judgments, list) or not judgments:
        raise ValueError("Labels require a nonempty judgments list")
    judged = {}
    sources = set()
    for index, judgment in enumerate(judgments, 1):
        if not isinstance(judgment, dict):
            raise ValueError(f"Judgment {index} must be an object")
        path = _canonical_path(judgment.get("path"), f"Judgment {index} path")
        key = _path_key(path)
        relevant = judgment.get("relevant")
        source = judgment.get("source")
        if type(relevant) is not bool:
            raise ValueError(f"Judgment {index} relevant must be a boolean")
        if not isinstance(source, str) or not source.strip():
            raise ValueError(f"Judgment {index} requires a nonempty source")
        if key in judged:
            raise ValueError(f"Labels contain a duplicate path at judgment {index}")
        judged[key] = relevant
        sources.add(source.strip())

    total_relevant = sum(judged.values())
    ranked_relevant = sum(judged.get(_path_key(path)) is True for path in ranked_paths)
    metrics = {}
    for k in cutoffs:
        top = ranked_paths[:k]
        top_keys = [_path_key(path) for path in top]
        judged_top = [key for key in top_keys if key in judged]
        relevant_top = sum(judged.get(key) is True for key in judged_top)
        metrics[str(k)] = {
            "returned_count": len(top),
            "judged_count": len(judged_top),
            "unjudged_count": len(top) - len(judged_top),
            "precision": (round(relevant_top / len(top), 6)
                          if top and len(judged_top) == len(top) else None),
            "known_positive_recall": (round(relevant_top / total_relevant, 6)
                                      if total_relevant else None),
        }

    score_counts = {}
    scored_count = 0
    if score_field:
        for row in ranked_rows:
            value = row.get(score_field)
            if type(value) not in (int, float):
                continue
            score_key = json.dumps(value, allow_nan=False)
            score_counts[score_key] = score_counts.get(score_key, 0) + 1
            scored_count += 1
    tie_sizes = sorted((count for count in score_counts.values() if count > 1), reverse=True)
    first_key = _path_key(ranked_paths[0]) if ranked_paths else None
    return {
        "schema_version": 1,
        "dataset_id": dataset_id,
        "ranking_sha256": ranking_digest,
        "labels_sha256": hashlib.sha256(label_bytes).hexdigest(),
        "ranking": {
            "results_key": results_key,
            "path_key": path_key,
            "score_field": score_field,
            "candidate_count": len(ranked_paths),
            "judged_candidate_count": sum(_path_key(path) in judged for path in ranked_paths),
            "unjudged_candidate_count": sum(_path_key(path) not in judged for path in ranked_paths),
            "known_positive_count": total_relevant,
            "known_positive_ranked_count": ranked_relevant,
            "known_positive_not_returned_count": total_relevant - ranked_relevant,
            "top_1_relevant": (judged[first_key] if first_key in judged else None)
            if first_key is not None else None,
            "score_ties": {
                "scored_candidate_count": scored_count,
                "tie_group_count": len(tie_sizes),
                "largest_tie_size": max(tie_sizes, default=0),
            },
        },
        "judgment_sources": sorted(sources),
        "metrics_at_k": metrics,
        "stratified_precision_at_k": _stratified_metrics(
            ranked_rows, judged, path_key, cutoffs, stratify_by,
        ),
        "metric_notes": [
            "Ranking list order is treated as rank order.",
            "Precision is null when any candidate in the prefix is unjudged.",
            "Stratified precision uses the first K candidates within each observed group and is null when that group prefix has unjudged candidates.",
            "Stratification uses ranking metadata only; labels remain path judgments and must be collected without exposing those metadata fields.",
            "Known-positive recall uses only relevant paths in the labels file; it does not estimate undiscovered positives.",
            "Scores are reported as ties only and are not interpreted as probabilities.",
        ],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("ranking", type=Path)
    parser.add_argument("labels", type=Path)
    parser.add_argument("-o", "--output", type=Path, required=True)
    parser.add_argument("--results-key", default="chains")
    parser.add_argument("--path-key", default="path")
    parser.add_argument("--score-field", default="ranking_score")
    parser.add_argument("--k", type=int, action="append", dest="cutoffs",
                        help="Evaluation cutoff; repeat as needed (default: 1, 5, 10)")
    parser.add_argument("--stratify-by", action="append", default=[],
                        help="Ranking-row metadata field for separate precision@K strata; repeat as needed")
    args = parser.parse_args(argv)
    try:
        result = evaluate(args.ranking, args.labels, results_key=args.results_key,
                          path_key=args.path_key, score_field=args.score_field,
                          cutoffs=args.cutoffs or (1, 5, 10),
                          stratify_by=args.stratify_by)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(result, stream, indent=2)
            stream.write("\n")
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps({"status": "scored", "dataset_id": result["dataset_id"],
                      "candidate_count": result["ranking"]["candidate_count"],
                      "output": str(args.output)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
