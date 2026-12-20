"""Metadata retrieval. All methods operate on the same document strings."""
from functools import lru_cache
from pathlib import Path
import sys

import numpy as np
from sklearn.feature_extraction.text import CountVectorizer, TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

MODEL = "minishlab/potion-base-8M"
METHODS = {"tfidf": "TF-IDF cosine", "bm25": "BM25", "semantic": MODEL, "hybrid": "BM25 + semantic RRF"}


def lexical(documents, query, method):
    if method == "tfidf":
        vectorizer = TfidfVectorizer()
        matrix = vectorizer.fit_transform(documents)
        weights = matrix.multiply(vectorizer.transform([query])).tocsr()
    else:
        vectorizer = CountVectorizer()
        matrix = vectorizer.fit_transform(documents)
        cols = vectorizer.transform([query]).indices
        lengths = matrix.sum(axis=1).A1
        frequency = matrix.getnnz(axis=0)
        idf = np.log1p((len(documents) - frequency + 0.5) / (frequency + 0.5))
        k1, b = 1.5, 0.75
        norm = k1 * (1 - b + b * lengths / lengths.mean())
        weights = matrix[:, cols].tocoo()
        weights.data = (idf[cols[weights.col]] * weights.data * (1 + k1)
                        / (weights.data + norm[weights.row]))
        weights = weights.tocsr()
    terms = vectorizer.get_feature_names_out()
    if method == "bm25":
        terms = terms[cols]
    contributions = [{str(terms[i]): round(float(w), 6) for i, w in zip(row.indices, row.data) if w}
                     for row in weights]
    return weights.sum(axis=1).A1, contributions


@lru_cache(maxsize=1)
def encoder():
    try:
        from model2vec import StaticModel
    except ImportError as exc:
        raise ValueError("Install the semantic extra with pip install -e '.[semantic]'") from exc
    local = Path(sys.prefix) / "models" / MODEL.split("/")[-1]
    return StaticModel.from_pretrained(str(local) if local.is_dir() else MODEL)


def rank(documents, query, method, ids):
    query = query.replace("_", " ")
    if method in ("tfidf", "bm25"):
        return lexical(documents, query, method)
    vectors = encoder().encode(documents + [query])
    semantic = cosine_similarity(vectors[:-1], vectors[-1:]).ravel()
    if method == "semantic":
        return semantic, [{"cosine": round(float(score), 6)} for score in semantic]
    if method != "hybrid":
        raise ValueError("Unknown retrieval method")
    bm25, _ = lexical(documents, query, "bm25")
    fused = np.zeros(len(ids))
    parts = [{} for _ in ids]
    for channel, scores in (("bm25", bm25), ("semantic", semantic)):
        order = sorted(range(len(ids)), key=lambda i: (-scores[i], ids[i]))
        for position, index in enumerate(order, 1):
            if scores[index] <= 0:
                break
            contribution = 1 / (60 + position)
            fused[index] += contribution
            parts[index][channel] = round(contribution, 8)
    return fused, parts
