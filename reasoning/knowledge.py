"""Small, provenance-bearing knowledge catalog for finding-first reasoning."""
from __future__ import annotations

import re
import importlib.util
import json
from functools import lru_cache
from importlib.resources import files
from pathlib import Path
import sys

from web_chain_cli.ranking import rank


ALIASES = {
    "CWE-79": "xss cross site scripting html injection",
    "CWE-89": "sqli sql injection database query",
    "CWE-862": "authz authorization access control idor bola",
    "CWE-918": "ssrf server side request forgery url fetch",
    "CWE-22": "path directory traversal file pathname",
    "CWE-287": "authn authentication identity login credential",
    "CWE-434": "file upload unrestricted dangerous type",
}


@lru_cache(maxsize=1)
def catalog():
    return json.loads(files("reasoning").joinpath("cwe_catalog.json").read_text(encoding="utf-8"))


@lru_cache(maxsize=256)
def _rank_catalog(query, method):
    records = catalog()["records"]
    documents = [f"{item['title']} {item['summary']} {ALIASES.get(item['id'], '')}" for item in records]
    return rank(documents, query, method, [item["id"] for item in records])[0]


def retrieve_knowledge(finding, *, limit=2, method="bm25"):
    """Rank catalog entries using finding metadata, with exact CWE IDs first.

    A match supplies background only. It does not assert that a weakness exists.
    No target content is sent to an embedding service.
    """
    fields = [finding.get(key) for key in ("type", "primary_class", "rule", "tags", "cwe", "cwe_id", "cwe_ids")]
    query = " ".join(str(value)[:160] for value in fields if value).replace("_", " ")
    if not query.strip():
        return []
    identifiers = set(re.findall(r"\bCWE[-\s]?(\d+)\b", query, re.IGNORECASE))
    records = catalog()["records"]
    lexical_query = re.sub(r"\bCWE[-\s]?\d+\b", " ", query, flags=re.IGNORECASE)
    lexical_query = re.sub(r"\b(?:endpoint|hidden|surface)\b", " ", lexical_query, flags=re.IGNORECASE)
    # The optional encoder is used only when already installed locally. The
    # ranker otherwise attempts a download, which a live scan should not do.
    model_path = Path(sys.prefix) / "models" / "potion-base-8M"
    if method == "hybrid" and (not lexical_query.strip() or not model_path.is_dir()
                               or not importlib.util.find_spec("model2vec")):
        method = "bm25"
    try:
        scores = _rank_catalog(lexical_query, method)
    except (ImportError, OSError, RuntimeError, ValueError):
        method = "bm25"
        scores = _rank_catalog(lexical_query, method)
    order = sorted(range(len(records)), key=lambda i: (
        -int(records[i]["id"][4:] in identifiers), -float(scores[i]), records[i]["id"]))
    hits = []
    for index in order:
        item = records[index]
        exact = item["id"][4:] in identifiers
        if not exact and scores[index] <= 0:
            continue
        hits.append({"id": item["id"], "title": item["title"], "summary": item["summary"][:500],
                     "url": item["url"], "source": "MITRE CWE", "catalog_version": catalog()["version"],
                     "catalog_published": catalog()["published"], "status": item["status"],
                     "match": "exact_id" if exact else method, "retrieval_method": method})
        if len(hits) >= limit:
            break
    return hits
