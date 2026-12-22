"""Converts messy, inconsistent raw output from Nuclei and ffuf into a
single, consistent list of Finding dicts the reasoning module can use.

Each Finding looks like:
    {"type": "endpoint" | "token_leak" | "access_control" | "hidden_endpoint",
     "value": "<the actual finding>",
     "source": "nuclei" | "ffuf",
     "severity": "info" | "low" | "medium" | "high" | "critical",
     "detail": "<optional extra context>"}
"""

import json
import os
import re
from collections import defaultdict
from urllib.parse import urlsplit
from validation.discovery import (
    extract_response_references, extract_credential_candidate, json_top_level_keys,
)
from normalize.interpretation import annotate_findings


_SURFACE_MARKERS = (
    "python", "flask", "werkzeug", "eval", "exec", "execute", "formula",
    "expression", "template", "render", "jinja", "code",
)


def _surface_markers(body: str) -> list[str]:
    """Return bounded, non-sensitive markers for reasoning signal gates."""
    lowered = str(body or "").casefold()
    return [marker for marker in _SURFACE_MARKERS if marker in lowered]


def _load_jsonl(path: str) -> list[dict]:
    """Loads a JSON-lines file (one JSON object per line)."""
    findings = []
    if not os.path.isfile(path):
        print(f"[normalizer] file not found, skipping: {path}")
        return findings
    with open(path, "r") as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    findings.append(json.loads(line))
                except json.JSONDecodeError:
                    continue  # skip malformed lines
    return findings


def _load_json(path: str) -> dict | list:
    """Loads a standard JSON file gracefully handling empty or malformed files."""
    if not os.path.isfile(path):
        print(f"[normalizer] file not found, skipping: {path}")
        return {}
    try:
        with open(path, "r") as f:
            content = f.read().strip()
            if not content:
                return {}
            return json.loads(content)
    except (json.JSONDecodeError, OSError, ValueError) as e:
        print(f"[normalizer] warning — invalid JSON in {path}, skipping: {e}")
        return {}


def _classify_nuclei_finding(record: dict) -> str:
    """Infers a chain type from Nuclei template metadata.

    Nuclei records contain an 'info' block with 'tags' (e.g. 'cve,sqli,auth')
    and 'severity'. Use these to assign a chain type that matches one of
    CHAIN_TYPES, falling back to 'access_control' if nothing matches.
    """
    info = record.get("info", {})
    tags = info.get("tags", [])
    if isinstance(tags, str):
        tags = [t.strip() for t in tags.split(",")]
    tags_lower = [t.lower() for t in tags]

    name = info.get("name", "").lower()

    # Token-related findings
    token_keywords = {"token", "jwt", "api-key", "apikey", "secret", "leak",
                      "exposure", "credential", "password"}
    if token_keywords & set(tags_lower) or any(k in name for k in token_keywords):
        return "token_leak"

    # Hidden endpoint findings
    endpoint_keywords = {"backup", "config", "debug", "admin", "hidden",
                         "disclosure", "exposure", "listing"}
    if endpoint_keywords & set(tags_lower) or any(k in name for k in endpoint_keywords):
        return "hidden_endpoint"

    # Default to access_control for everything else (auth, misconfig, etc.)
    return "access_control"


def response_context(record):
    """Keep bounded protocol and response-shape facts, never header/body values."""
    ctx = {}
    for key in ("type", "scheme"):
        val = record.get(key)
        if val in ("http", "https", "dns", "ssl", "tcp"):
            ctx[key] = val
    matched = record.get("matcher-status")
    if isinstance(matched, bool):
        ctx["matcher_status"] = matched
    raw = record.get("response")
    structured = raw if isinstance(raw, dict) else {}
    head = raw[:16384].replace("\r\n", "\n").partition("\n\n")[0] if isinstance(raw, str) else ""
    status = record.get("status-code", structured.get("status_code"))
    if not isinstance(status, int):
        first = re.match(r"HTTP/[\d.]+ (\d{3})\b", head)
        status = int(first[1]) if first else None
    if isinstance(status, int) and 100 <= status <= 599:
        ctx["status"] = status
    mime = re.search(r"(?im)^content-type:[ \t]*([a-z0-9.+-]+/[a-z0-9.+-]+)", head)
    if mime:
        ctx["media_type"] = mime[1].lower()
    else:
        headers = structured.get("headers", {})
        content = next((v for k, v in headers.items() if str(k).lower() == "content-type"), None) if isinstance(headers, dict) else None
        if isinstance(content, str):
            media = content.partition(";")[0].lower().strip()
            if re.fullmatch(r"[a-z0-9.+-]+/[a-z0-9.+-]+", media):
                ctx["media_type"] = media
    headers = structured.get("headers", {}) if isinstance(structured.get("headers", {}), dict) else {}
    header_names = {
        str(name).strip().lower() for name in headers
        if re.fullmatch(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,80}", str(name).strip())
    }
    if head:
        header_names.update(
            match.group(1).strip().lower()
            for match in re.finditer(r"(?im)^([A-Za-z0-9!#$%&'*+.^_`|~-]{1,80}):", head)
        )
    if header_names:
        ctx["header_names"] = sorted(header_names)[:80]

    body = structured.get("body")
    if not isinstance(body, str) and isinstance(raw, str):
        body = raw.replace("\r\n", "\n").partition("\n\n")[2]
    body_keys = json_top_level_keys(body) if isinstance(body, str) else []
    if body_keys:
        ctx["json_top_level_keys"] = body_keys

    products = []
    for header_name in ("server", "x-powered-by"):
        header_value = next((v for k, v in headers.items() if str(k).lower() == header_name), None)
        if not isinstance(header_value, str) and head:
            match = re.search(rf"(?im)^{re.escape(header_name)}:[ \t]*([^\r\n]+)", head)
            header_value = match.group(1) if match else ""
        match = re.match(r"\s*([A-Za-z][A-Za-z0-9_.+-]{0,63})(?:/([0-9][A-Za-z0-9_.+-]{0,63}))?(?=\s|$)", str(header_value or ""))
        if match:
            products.append({"product": match.group(1), "version": match.group(2),
                             "source": "http_response_header", "header": header_name})
    if products:
        ctx["products"] = products
    powered_by = next((str(v) for k, v in headers.items()
                       if str(k).lower() == "x-powered-by"), "")
    if not powered_by and head:
        match = re.search(r"(?im)^x-powered-by:[ \t]*([^\r\n]+)", head)
        powered_by = match.group(1).strip() if match else ""
    if powered_by:
        tech = re.search(
            r"(?i)\b(express|node(?:\.js)?|php(?:/[\w.-]+)?|werkzeug|flask|python)\b",
            powered_by,
        )
        if tech:
            ctx["technology"] = tech.group(1)
    if not ctx.get("technology") and isinstance(structured, dict):
        server = next((str(v) for k, v in headers.items() if str(k).lower() == "server"), "")
        tech = re.search(r"(?i)\b(werkzeug|flask|python|express|node(?:\.js)?)\b", server)
        if tech:
            ctx["technology"] = tech.group(1)
    return ctx


def normalize_nuclei(nuclei_path: str) -> list[dict]:
    """Extracts findings from Nuclei's JSON-lines output.

    Nuclei's raw records vary by template but generally include
    'info', 'matched-at', and template metadata.
    """
    raw = _load_jsonl(nuclei_path)
    return nuclei_records(raw)


def nuclei_records(raw) -> list[dict]:
    findings = []
    for r in raw:
        info = r.get("info", {})
        finding = {
            "type": _classify_nuclei_finding(r),
            "value": r.get("matched-at", ""),
            "source": "nuclei",
            "rule": r.get("template-id") or "",
            "matcher": r.get("matcher-name") or "",
            "tags": info.get("tags", []),
            "response_context": response_context(r),
            "severity": info.get("severity", "info"),
            "detail": info.get("name", ""),
        }
        classification = info.get("classification") or {}
        metadata = info.get("metadata") or {}
        if isinstance(metadata, dict):
            product = {}
            for key in ("vendor", "product", "version"):
                value = metadata.get(key)
                if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.+-]{1,80}", value):
                    product[key] = value
            if product:
                product["source"] = "nuclei_template_metadata"
                finding["product_metadata"] = [product]
        cwe_ids = classification.get("cwe-id") if isinstance(classification, dict) else None
        if isinstance(cwe_ids, str):
            cwe_ids = [cwe_ids]
        if isinstance(cwe_ids, list):
            identifiers = [value.upper() for value in cwe_ids
                           if isinstance(value, str) and re.fullmatch(r"CWE-\d+", value, re.I)]
            if identifiers:
                finding["cwe_ids"] = list(dict.fromkeys(identifiers))
        findings.append(finding)
    return findings


def normalize_ffuf(ffuf_path: str) -> list[dict]:
    """Extracts discovered endpoints from ffuf's JSON output."""
    if not ffuf_path or not os.path.isfile(ffuf_path):
        return []
    raw = _load_json(ffuf_path)
    return ffuf_records(raw)


def ffuf_records(raw) -> list[dict]:
    results = raw.get("results", []) if isinstance(raw, dict) else []
    results = [item for item in results if isinstance(item, dict)]

    def signature(result):
        values = (result.get("length"), result.get("words"), result.get("lines"))
        try:
            values = tuple(int(value) for value in values)
        except (TypeError, ValueError):
            return None
        return values if all(value >= 0 for value in values) else None

    # ffuf records response dimensions but not response bodies. Repeated 200
    # signatures across several distinct paths are therefore reported as one
    # suspected SPA fallback group, not as executable endpoint findings.
    signature_routes = defaultdict(set)
    for result in results:
        if result.get("status") != 200:
            continue
        media_type = str(result.get("content-type") or "").split(";", 1)[0].strip().casefold()
        if media_type != "text/html":
            continue
        current_signature = signature(result)
        if current_signature is None:
            continue
        url = str(result.get("url") or "")
        try:
            route = urlsplit(url).path
        except ValueError:
            route = ""
        if route:
            signature_routes[current_signature].add(url)

    fallback_signatures = {
        current_signature: sorted(urls)
        for current_signature, urls in signature_routes.items()
        if len(urls) >= 3
    }
    fallback_urls = {url for urls in fallback_signatures.values() for url in urls}
    findings = []
    for current_signature, urls in fallback_signatures.items():
        size, words, lines = current_signature
        findings.append({
            "type": "spa_fallback_group",
            "value": f"ffuf-response-signature:200:{size}:{words}:{lines}",
            "source": "ffuf",
            "response_context": {"status": 200},
            "severity": "info",
            "spa_fallback": True,
            "spa_fallback_routes": urls,
            "detail": {
                "classification": "suspected SPA fallback; repeated response signature",
                "response_signature": {"status": 200, "length": size,
                                        "words": words, "lines": lines},
                "matching_route_count": len(urls),
                "endpoint_eligible": False,
            },
        })

    for result in results:
        if str(result.get("url") or "") in fallback_urls:
            continue
        status = result.get("status", 0)
        # Discovery, including a 401/403 response, does not establish an
        # authorization weakness. Keep the status as response context.
        finding_type = "hidden_endpoint"
        findings.append({
            "type": finding_type,
            "value": result.get("url", ""),
            "source": "ffuf",
            "response_context": response_context({"status-code": result.get("status"),
                "response": {"headers": {"content-type": result.get("content-type")}}}),
            "severity": "info",
            "detail": f"status={status} length={result.get('length', '?')}",
        })
    return findings


def normalize_katana(katana_path: str | None) -> list[dict]:
    """Extracts crawled endpoints and API routes from Katana's JSONL output."""
    if not katana_path or not os.path.isfile(katana_path):
        return []
    raw = _load_jsonl(katana_path)
    return katana_records(raw)


def katana_records(raw) -> list[dict]:
    findings = []
    for r in raw:
        if not isinstance(r, dict):
            continue
        req = r.get("request") or {}
        endpoint = (
            req.get("endpoint")
            or req.get("url")
            or r.get("endpoint")
            or r.get("url")
            or ""
        )
        method = (req.get("method") or r.get("method") or "GET")
        if endpoint:
            response = r.get("response") or {}
            body = response.get("body", "") if isinstance(response, dict) else ""
            context = response_context(r)
            markers = _surface_markers(str(body))
            findings.append({
                "type": "endpoint",
                "value": endpoint,
                "source": "katana",
                "response_context": context,
                "severity": "info",
                "detail": {
                    "method": method,
                    "discovered_from_source": True,
                    "surface_markers": markers,
                },
            })
            for reference in extract_response_references(str(body), endpoint):
                is_js_source = (
                    reference.get("kind") == "script_request"
                    and "javascript" in str(context.get("media_type") or "").casefold()
                )
                findings.append({
                    "type": "discovered_endpoint",
                    "value": reference["url"],
                    "source": "katana_js_route" if is_js_source else "katana_html",
                    # These facts describe the source document that exposed
                    # the route, not a response from the discovered route.
                    "discovery_context": {
                        "source_status": context.get("status"),
                        "source_media_type": context.get("media_type"),
                        "source_header_names": context.get("header_names", []),
                    },
                    "severity": "info",
                    "detail": {
                        "discovered_from": endpoint,
                        "reference_kind": reference.get("kind"),
                        "method": reference.get("method", "GET"),
                        "input_names": reference.get("input_names", []),
                        "enctype": reference.get("enctype", ""),
                        "file_input_names": reference.get("file_input_names", []),
                        "content_type": reference.get("content_type", ""),
                        "body_shape": reference.get("body_shape", ""),
                        "body_fields": reference.get("body_fields", []),
                        "surface_markers": markers,
                    },
                })
            headers = response.get("headers", {}) if isinstance(response, dict) else {}
            candidate = extract_credential_candidate(str(body), headers)
            if candidate:
                kind = str(candidate.get("kind") or "credential_candidate")
                findings.append({
                    "type": "credential_exposure",
                    "value": endpoint,
                    "source": ("katana_html_comment" if kind == "html_comment_pair"
                               else "katana_credential_candidate"),
                    "severity": "medium",
                    "detail": {
                        "exposure_kind": kind,
                        "credential_fields": candidate.get("fields", []),
                        "credential_pair_available": bool(candidate.get("username")
                                                           and candidate.get("password")),
                        "values_redacted": True,
                    },
                })
    return findings


def normalize_arjun(arjun_path: str | None) -> list[dict]:
    """Extracts discovered parameters from Arjun's JSON output.

    Arjun output varies by version; accept both legacy dict-of-lists and newer
    record-based payloads, as well as plain strings for param names.
    """
    if not arjun_path or not os.path.isfile(arjun_path):
        return []
    raw = _load_json(arjun_path)
    return arjun_records(raw)


def arjun_records(raw) -> list[dict]:
    findings = []

    def add_param(url: str, param: object) -> None:
        if param is None:
            return
        name = str(param)
        if not url:
            return
        findings.append({
            "type": "parameter",
            "value": f"{url}?{name}=",
            "source": "arjun",
            "severity": "info",
            "detail": f"param={name}",
        })

    # Arjun output format 1: {"http://target/path": ["param1", "param2"]}
    if isinstance(raw, dict):
        for url, params in raw.items():
            if isinstance(params, list):
                for p in params:
                    add_param(str(url), p)
            elif isinstance(params, str):
                add_param(str(url), params)
    # Arjun output format 2: list of records
    elif isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict):
                url = item.get("url") or item.get("endpoint") or item.get("target") or ""
                params = item.get("params") or item.get("parameters") or []
                if isinstance(params, dict):
                    params = list(params.keys())
                if isinstance(params, (list, tuple, set)):
                    for p in params:
                        add_param(str(url), p)

    return findings


def _severity_rank(severity: str) -> int:
    """Higher is more severe; missing severity is treated as least severe."""
    ranking = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
    return ranking.get(str(severity).lower(), 0)


def deduplicate(findings: list[dict]) -> list[dict]:
    """Removes repeated findings while keeping the most informative version.

    Named checks retain separate identities and distinct response contexts.
    For duplicates prefer stronger severity and then longer detail.
    """
    chosen = {}
    for f in findings:
        key = (str(f.get("type", "")), str(f.get("value", "")))
        if f.get("rule") or f.get("matcher") or f.get("response_context"):
            key += (str(f.get("source")), str(f.get("rule")), str(f.get("matcher")),
                    json.dumps(f.get("response_context"), sort_keys=True))
        if key not in chosen:
            chosen[key] = f
            continue

        current = chosen[key]
        current_rank = _severity_rank(current.get("severity"))
        candidate_rank = _severity_rank(f.get("severity"))
        current_detail = str(current.get("detail") or "")
        candidate_detail = str(f.get("detail") or "")

        if candidate_rank > current_rank or (
            candidate_rank == current_rank and len(candidate_detail) > len(current_detail)
        ):
            chosen[key] = f

    return list(chosen.values())


def normalize(nuclei_path: str | None = None,
              ffuf_path: str | None = None,
              katana_path: str | None = None,
              arjun_path: str | None = None) -> list[dict]:
    """Main entry point: combines and cleans output from all recon tools."""
    findings = []
    if nuclei_path:
        findings.extend(normalize_nuclei(nuclei_path))
    if ffuf_path:
        findings.extend(normalize_ffuf(ffuf_path))
    if katana_path:
        findings.extend(normalize_katana(katana_path))
    if arjun_path:
        findings.extend(normalize_arjun(arjun_path))
    return annotate_findings(deduplicate(findings))


if __name__ == "__main__":
    from config.settings import NUCLEI_OUTPUT, FFUF_OUTPUT
    result = normalize(NUCLEI_OUTPUT, FFUF_OUTPUT)
    print(f"{len(result)} normalized findings:")
    for f in result[:10]:
        print(f)
