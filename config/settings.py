"""Central configuration. Import from here everywhere else instead of
hardcoding paths/URLs in individual modules."""

import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

# ── Target ──────────────────────────────────────────────────────────
TARGET_URL = os.getenv("TARGET_URL", "http://127.0.0.1:3000")

# ── LLM ─────────────────────────────────────────────────────────────
GROQ_API_KEY = os.getenv("GROQ_API_KEY")
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY")
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL")

# Provider priority: if a provider is explicitly chosen, honor it. Otherwise,
# prefer configured API keys and only fall back to local Ollama when no cloud
# provider credentials are present. This avoids silently selecting Ollama just
# because localhost:11434 is the default URL, which was a major source of
# misconfiguration in the original logic.

# ── Agentic / RAG toggle ────────────────────────────────────────
# The live pipeline uses an in-memory TF-IDF retriever before the LLM by
# default. Set AGENTIC_RAG_ENABLED=false or pass --no-rag only when a
# deterministic non-retrieval run is explicitly desired. No persistent
# vector database is used by the live pipeline.
AGENTIC_RAG_ENABLED = os.getenv("AGENTIC_RAG_ENABLED", "true").lower() in ("1", "true", "yes")

if os.getenv("LLM_PROVIDER"):
    default_provider = os.getenv("LLM_PROVIDER").strip().lower()
elif GROQ_API_KEY:
    default_provider = "groq"
elif GEMINI_API_KEY:
    default_provider = "gemini"
elif ANTHROPIC_API_KEY:
    default_provider = "anthropic"
elif OLLAMA_BASE_URL:
    default_provider = "ollama"
else:
    default_provider = "ollama"

LLM_PROVIDER = os.getenv("LLM_PROVIDER", default_provider)

# Default model per provider
DEFAULT_MODELS = {
    "ollama": os.getenv("OLLAMA_MODEL", "llama3.2"),
    "groq": os.getenv("GROQ_MODEL", "openai/gpt-oss-20b"),
    "gemini": os.getenv("GEMINI_MODEL", "gemini-3.1-flash-lite"),
    "anthropic": os.getenv("ANTHROPIC_MODEL", "claude-sonnet-4-5"),
}

# Keep stale local environment files from selecting a removed model. The
# provider catalog is still authoritative, but this migration makes an old
# shell export of LLM_MODEL recover automatically on the next process start.
MODEL_MIGRATIONS = {
    "gemini-2.0-flash": "gemini-3.1-flash-lite",
}

if LLM_PROVIDER in DEFAULT_MODELS:
    configured_model = os.getenv("LLM_MODEL", DEFAULT_MODELS[LLM_PROVIDER])
    LLM_MODEL = MODEL_MIGRATIONS.get(configured_model, configured_model)
else:
    LLM_MODEL = os.getenv("LLM_MODEL", "llama3.2")


def get_model_for_provider(provider: str) -> str:
    """Returns the appropriate model for a given provider, respecting overrides."""
    prov = (provider or "").lower()
    if prov == LLM_PROVIDER.lower() and os.getenv("LLM_MODEL"):
        return os.getenv("LLM_MODEL")
    return DEFAULT_MODELS.get(prov, LLM_MODEL)

LLM_TIMEOUT = int(os.getenv("LLM_TIMEOUT", "120"))  # seconds
LLM_RETRIES = int(os.getenv("LLM_RETRIES", "8"))  # retry attempts
LLM_MAX_TOKENS = int(os.getenv("LLM_MAX_TOKENS", "2048"))
default_delay = "0.0" if LLM_PROVIDER == "ollama" else "1.0"
LLM_RATE_LIMIT_DELAY = float(os.getenv("LLM_RATE_LIMIT_DELAY", default_delay))

# Timeout for individual reconnaissance scanners (in seconds)
RECON_TIMEOUT = int(os.getenv("RECON_TIMEOUT", "120"))
ARJUN_TIMEOUT = int(os.getenv("ARJUN_TIMEOUT", "60"))

# ── Confidence-based hypothesis selection ────────────────────────────
# Minimum LLM confidence (0.0–1.0) to prefer LLM-generated steps over
# curated fallback steps.  Below this, fallback steps are tried first.
# Set to 0.0 to always try LLM steps first; 1.0 to always use fallbacks.
LLM_CONFIDENCE_THRESHOLD = float(os.getenv("LLM_CONFIDENCE_THRESHOLD", "0.5"))

# Maximum number of retry attempts when LLM steps fail before falling
# back to curated steps.  0 = no retries, just try once and fallback.
LLM_RETRY_ON_FAIL = int(os.getenv("LLM_RETRY_ON_FAIL", "1"))

# ── Paths ────────────────────────────────────────────────────────────
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = str(PROJECT_ROOT / "data")
RAW_DIR = f"{DATA_DIR}/raw"
NUCLEI_OUTPUT = f"{RAW_DIR}/nuclei_raw.jsonl"
FFUF_OUTPUT = f"{RAW_DIR}/ffuf_raw.json"
KATANA_OUTPUT = f"{RAW_DIR}/katana_raw.jsonl"
ARJUN_OUTPUT = f"{RAW_DIR}/arjun_raw.json"
BASELINE_OUTPUT = f"{RAW_DIR}/baseline_nuclei.jsonl"

# Configured active reconnaissance tools (comma-separated: nuclei,ffuf,katana,arjun).
# Keep the default footprint to surface discovery; heavier checks are opt-in.
ENABLED_SCANNERS = [
    s.strip().lower()
    for s in os.getenv("ENABLED_SCANNERS", "katana,ffuf").split(",")
    if s.strip()
]

# ── ffuf wordlist ────────────────────────────────────────────────────
# Homebrew SecLists default; fall back to a bundled small list if absent
_SECLISTS_PATH = "/opt/homebrew/share/seclists/Discovery/Web-Content/common.txt"
_FALLBACK_WORDLIST = str(PROJECT_ROOT / "data" / "wordlist_small.txt")
FFUF_WORDLIST = os.getenv(
    "FFUF_WORDLIST",
    _SECLISTS_PATH if os.path.isfile(_SECLISTS_PATH) else _FALLBACK_WORDLIST,
)

# ── Exploit-chain patterns this project targets ──────────────────────
# These are CHAIN PATTERNS (multi-step attack workflows) combining multiple
# individual flaws or exposed endpoints into verifiable attack paths.
CHAIN_DEFINITIONS = {
    "sqli_auth_bypass_to_idor": (
        "SQL injection in the login endpoint bypasses authentication; the "
        "resulting session token is then reused to read another user's object "
        "(e.g. a basket, profile, or order) via broken object-level authorization (IDOR/BOLA)."
    ),
    "nosql_injection_login": (
        "A discovered Express/Node login endpoint may pass attacker-controlled JSON or "
        "extended form fields to a NoSQL query without type or operator validation. Run one "
        "bounded $ne authentication probe against the observed login route. A successful HTTP "
        "response alone is only an observation; authenticated access or a seeded lab-oracle "
        "match is required for confirmation."
    ),
    "credential_login": (
        "A username/email and password pair exposed together in an observed response may be "
        "reused once against an observed login submission route. Keep the values in volatile "
        "runtime memory, redact them from prompts and reports, and treat a login-shaped HTTP "
        "response as observed unless the authenticated effect is independently verified."
    ),
    "jwt_forgery_to_admin": (
        "A token-verification weakness accepts a modified authentication token "
        "and grants access to a protected privileged operation. Confirmation "
        "requires an ordinary-session control and an exact final-effect check."
    ),
    "mass_assignment_to_admin": (
        "A registration/create endpoint fails to strip a privileged property "
        "from the request body, so the created account receives greater access "
        "than requested by the ordinary account workflow. Confirmation checks "
        "the created principal and a protected effect."
    ),
    "path_traversal_to_secret_leak": (
        "A path traversal / arbitrary file read vulnerability exposes server configuration "
        "or environment files (e.g., .env, config.json, or /etc/passwd), leaking sensitive "
        "API keys, signing secrets, or credentials that can be leveraged against protected endpoints."
    ),
    "ssrf_to_internal_metadata": (
        "Server-Side Request Forgery (SSRF) in an endpoint accepting URL parameters allows "
        "requesting internal services or cloud metadata (e.g. 169.254.169.254, 127.0.0.1), "
        "exposing internal service responses or cloud credentials."
    ),
    "cors_misconfig_to_data_theft": (
        "Overly permissive CORS configuration (e.g. reflection of arbitrary Origin headers "
        "with Access-Control-Allow-Credentials: true) enables unauthorized cross-origin "
        "reading of sensitive user data from authenticated API endpoints."
    ),
    "open_redirect_to_auth_theft": (
        "An unvalidated redirect parameter in an authentication or login flow allows "
        "diverting OAuth authorization codes, session tokens, or user credentials to an "
        "attacker-controlled domain."
    ),
    "idor_to_account_takeover": (
        "Broken object-level authorization (BOLA/IDOR) on user profile update or password "
        "management endpoints allows an attacker to modify another user's account details "
        "or credentials directly by manipulating user identifiers."
    ),

    # ── CTF-focused chain archetypes ──────────────────────────────────
    "ssti_to_rce": (
        "Server-Side Template Injection (SSTI) in a user-controlled input field rendered "
        "by a template engine (Jinja2, Mako, Tornado, Pebble, Freemarker, Twig, etc.) "
        "allows injecting template expressions (e.g. {{7*7}}, ${7*7}, #{7*7}) that are "
        "evaluated by the server. A confirmed arithmetic probe response (e.g. '49') "
        "demonstrates code evaluation, escalating to OS command execution or file read "
        "via engine-specific payload sequences to retrieve a CTF flag or /etc/passwd."
    ),
    "python_eval_to_rce": (
        "A Python/Flask calculation or code-expression endpoint evaluates attacker-controlled "
        "input. Start with one bounded arithmetic expression such as 2**64; a distinctive numeric result is "
        "evidence of evaluation only and does not establish OS command execution."
    ),
    "php_type_juggling_to_auth_bypass": (
        "PHP loose comparison (== instead of ===) or type coercion in login or token "
        "validation logic allows bypassing authentication by supplying type-confused values "
        "such as: integer 0 vs string '0abc', true vs any non-empty string, magic hash "
        "values (0e-prefixed MD5 collisions), or JSON null/boolean type confusion. "
        "Exploiting this pattern typically requires testing alternate content-type payloads "
        "(JSON vs form), numeric/boolean/null substitution in credential fields, or "
        "magic-hash passwords against a known username."
    ),
    "insecure_deserialization_to_rce": (
        "Insecure deserialization of attacker-controlled data (PHP serialize(), Python pickle, "
        "Java ObjectInputStream, Ruby Marshal, Node.js node-serialize) in a cookie, POST body, "
        "or API parameter allows injecting a crafted serialized object that triggers a "
        "dangerous gadget chain upon deserialization, achieving OS command execution, "
        "arbitrary file write, or object injection to bypass authorization checks."
    ),
    "race_condition_to_privilege": (
        "A race condition (TOCTOU — time-of-check to time-of-use) in a state-changing "
        "endpoint (e.g. coupon redemption, balance transfer, file upload, account activation) "
        "allows sending concurrent duplicate requests in a narrow time window to trigger the "
        "operation multiple times before the server records the state update, achieving "
        "double-spend, duplicate privilege grant, or repeated resource consumption."
    ),
    "graphql_introspection_to_bola": (
        "An exposed GraphQL endpoint with introspection enabled reveals the full schema "
        "(types, queries, mutations, fields). This schema is used to identify object "
        "queries or mutations with direct object references (e.g. user(id: X), order(id: X)) "
        "that lack authorization checks, allowing enumeration or modification of arbitrary "
        "objects belonging to other users (Broken Object-Level Authorization / BOLA)."
    ),
    "prototype_pollution_to_privilege": (
        "Client-side or server-side prototype pollution via a JSON merge, recursive assign, "
        "or query-string parser (e.g. ?__proto__[admin]=true or {\"__proto__\": {\"role\": \"admin\"}}) "
        "allows injecting properties onto the base Object prototype. If server-side "
        "authorization checks reference properties from the prototype chain (e.g. req.user.admin), "
        "prototype pollution can bypass access controls or escalate privileges without valid credentials."
    ),
    "file_upload_to_rce": (
        "A multipart file-upload endpoint may accept a file type or content that the application "
        "intended to reject. The first automated gate is deliberately non-executing: submit a "
        "benign canary file using the discovered field and record whether the server accepts or "
        "stores it. Acceptance alone does not prove code execution; any execution test requires "
        "an explicit, separately authorized workflow and an exact final-effect assertion."
    ),
    "multi_session_idor_read": (
        "Two fresh regular-user identities are created. The owner establishes or creates an "
        "object, then the other user requests that same object. A successful read showing the "
        "owner ID differs from the actor demonstrates broken object-level authorization."
    ),
}
CHAIN_TYPES = list(CHAIN_DEFINITIONS.keys())

# The unattended pipeline currently executes only workflows with a bounded,
# profile-described protocol and a final effect check. Add families here only
# when their complete contract is implemented and covered by positive and
# negative fixtures. The wider catalog remains available to offline research
# and advisory features.
LIMITED_AUTOMATED_CHAIN_TYPES = (
    "mass_assignment_to_admin",
    "multi_session_idor_read",
)

# Beginner-facing explanations and the evidence each family needs are kept
# beside the technical chain catalog.  The terminal renderer only presents
# these values.  Chain-specific wording must not be embedded in the renderer.
CHAIN_PRESENTATION = {
    "sqli_auth_bypass_to_idor": {
        "summary": "A login-query flaw can create a session without valid credentials. A separate access-control flaw can then expose another user's data.",
        "prerequisites": "An observed login route and a protected object route, plus a known regular-user identity or a safe way to create test identities.",
        "confirmation": "Show that the login bypass produced a session, then show that the session accessed an object owned by a different user.",
    },
    "nosql_injection_login": {
        "summary": "Login input changes the database query, which can let someone sign in without the right credentials.",
        "prerequisites": "An observed login route on an application with compatible NoSQL request handling.",
        "confirmation": "A bounded input probe must produce authenticated state or match a seeded lab oracle. A successful status code alone is insufficient.",
    },
    "credential_login": {
        "summary": "A credential exposed by one part of the application is reused to sign in to an account.",
        "prerequisites": "A credential pair and a matching observed login route.",
        "confirmation": "The credential must produce an authenticated session and a separately checked account effect. Secret values stay redacted.",
    },
    "jwt_forgery_to_admin": {
        "summary": "The server accepts a changed login token that grants access the ordinary session did not have.",
        "prerequisites": "An ordinary session, the same protected read route, and a profile-described token test.",
        "confirmation": "The ordinary session is denied, while the modified token passes an exact response check on that protected route.",
    },
    "mass_assignment_to_admin": {
        "summary": "The sign-up request accepted a privileged role. The new account then signed in and reached a feature restricted to privileged users.",
        "prerequisites": "An observed account-creation route, a role-like input, a login route, and a protected feature.",
        "confirmation": "Verify the privileged role on the created account, authenticate as that account, and confirm access to the protected feature.",
    },
    "path_traversal_to_secret_leak": {
        "summary": "A file-path flaw exposes a server file. Secrets in that file may then unlock another protected service or account.",
        "prerequisites": "An observed file or download route with a path-like input.",
        "confirmation": "Confirm a harmless, explicitly authorized file-read effect. Do not retrieve credentials or sensitive system files as proof.",
    },
    "ssrf_to_internal_metadata": {
        "summary": "A server-side fetch flaw reaches an internal service that ordinary visitors cannot access.",
        "prerequisites": "An observed URL-fetch input and an explicitly authorized internal test endpoint or lab oracle.",
        "confirmation": "Match a safe internal canary response. A request to an internal address or a status code alone is not confirmation.",
    },
    "cors_misconfig_to_data_theft": {
        "summary": "A browser trust-setting flaw may let an untrusted site read data from a user's signed-in session.",
        "prerequisites": "A protected data route and a browser-origin policy that can be checked without exposing user data.",
        "confirmation": "Verify the origin and credential response headers, then confirm a harmless authenticated read under the configured policy.",
    },
    "open_redirect_to_auth_theft": {
        "summary": "An unsafe redirect in a sign-in flow can send a sensitive login code or token to an outside site.",
        "prerequisites": "An observed redirect input connected to an authentication flow.",
        "confirmation": "Show that an untrusted destination is accepted in the relevant sign-in flow. A generic redirect alone does not prove token theft.",
    },
    "idor_to_account_takeover": {
        "summary": "An access-control flaw lets one user change another user's account details, which can lead to account takeover.",
        "prerequisites": "Two distinct regular-user identities and an observed account-update route tied to a user identifier.",
        "confirmation": "Show a denied same-resource baseline, then verify that one user's request changed the other user's account or credentials.",
    },
    "ssti_to_rce": {
        "summary": "A template-processing flaw evaluates user input. Evaluation alone does not prove that server commands can run.",
        "prerequisites": "An observed template-rendering input on a compatible server-side template surface.",
        "confirmation": "A safe expression can confirm template evaluation. Code execution needs a separate authorized proof and is not inferred from evaluation.",
    },
    "python_eval_to_rce": {
        "summary": "A Python expression endpoint evaluates user input. A calculation result does not prove server code execution.",
        "prerequisites": "An observed calculation or expression endpoint on a compatible Python application.",
        "confirmation": "A bounded arithmetic result can confirm evaluation only. The current validator does not confirm operating-system command execution.",
    },
    "php_type_juggling_to_auth_bypass": {
        "summary": "Loose type comparisons can treat different login values as equal and bypass a sign-in check.",
        "prerequisites": "An observed PHP-compatible login or token-validation route.",
        "confirmation": "A type-confused input must produce authenticated state and a separately checked protected effect.",
    },
    "insecure_deserialization_to_rce": {
        "summary": "The server trusts a crafted serialized object. Processing it can trigger unintended server-side actions.",
        "prerequisites": "An observed serialized-data input and a compatible deserialization surface.",
        "confirmation": "A safe lab marker must show the deserialization effect. The current validator does not confirm command execution.",
    },
    "race_condition_to_privilege": {
        "summary": "Two requests may arrive before the application records the first change, repeating an action or granting extra access.",
        "prerequisites": "A state-changing route and explicit authorization for a bounded concurrent test.",
        "confirmation": "Compare a baseline with the bounded concurrent result and verify the duplicated state change. Sequential success is insufficient.",
    },
    "graphql_introspection_to_bola": {
        "summary": "The GraphQL schema reveals object operations, and a separate access-control flaw may expose another user's objects.",
        "prerequisites": "An observed GraphQL endpoint, an object query, and two distinct regular-user identities.",
        "confirmation": "Verify that the actor can read an owner-controlled object while the returned owner differs from the actor.",
    },
    "prototype_pollution_to_privilege": {
        "summary": "Untrusted input changes shared object properties that authorization checks rely on, potentially granting extra access.",
        "prerequisites": "An observed JSON merge or nested-property input and a protected feature.",
        "confirmation": "Show a denied baseline and a safe, isolated lab marker demonstrating the privilege change.",
    },
    "file_upload_to_rce": {
        "summary": "An upload rule may accept a dangerous file. Acceptance alone does not show that the server executed it.",
        "prerequisites": "An observed upload route and an identified upload field.",
        "confirmation": "A benign canary can confirm upload handling only. The current validator does not confirm server-side execution.",
    },
    "multi_session_idor_read": {
        "summary": "One regular user owns an object, then a second regular user reads it. This connects an authenticated session to a missing owner check.",
        "prerequisites": "Two distinct regular-user accounts, a way to identify an owner-bound object, and a parameterized object-read route supported by an application profile.",
        "confirmation": "Verify the owner can read the object, then verify the second user can read the same object and its owner ID differs from the second user's ID.",
    },
}


def chain_presentation(chain_type: str) -> dict[str, str]:
    """Return catalog-owned beginner text and proof requirements for a family."""
    item = CHAIN_PRESENTATION.get(str(chain_type))
    if item:
        return dict(item)
    return {
        "summary": "This proposed chain connects more than one security condition. Its specific relationship needs review.",
        "prerequisites": "The run must provide evidence for each step in the proposed chain.",
        "confirmation": "The complete claim needs an explicit final-effect check. A failed or incomplete run is not proof that the target is safe.",
    }


if set(CHAIN_PRESENTATION) != set(CHAIN_TYPES):
    raise RuntimeError("Every chain family must have catalog-owned presentation metadata")

# Chains requiring an existing authenticated session / user context
POST_AUTH_CHAINS = [
    "jwt_forgery_to_admin",
    "idor_to_account_takeover",
    "graphql_introspection_to_bola",   # needs a live session for authenticated queries
    "prototype_pollution_to_privilege", # server-side variant acts on session context
]

# Entry-level chains that operate unauthenticated or obtain their own credentials
ENTRY_CHAINS = [c for c in CHAIN_TYPES if c not in POST_AUTH_CHAINS]
