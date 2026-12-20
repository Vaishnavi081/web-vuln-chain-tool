# Seeded Chain Scenarios — Ground Truth

This file is the **ground truth** used to score chain-detection recall. It is
NOT fed to the reasoning LLM — the LLM only sees normalized recon findings and
must propose the chains itself. Keep `SEEDED_CHAINS_COUNT` in `main.py` equal to
the number of chains below (currently **3**).

Target: a **local** OWASP Juice Shop instance (`http://localhost:3000`), used
for authorized security research. Every chain maps to one or more documented
Juice Shop challenges — cross-reference the official guide at
https://pwning.owasp-juice.shop/ for the canonical write-ups.

## Confidence labels

Each step is tagged:
- `[CONFIRMED]`  — well-documented, stable Juice Shop behaviour.
- `[VERIFY]`     — correct in pattern, but the exact path / field / status
                   should be confirmed against the running instance before you
                   rely on it (run `scripts/verify_chains.py` once it exists, or
                   boot the target and check manually). Nothing here is claimed
                   as verified against *your* instance until you've run it.

---

## Chain 1 — SQLi Login Bypass → Basket IDOR (BOLA)

**Juice Shop challenges:** "Login Admin" (SQL injection) + "View Basket" /
"Basket Access" (broken object-level authorization).
**Pattern id:** `sqli_auth_bypass_to_idor`

Two individually-flagged issues (an injectable login, an object endpoint with no
ownership check) combine into account-data disclosure.

1. `[CONFIRMED]` **SQLi login bypass.** `POST /rest/user/login` with an email of
   `' OR 1=1--` closes the WHERE clause and logs you in as the first user in the
   table (the admin). The response JSON contains `authentication.token` (a JWT)
   and `authentication.bid` (your basket id).
   - Proves: authentication bypassed; session token captured.
2. `[VERIFY]` **Basket IDOR.** `GET /rest/basket/{id}` with the captured token
   as `Authorization: Bearer <token>`, using a basket `id` you do **not** own
   (e.g. `1` or `2`), returns `200` with that basket's contents.
   - Proves: object-level authorization is missing — you read another user's
     basket. Confirm the exact id that isn't yours against the live instance.

**Auto-validatable end-to-end:** yes (pure HTTP).

---

## Chain 2 — JWT Forgery → Admin Escalation

**Juice Shop challenges:** the JWT/token-forgery family ("Unsigned JWT token" /
"Forged" challenges) + an admin-only endpoint.
**Pattern id:** `jwt_forgery_to_admin`

A token-verification weakness plus an admin endpoint = privilege escalation.

1. `[VERIFY]` **Obtain a normal session**, then **forge a token** claiming the
   admin identity (`email: admin@juice-sh.op`). Stock Juice Shop has accepted
   forged tokens via more than one weakness depending on version — the
   `alg: none` ("unsigned JWT") path, and tokens signed with the project's
   publicly-known RSA private key. **Which weakness your instance accepts must
   be confirmed empirically** — do not assume a specific one works until tested.
2. `[VERIFY]` **Use the forged token** as `Authorization: Bearer <forged>`
   against an admin-only endpoint (candidate: `GET /api/Users`, which should
   return the full user list only for an admin). Confirm the gating endpoint and
   its unauthenticated vs admin behaviour on the live instance.
   - Proves: forged identity reaches admin-only functionality.

**Auto-validatable end-to-end:** partial. The forging helper now exists
(`validation/jwt_forge.py`, strategies `none` / `hs256_secret` / `rs256_key`),
and the validator runs it via a `forge_jwt` step. What remains strictly
empirical is **which strategy this instance accepts** and the **exact admin
endpoint + claim shape** — all still `[VERIFY]`. The forging itself is proven
offline by tests; live acceptance is not claimed until run.

Concrete step encoding (validator schema):
```
1. POST /rest/user/login  (as a normal/low-priv user)      -> extract {token}
2. action: forge_jwt, source={{token}},
   overrides={"data": {"email": "admin@juice-sh.op"}},
   strategy="none"                                          -> bind {forged_token}
3. GET  <admin-only endpoint>  Authorization: Bearer {{forged_token}}
   expect {"status": 200, ...}                              -> proves escalation
```
Step 1's claim path (`authentication.token`), step 2's override shape
(`data.email` vs top-level), and step 3's endpoint are the `[VERIFY]` points to
pin against the live instance. If `none` is rejected, retry step 2 with
`hs256_secret` (secret = the server's RS256 public-key PEM) or `rs256_key`.

---

## Chain 3 — Mass-Assignment Registration → Admin Escalation

**Juice Shop challenges:** the privileged-registration challenge (registering an
account with an `role` the API should not accept) + an admin-only endpoint.
**Pattern id:** `mass_assignment_to_admin`

Chosen over the earlier stored-XSS→session-hijack idea because it is fully
HTTP-validatable end-to-end (no browser-victim harness, no exfiltration sink),
deterministic, and a distinct vuln class from Chains 1–2. Contrast with Chain 2:
there the attacker *forges a token* for an account that doesn't exist; here they
*create a real privileged account* via a property the API fails to strip.

1. `[VERIFY]` **Mass-assignment registration.** `POST /api/Users` with a normal
   `email`/`password` **plus** an extra `role` property set to `admin`. If the
   endpoint doesn't strip it, the created user is persisted with admin role.
   - Proves (HTTP-validatable): the privileged property was accepted — confirm
     the exact field name (`role`) and success status on the live instance.
2. `[VERIFY]` **Log in** as that account: `POST /rest/user/login` → extract
   `authentication.token`.
   - Proves: the mass-assigned account is usable; token captured.
3. `[VERIFY]` **Reach admin-only functionality** with that token
   (`Authorization: Bearer {{token}}`) against an admin-gated endpoint (candidate:
   `GET /api/Users`, full user list). Confirm the gating endpoint live.
   - Proves: broken access control — a self-registered account holds admin
     privilege it should never have been granted.

Concrete step encoding (validator schema):
```
1. POST /api/Users  body={email, password, role:"admin"}  expect status_in[200,201]
2. POST /rest/user/login  body={email, password}          -> extract {token}
3. GET  <admin endpoint>  Authorization: Bearer {{token}}  expect status 200
```

**Auto-validatable end-to-end:** yes (pure HTTP, uses the validator's existing
extract/substitute). The `[VERIFY]` points are the field name, the success
status of step 1, and the exact admin endpoint — all confirmable on first live
run. The stored-XSS→session-hijack chain remains a good *future* stretch goal
if a headless-browser victim harness is ever added.

---

## Chain 4 — Path Traversal → Secret / Configuration Leak

**Pattern id:** `path_traversal_to_secret_leak`

1. **Path Traversal file request.** Requests endpoints handling file parameters with dot-dot-slash traversal sequences (e.g. `../../../../etc/passwd` or `.env`).
2. **Secret Extraction & Verification.** Reads returned configuration parameters, database credentials, or secret keys.

---

## Chain 5 — Server-Side Request Forgery (SSRF) → Internal Metadata

**Pattern id:** `ssrf_to_internal_metadata`

1. **SSRF invocation.** Submits internal loopback or cloud metadata IPs (e.g. `http://169.254.169.254/latest/meta-data/` or `127.0.0.1`) to an endpoint accepting URL inputs.
2. **Response validation.** Evaluates responses for internal system configurations, tokens, or instance metadata.

---

## Chain 6 — CORS Misconfiguration → Sensitive Data Exposure

**Pattern id:** `cors_misconfig_to_data_theft`

1. **Origin Reflection test.** Sends arbitrary external `Origin` headers to authenticated endpoints.
2. **Access validation.** Verifies if `Access-Control-Allow-Origin` and `Access-Control-Allow-Credentials: true` are reflected to permit unauthorized cross-origin reading.

---

## Chain 7 — Open Redirect → Token / Credential Theft

**Pattern id:** `open_redirect_to_auth_theft`

1. **Unvalidated redirect test.** Submits an external destination to login/callback redirect parameters.
2. **Redirection check.** Verifies 3xx redirect status code to the external origin.

---

## Chain 8 — Broken Object-Level Authorization (BOLA/IDOR) → Account Takeover

**Pattern id:** `idor_to_account_takeover`

1. **Object manipulation.** Sends an update or password/email reset payload directly referencing a different user's object ID.
2. **Access validation.** Checks if the profile or role modification was accepted for the target object without authentication verification.

---

## Scoring note

Recall = (chains whose validatable legs the tool confirms) / 3. All three chains
are now HTTP-validatable end-to-end (Chain 2 via the `forge_jwt` step). Still be
explicit in the write-up about *which legs* were machine-confirmed on the live
instance versus asserted from documentation — every step above is tagged
`[VERIFY]` until a run against the target confirms it. That distinction is the
whole point of the validation stage.
