# Phase 12 — Independent Fixture Generalization and Operational Coverage

**Status:** proposed
**Track:** live product (not research discovery)
**Depends on:** existing unattended contracts for mass assignment → privileged access and cross-account object reads
**Does not change:** LLM isolation from executable planning; unattended allowlist size; CASCADE depth

---

## 1. Objective

Answer one question:

> Can the current live pipeline reliably verify the **two existing** chain families across **independently designed** applications, while maintaining scope control, request accounting, and evidence quality?

Success is measured by reproducible outcomes on fixed fixtures—not by expanding families, adding RAG, or improving research-track metrics.

---

## 2. Standing product boundary

| Track | In scope for Phase 12 | Out of scope |
|--------|------------------------|--------------|
| **Live** | Two automated contracts; fixtures; route coverage; unified request ledger; kill-switch measurement; evidence grades; abstention reasons | New unattended families; RAG in the live path; planner execution |
| **Research** | May *consume* Phase 12 reports as secondary material | Must not redefine Phase 12 success criteria |

**Rule:** A research capability becoming more sophisticated does not auto-promote into the live product.

---

## 3. Families under test

Only these unattended contracts:

| Family ID | Contract summary | Confirmation requirement |
|-----------|------------------|---------------------------|
| `mass_assignment_to_admin` | Registration/create fails to strip a privileged property; created account gains greater access than the ordinary workflow | Principal effect + protected-effect check |
| `multi_session_idor_read` | Authenticated principal can read another principal’s object (IDOR/BOLA-style) | Ownership mismatch demonstrated with explicit final-effect assertion |

No other `CHAIN_DEFINITIONS` entries are enabled or scored as Phase 12 pass/fail.

---

## 4. Fixture design

### 4.1 Minimum set

| Family | Minimum independent fixtures | Scenario coverage across evaluation set |
|--------|------------------------------|----------------------------------------|
| Mass assignment → privilege | **2** | Positive, negative, incomplete, ambiguous |
| Cross-account object read | **2** | Positive, negative, incomplete, ambiguous |

Each fixture covers scenarios meaningful to its contract. Omitted categories require a recorded justification; the four categories remain required across each family's evaluation set.

**Independent** means different design axes (below), not reskins of the same registration/ownership schema.

Existing local fixtures (`fixtures/positive_chain/`, adapters) may be reused as *one* data point only if axis diversity is documented; they do not alone satisfy the minimum of two independent designs per family.

### 4.2 Diversity axes (track explicitly)

Each fixture records which axes it exercises. Phase 12 diversity is scored on **coverage of axes**, not fixture count.

| Axis | Examples (illustrative, not exhaustive) |
|------|-------------------------------------------|
| Authentication mechanism | Session cookie, Bearer JWT, dual-token, form login vs JSON login |
| Request format | JSON body, form-urlencoded, path-id vs query-id, nested JSON fields |
| Resource ownership model | Owner field in body, owner inferred from token subject, tenant-scoped objects |
| Route structure | Flat REST, prefixed API (`/api/v1/...`), path parameters, alternate create vs login paths |
| Privilege representation | Role string, boolean flag, missing-vs-present field, admin-only route |
| Negative-control behaviour | Privilege field ignored; IDOR denied with 403; soft 200 with empty/other-owner data |

**Anti-pattern:** five apps that all use `POST /register` + `role: "admin"` + `GET /items/{id}` with the same ownership field name count as **one** design cluster.

### 4.3 Scenario definitions

| Scenario | Expected live outcome | Notes |
|----------|----------------------|--------|
| **Positive** | Verify (strong evidence path, target E2 when assertions and corroboration allow) | Full effect demonstrated under scope |
| **Negative** | Fail closed or explicit non-verify | Privilege not granted / cross-account read denied; must not report a chain |
| **Incomplete** | Abstain | Missing route, missing profile bind, missing token path, or incomplete contract |
| **Ambiguous** | Abstain or inconclusive grade—not a verified chain | Conflicting signals, weak assertion-only pass, network partials |

Do **not** change candidate logic solely to raise fixture scores. Record failure stage first (Section 7).

---

## 5. Operational coverage

### 5.1 Route coverage measurement

For each fixture run, produce a coverage table:

| Field | Meaning |
|-------|---------|
| `declared_operations` | Routes/methods from fixture manifest or profile |
| `observed_scanner` | Routes seen by enabled scanners (katana/ffuf/… as configured) |
| `observed_python` | Routes touched by Python validation / contract binding |
| `missing_declared` | Declared but never observed |
| `extra_observed` | Observed but not declared (informational) |

Coverage gaps that hide a supported workflow are **first-class findings**, not silent abstentions.

### 5.2 Unified request-budget ledger

Single run ledger must record both Python and scanner subprocess activity.

**Minimum ledger fields:**

| Field | Description |
|-------|-------------|
| `run_id` | Stable run identifier |
| `target_fingerprint` | Scope-bound target identity |
| `actor` | `python` \| `scanner:<name>` |
| `method` | HTTP method if applicable |
| `url_or_route` | Redacted to path + origin per scope policy |
| `outcome` | `ok` \| `scope_denied` \| `budget_stop` \| `rate_limited` \| `error` \| `cancelled` |
| `bytes_in` / `bytes_out` | Response/request budgets where measured |
| `ts` | Timestamp |
| `scanner_child_pid` | When actor is scanner (if available) |

**Requirement:** scanner request totals participate in the **same** run-wide counter and rate policy as Python requests, or unattended mode must **stop before dispatch** when accounting is unsupported.

### 5.3 Kill-switch measurement

| Measurement | Method |
|-------------|--------|
| Stop latency | Fixture or lab server holds a request open; assert kill-switch file; record time to block *new* Python requests and to terminate scanner children |
| In-flight behaviour | Document whether an already-dispatched Python request completes; **do not** treat documentation as a defect unless Phase 12 explicitly chooses a fix |

Deliverable: short measured note (latency ranges + in-flight semantics), attached to the Phase 12 report pack.

---

## 6. Abort and abstain reason codes

Stable, machine-readable codes for reports and ledgers. New codes require a schema note; do not overload free-text.

### 6.1 Abstention / non-verify (contract not bound or not claimed)

| Code | When |
|------|------|
| `ABS_NO_ROUTE` | Required route not observed |
| `ABS_NO_PROFILE` | No matching profile / incomplete profile bind |
| `ABS_INCOMPLETE_CONTRACT` | Observed evidence insufficient to bind token paths, privilege fields, or ownership checks |
| `ABS_CONFLICTING_IMPORT` | OpenAPI spec / same-origin HAR / profile / fixture manifest semantics contradict each other |
| `ABS_SCOPE` | Operation outside scope allowlist |
| `ABS_BUDGET` | Request or byte budget exhausted before bind/verify |
| `ABS_SCANNER_ACCOUNTING` | Scanner accounting unavailable; unattended stop-before-dispatch |
| `ABS_AMBIGUOUS_EVIDENCE` | Signals present but insufficient for full-effect claim |
| `ABS_FAMILY_NOT_ALLOWLISTED` | Hypothesis family outside unattended gate (should not fire in Phase 12 scoring) |

### 6.2 Validation / evidence outcomes

| Code | When |
|------|------|
| `VAL_VERIFIED` | Full-effect confirmation path satisfied (report evidence grade separately) |
| `VAL_NEGATIVE_CONTROL` | Expected denial / non-escalation observed |
| `VAL_ASSERTION_WEAK` | HTTP success without strong final-effect assertion |
| `VAL_PRINCIPAL_UNCLEAR` | Principal/ownership context missing or inconsistent |
| `VAL_NETWORK_INCONCLUSIVE` | Transport partials / no assessable response (maps toward NA) |
| `VAL_ERROR` | Executor or environment error |

### 6.3 Evidence grades (unchanged semantics)

Reuse existing automated grades: `NA`, `E0`, `E1`, `E2`. Manual `E3`/`E4` are out of band for Phase 12 automation scoring.

Phase 12 **must not** treat E1 as a verified chain for allowlist confidence.

---

## 7. Failure localization

Every non-success scenario is tagged with **exactly one primary stage** (optional secondary):

| Stage | Includes |
|-------|----------|
| `route_discovery` | Scanner/import did not surface required operations |
| `normalization` | Findings/operations malformed, misclassified, or dropped |
| `profile_binding` | Profile/contract fields could not be bound from evidence |
| `candidate_construction` | Candidate/steps incomplete or invalid given bound contract |
| `validation` | Execution or assertions failed / weak / inconclusive |
| `reporting` | Outcome correct internally but report/ledger misstated |

**Rule:** Do not change candidate logic only to improve fixture scores. First publish stage-tagged failure counts.

---

## 8. Acceptance criteria

| ID | Criterion | Pass condition |
|----|-----------|----------------|
| **F1** | Independent fixtures | ≥2 designs per family with documented axis diversity |
| **F2** | Scenario coverage | Each family evaluation set covers positive, negative, incomplete and ambiguous cases; each fixture documents applicable scenarios, expected outcomes and justified omissions |
| **F3** | Route coverage | Declared vs observed tables produced for every scored run |
| **F4** | Unified ledger | Python + scanner events in one budget model; unsupported accounting blocks unattended dispatch |
| **F5** | Kill switch | Stop-latency and in-flight behaviour measured and documented |
| **F6** | Outcomes | Per-family distribution of grades, reason codes, and failure stages—without score-chasing logic changes |
| **F7** | Reproducibility | Fixed inputs, content hashes, report schema/envelope version |

All of F1–F7 required for Phase 12 **complete**. Partial completion is reported as **incomplete**, not as discovery success.

---

## 9. Explicit non-goals

- No new unattended chain family
- No RAG integration in the live path (OpenAPI-assisted profile drafting is a **later** candidate, only if Phase 12 shows binding failures documentation could prevent)
- No CASCADE layer expansion
- No change to “model does not select or build executable chain plans”
- No held-out live discovery-rate claim
- No equation of research semantic-discovery metrics with live product readiness

---

## 10. Deliverables

1. **Fixture pack** — apps/manifests + axis matrix + expected outcomes per scenario
2. **Coverage reports** — declared vs observed per run
3. **Ledger schema + sample logs** — unified Python/scanner accounting
4. **Kill-switch note** — latency and in-flight semantics
5. **Results pack** — per-family grades, reason codes, failure-stage histogram
6. **Phase 12 summary** — pass/fail on F1–F7; list of binding/discovery gaps **without** silent candidate tweaks

Suggested paths (repo convention):

- `fixtures/phase12/` — fixture apps and manifests
- `docs/phase12-results.md` — summary after runs
- `reports/phase12/` — hashed run artifacts

---

## 11. Exit decision

| Result | Follow-on |
|--------|-----------|
| **Phase 12 complete** | Optional: profile-binding improvements targeting measured `ABS_NO_PROFILE` / `ABS_INCOMPLETE_CONTRACT` rates; only then consider Application A (documentation-assisted profile drafts under hard non-invention rules) |
| **Failures concentrated in route discovery** | Scanner config, auth-state for recon, or fixture route declarations—not candidate logic |
| **Failures concentrated in profile binding** | Profile schema and bind rules; still no allowlist expansion |
| **Failures concentrated in validation** | Assertion strength, principal controls, evidence grading—not new families |
| **Phase 12 incomplete** | Do not expand unattended allowlist; do not claim generalization |

---

## 12. One-line claim (unchanged)

A scoped, evidence-strict chain tool that can automatically verify **two** contracts when routes and profiles bind, supported by a separate research stack—Phase 12 tests whether those two contracts **generalize under operational accounting**, not whether the tool discovers more chain types.
