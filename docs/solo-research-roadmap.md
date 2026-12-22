# Roadmap: unattended, limited-scope chain discovery

The production goal is a target-agnostic live loop that gathers route evidence,
binds a small set of explicit security contracts, runs bounded checks, and
reports a chain only when its full effect is demonstrated. The main CLI now
runs without interactive human review for its automated chain contracts.

## Implemented in this increment

- The unattended gate covers two deterministic contracts: mass assignment to
  privileged access and cross-account object reads.
- Shared candidate parsing and execution contain no Juice Shop route or
  response-field assumptions. Candidate records require a validated class;
  only `basket_idor` is eligible for the separate Tier A candidate gate.
- Route, method, request fields, token paths, headers, claim values, and final
  response assertions come from observed operations and an optional local
  application profile. Missing routes or incomplete contracts cause abstention.
- OpenAPI and same-origin HAR imports add passive route evidence. They discard
  request values and do not replay imported traffic.
- Contradictory imported operation roles or field semantics prevent binding.
- Python validation and external scanner HTTP requests share one origin/path
  policy, run-wide request counter, rate limiter, scanner reserve, and audit
  events.
- Runs have a wall-clock deadline and per-response and total response-byte
  limits.
- Local fixtures exercise positive and negative results, alternate route and
  response conventions, and complete CLI runs without provider calls.

Current evidence establishes behavior on the covered contracts and fixtures.
It does not measure performance on arbitrary live applications.

## Current limits

- A target URL alone cannot describe every application's account creation,
  token, ownership, or privilege conventions. Those workflows need a matching
  private profile and route evidence from scanners, OpenAPI, or same-origin
  HAR. The tool abstains when it cannot bind them.
- Scanner coverage depends on installed scanner versions, their route
  discovery, authentication state, and application behavior. A missing route
  observation can hide a supported workflow.
- Other catalogue families, including the profile-described unsigned-JWT
  contract, are outside the unattended allowlist and remain advisory or
  separately testable.
- The kill switch blocks later requests and stops scanner subprocesses, while
  a request already dispatched upstream can finish before its timeout.
- There is no labeled, independently held-out corpus that supports a
  precision, recall, or broad discovery-rate claim.

## Next steps toward broader production confidence

1. Add independently implemented fixture applications for each automated
   family, including different request formats, authentication styles, and
   negative controls. Keep target-specific values in those fixtures or local
   profiles.
2. Use explicit OpenAPI security metadata to construct more of the profile
   contract when the specification provides enough information. Keep
   credential values, privilege target values, and effect assertions
   operator-supplied when they cannot be established from passive evidence.
3. Exercise scanner discovery against those fixtures with the installed
   scanner binaries and compare observed route coverage with each fixture's
   declared operations.
4. Test cancellation and timeout behavior with a server that holds a request
   open, then document the exact stop latency and any request that was already
   in flight.
5. Add another family only after a complete contract, bounded action policy,
   diverse positive and negative fixtures, and report evidence path exist.

Score advancement requires repeatable evidence for these acceptance
conditions, including complete outcomes on diverse positive and negative
fixtures.
