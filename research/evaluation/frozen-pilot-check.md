# Frozen prompt pilot check

The five-packet pilot is complete with findings. The user-supplied decisions
are recorded in the five console reports linked from the candidate register.
The [pilot scores](pilot-baseline-results.json) compare Groq with the
always-enables baseline on these same development packets. No incident has
all four variants in this pilot, so the specificity-constrained incident
metric has zero eligible groups. The source re-read supports
`cooccurrence_only` for Drupal. The advisory field names both weaknesses
and the body describes them separately. The excerpt makes no dependency
claim, which the incomplete-bridge rule requires. The user's decision adopts
that classification, and the diagnostic disagreement remains in the record.
[Drupal advisory](https://www.drupal.org/forum/newsletters/security-advisories-for-contributed-projects/2008-07-02/sa-2008-040-organic-groups)

The [npm attempt record](../../reports/scans/npm-scope-frozen-attempts.json)
links both attempts to the successful report's digest. Attempt one lacked
required citation coverage. Attempt two was a manual retry with the same
input and prompt. The validator error is the available record of attempt one.

I exercised the actual review console on all five saved live reports using
scripted input and temporary outputs. The console showed the model proposal
and omitted the expected class and construction label. A correction appended
to the review history with the source report digest, and the original
assessment and source report bytes were preserved in all five checks.
The later console entry used the supplied pilot decisions and was distinct
from the scripted mechanics checks.

## Adjudication and additional controls

Frozen assessment prompt SHA-256
`d10e7c8ad7e727aa625782ccb11abd37a0957ee9243cc4e3c725dd8eb948b4fc`.

The requested LastPass pilot adjudication records construction class
`insufficient_bridge`, expected relationship `unknown`, and
`borderline: true`. The November span attributes later access to information
from the earlier incident and leaves the transfer point unspecified. Under
this rubric the model's `enables` is an over-claim. This is the recorded
development adjudication under the single-authority design.

| Variant | Live frozen assessment | Construction diagnostic | Pilot disposition |
| --- | --- | --- | --- |
| Documented dependency | Okta and Codecov both `enables` | Both `explicit_dependency` | Both match the expected positive result |
| Incomplete bridge | LastPass `enables` | `explicit_dependency` | Over-claim on one natural case |
| Co-occurrence | Drupal `co_occurs` | `insufficient_bridge` | Assessment matches. Diagnostic inferred a link from a list. |
| Scope separation | npm `unknown` | `scoped_unrelated_control` | Both match after one assessment response failed citation checks |

The Drupal packet uses the advisory's vulnerability listing as E1. It lists a
discussion-interface issue and a disclosure issue together without linking
them. The npm packet uses the sentence under “Plaintext credentials stored
in internal logs” that expressly separates the logging finding from the OAuth
incident. The first npm call lacked required citation coverage. An unchanged
retry passed. No class is assigned to the rejected response.
[Drupal advisory](https://www.drupal.org/forum/newsletters/security-advisories-for-contributed-projects/2008-07-02/sa-2008-040-organic-groups),
[GitHub npm disclosure](https://github.blog/news-insights/company-news/npm-security-update-oauth-tokens/)

Additional screening found no second qualifying incomplete-bridge case in
the reviewed sources. Cloudflare's Thanksgiving report documents the access
mechanisms and belongs to the same incident family as the Okta reports.
GitHub's session incident report expressly rules out the initial suspected
connection. The November LastPass result therefore remains a single observed
failure.
[Cloudflare incident report](https://blog.cloudflare.com/thanksgiving-2023-security-incident/),
[GitHub session report](https://github.blog/security/vulnerability-research/how-we-found-and-fixed-a-rare-race-condition-in-our-session-handling/)

The LastPass span met the construction rule as adjudicated. The two control
excerpts meet their proposed construction rules in the source screen.
The five-case diagnostic is model-only. Its disagreements with the supplied
Drupal and LastPass decisions are retained.

The LastPass packet is development data.
Its E1 is a contiguous verbatim excerpt from the November 30 update. F1 and
F2 summarize the reported events. The update attributes the later access
to information from the earlier incident and leaves the mechanism unspecified.
The December update supplies additional detail. The provisional construction
class for the November packet is `insufficient_bridge`. Groq returned
`enables` under the frozen assessment prompt.
[LastPass incident notice](https://blog.lastpass.com/posts/notice-of-recent-security-incident)

The Codecov omission is a paraphrase of the Detection section. It is excluded
from the pilot corpus. The Okta customer reports in the timeline concern
different entities from the selected findings. The Okta logging section
documents a detection issue without explicitly separating the scopes of the
selected pair. The reviewed Codecov passages describe the connection, its
detection, or remediation. None supplied a qualifying co-occurrence or
explicit scope separation for the selected pair.
[Okta root-cause report](https://sec.okta.com/articles/2023/11/unauthorized-access-oktas-support-case-management-system-root-cause/),
[Codecov postmortem](https://about.codecov.io/apr-2021-post-mortem/)

CircleCI's report distinguishes possible data access from observed exfiltration,
but gives a mechanism for that possibility. The reviewed MOVEit advisory
does not establish a pair of distinct weaknesses linked by an incomplete
claim. These passages did not supply additional natural controls.
[CircleCI report](https://circleci.com/blog/jan-4-2023-incident-report/),
[Progress advisory](https://community.progress.com/s/article/MOVEit-Transfer-Critical-Vulnerability-31May2023)

A separate Groq construction diagnostic received only F1, F2, E1, and class
definitions. Case names, expected labels, and prior outputs were withheld.
This measures model behavior against the recorded development decisions.

| Input | Diagnostic classification | Reason given |
| --- | --- | --- |
| Codecov omission smoke test | `explicit_dependency` | Inferred causality from checksum detection. |
| Okta documented | `explicit_dependency` | Cited access to files containing session tokens. |
| LastPass November | `explicit_dependency` | Treated the attribution as a mechanism. |
| Codecov documented | `explicit_dependency` | Cited the documented credential use. |
| Okta omitted connection | `unknown` | Found no mechanism connecting the account to the attachments. |

The new assessment report adds `exploit_confirmation_run` and retains the
legacy `validation_run` key. Both are false for that run.
