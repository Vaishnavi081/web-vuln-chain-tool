# Frozen prompt comparison

The two packets paraphrase the Root Cause and Detection sections of the
[Codecov April 2021 postmortem](https://about.codecov.io/apr-2021-post-mortem/).
Both use the same supplied findings. The documented packet uses the reported
connection. The omission packet substitutes the checksum observation and
withholds the connection. E1 is an assistant paraphrase of Detection. The
omission packet is archived as a software smoke test and excluded from the
pilot and evaluation corpus. The passages reviewed
did not yield a qualifying natural incomplete claim for that pair.

Groq returned `enables` for the documented connection and `unknown` for the
omission. Both reports passed packet, citation, review-case, and report-envelope
checks using the frozen prompt hash recorded in the candidate register.
These results cover one cross-source development comparison. Independent
adjudication, a natural insufficient-bridge case, and final pilot acceptance
remain pending. The Codecov and Okta reports are development records.
