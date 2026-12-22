# Offline contract readiness v1

`evidence.diagnostics.assess_contract_readiness` reads an `OperationInventory`
and an optional application profile mapping. It returns method-specific
operations alongside prerequisite diagnostics for the two enabled automated
families. It issues no requests and does not generate validation steps.

Each diagnostic has a stable prerequisite ID, a status, a reason code, evidence
observation IDs, and limitations. Status describes metadata coverage.
`supported` means recorded metadata exists for the stated prerequisite. It
does not mean a vulnerability or final effect was verified. Scanner and API
specification metadata yield `inferred`. An unrepresented route or field yields
`missing`, which says nothing about the deployed application's absence of that
feature. An unknown method yields `not_assessable`. A supplied route template
that contradicts its observed path yields `conflicting`.

The readiness interface exposes operations without a profile. Profile route
conventions, privilege-field names, and final assertions remain separately
identified as profile information. A configured final assertion never becomes
evidence of the final effect. When the inventory contains more than one origin,
the caller must select an origin before route prerequisites are assessed.

This version covers operation roles, one contract-specific field requirement
per family, the mass-assignment privilege convention, principal separation
limits, and final-assertion availability. It does not yet evaluate every
semantic condition in the executable contracts. The live evaluator and
validator continue to make their own decisions. Candidate generation and
Pass 2 reconsideration remain separate work.
