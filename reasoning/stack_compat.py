"""Filter clearly stack-specific hypotheses using recorded technology metadata."""


def filter_stack_incompatible_chains(findings, chains):
    technologies = set()
    for finding in findings:
        context = finding.get("response_context") if isinstance(finding, dict) else None
        if isinstance(context, dict) and context.get("technology"):
            technologies.add(str(context["technology"]).casefold())
    technologies.discard("")
    stack_text = " ".join(sorted(technologies))
    has_node_stack = any(name in stack_text for name in ("express", "node"))
    excluded = []

    # This family sends a JavaScript/NoSQL operator-shaped value, so require
    # positive Express/Node metadata rather than guessing the backend.
    if not has_node_stack and "nosql_injection_login" in chains:
        excluded.append("nosql_injection_login")

    if has_node_stack and "php" not in stack_text:
        excluded.extend(chain for chain in chains
                        if "php_type_juggling" in chain and chain not in excluded)

    return [chain for chain in chains if chain not in excluded], excluded
