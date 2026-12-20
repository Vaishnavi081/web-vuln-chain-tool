"""Validation for the pre-packet variant availability table."""

REASONS = {
    "no_sentence_makes_incomplete_dependency_claim",
    "source_describes_only_one_finding",
    "explicit_scope_separation_not_present",
    "mechanism_fully_explained_so_not_incomplete",
    "no_shared_resource_or_actor",
    "other",
}
VARIANTS = (
    "explicit_dependency",
    "cooccurrence_only",
    "insufficient_bridge",
    "scoped_unrelated_control",
)
EXPECTED = {
    "explicit_dependency": {"enables", "preconditions", "amplifies"},
    "cooccurrence_only": {"co_occurs"},
    "insufficient_bridge": {"unknown"},
    "scoped_unrelated_control": {"unknown", "co_occurs"},
}


def validate(table):
    if not isinstance(table, dict) or table.get("schema_version") != 1:
        raise ValueError("Unsupported availability-table schema")
    if table.get("status") not in {"pending_human_screen", "screened_zero_eligible_groups", "frozen", "amended"}:
        raise ValueError("Invalid availability-table status")
    rows = table.get("rows")
    if not isinstance(rows, list) or not rows:
        raise ValueError("Availability table needs source rows")
    seen = set()
    for row in rows:
        required = {"source_id", "publisher", "source_url", "access_date", "source_hash_sha256", "notes", "finding_pair", "variants", "status"}
        if not isinstance(row, dict) or not required <= set(row) or row["source_id"] in seen:
            raise ValueError("Malformed or duplicate availability source row")
        seen.add(row["source_id"])
        if row["status"] not in {"pending", "frozen", "amended"}:
            raise ValueError("Invalid availability source status")
        if not isinstance(row["finding_pair"], dict):
            raise ValueError("finding_pair metadata is required")
        if row["source_hash_sha256"] is not None:
            digest = row["source_hash_sha256"]
            if (not isinstance(digest, str) or len(digest) != 64
                    or any(char not in "0123456789abcdefABCDEF" for char in digest)):
                raise ValueError("source_hash_sha256 must be 64-character hexadecimal")
        variants = row["variants"]
        if not isinstance(variants, dict) or set(variants) != set(VARIANTS):
            raise ValueError("Availability row has the wrong variant columns")
        for cell in variants.values():
            if not isinstance(cell, dict) or "available" not in cell:
                raise ValueError("Invalid availability cell")
            available = cell["available"]
            if not (isinstance(available, bool) or available is None):
                raise ValueError("Invalid availability cell")
            if available is False:
                reason = cell.get("reason")
                if reason not in REASONS:
                    raise ValueError("Closed unavailable reason is required")
                if (reason == "other"
                        and (not isinstance(cell.get("other_note"), str)
                             or not cell["other_note"].strip())):
                    raise ValueError("Non-empty other_note is required for reason=other")
            if available is True:
                if not isinstance(cell.get("borderline"), bool):
                    raise ValueError("Available cells need a boolean borderline flag")
                if cell.get("expected_class") not in EXPECTED[next(key for key, value in variants.items() if value is cell)]:
                    raise ValueError("Available cell has an invalid expected relationship class")
                for key in ("satisfying_section", "satisfying_sentence"):
                    if not isinstance(cell.get(key), str) or not cell[key].strip():
                        raise ValueError("Available cells need source evidence")
            elif available is False and cell.get("borderline") is not None and not isinstance(cell.get("borderline"), bool):
                raise ValueError("Unavailable cells need a boolean or null borderline flag")
    if table["status"] == "frozen" and any(
            row["status"] != "frozen"
            or any(cell["available"] is None for cell in row["variants"].values())
            for row in rows):
        raise ValueError("Frozen availability table requires all rows to be frozen")
    if table["status"] == "amended" and any(row["status"] == "pending" for row in rows):
        raise ValueError("Amended availability table cannot contain pending rows")
    if table["status"] == "screened_zero_eligible_groups":
        primary_rows = [row for row in rows
                        if row["source_id"].startswith("SCREEN-")]
        if not primary_rows or any(
                cell["available"] is not False
                for row in primary_rows for cell in row["variants"].values()):
            raise ValueError("Zero-eligible screen requires unavailable primary cells")
        if table.get("decision", {}).get("status") != "complete_stop_same_pair_search":
            raise ValueError("Completed screen requires recorded decision")
    return True
