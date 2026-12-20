"""Join browser observations to a trusted receiver's JSONL access log."""
import json
import time


def compare_receipts(path, observations):
    wanted = {item["request_id"] for item in observations if item["request_id"]}
    matches = {}
    status = "read"
    try:
        with path.open("rb") as stream:
            for line in stream:
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                except (ValueError, UnicodeError):
                    if line.endswith(b"\n"):
                        raise
                    time.sleep(0.05)
                    line += stream.readline()
                    try:
                        row = json.loads(line)
                    except (ValueError, UnicodeError):
                        if line.endswith(b"\n"):
                            raise
                        status = "partial"
                        break
                key = row["request_id"]
                if key in wanted:
                    matches[key] = None if key in matches else row
    except (OSError, UnicodeError, ValueError, KeyError, TypeError):
        status = "log_unavailable_or_invalid"
        matches.clear()

    results = []
    for item in observations:
        ref = item["referer"]
        result = dict(evidence=item["evidence"], phase=item["phase"],
                      browser_referer="absent" if ref is None else "present",
                      comparison="unverified")
        row = matches.get(item["request_id"])
        if (item["request_id"] and row and row.get("url") == item["url"]
                and row.get("method") == item["method"] and "referer" in row
                and (row["referer"] is None or isinstance(row["referer"], str))):
            result.update(receiver_referer="absent" if row["referer"] is None else "present",
                          comparison="exact_match" if ref == row["referer"] else "mismatch")
            if status == "partial":
                result["comparison"] = "provisional_" + result["comparison"]
        results.append(result)
    return {"status": status, "requests": results}
