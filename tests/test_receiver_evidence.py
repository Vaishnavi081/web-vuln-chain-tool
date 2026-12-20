import json

from benchmarking.receiver_evidence import compare_receipts


def test_receiver_correspondence(tmp_path):
    path = tmp_path / "access.jsonl"
    observation = dict(request_id="123", url="http://receiver/spec", method="GET",
                       referer=None, phase="baseline", evidence=["E3"])
    row = {k: observation[k] for k in ("request_id", "url", "method", "referer")}
    for rows, expected in [
        ([row], "exact_match"), ([dict(row, referer="http://app/")], "mismatch"),
        ([row, row], "unverified"), ([dict(row, url="http://receiver/other")], "unverified"),
        ([], "unverified"), ([{k:v for k,v in row.items() if k != "referer"}], "unverified"),
    ]:
        path.write_text("".join(json.dumps(r) + "\n" for r in rows))
        assert compare_receipts(path, [observation])["requests"][0]["comparison"] == expected
