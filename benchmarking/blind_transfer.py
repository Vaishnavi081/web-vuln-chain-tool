"""Offline paired evaluation on Leaky Forms' published NYC desktop measurement table."""
import argparse
import csv
import hashlib
import io
import json
import random
import tarfile
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit

from benchmarking.evidence_fusion import correlate
from benchmarking.live_evidence import Session


def prepare(archive):
    csv.field_size_limit(10_000_000)
    with tarfile.open(archive, "r:gz") as table:
        with io.TextIOWrapper(table.extractfile("desktop_no_action_nyc_crawl.csv")) as stream:
            rows = csv.DictReader(stream, delimiter="\t")
            row = next(r for index, r in enumerate(rows, 1) if index == 13)
    address = row["search"]
    matches = [v for _, v in parse_qsl(urlsplit(row["request_url"]).query) if v == address]
    if (len(matches) != 1 or row["third_party_req"] != "True" or row["search_type"] != "email"
            or row["leak_type"] != "url_leaks" or row["is_any_field_filled"] != "True"):
        raise ValueError("Archive does not match the selected measurement")
    lag = float(row["request_timestamp"]) - float(row["field_fill_time"])
    if lag <= 0:
        raise ValueError("Unexpected event order")
    # Anonymize endpoints and values consistently, retaining the measured equality.
    a, b = "reader-a@example.invalid", "reader-b@example.invalid"
    cases = [(dict(form_value=a, recipient_query=urlencode({"field": a})), True),
             (dict(form_value=a, recipient_query=urlencode({"field": b})), False)]
    random.Random(2401).shuffle(cases)
    return cases, lag, row["is_req_sent_after_fill"]


def predict(events):
    site = "https://site.invalid/form"
    session = Session(site)
    # Capture currently sees navigation and outgoing requests. It has no form-fill handler.
    session.inspect_page_url(site)
    recipient = "https://recipient.invalid/collect?" + events["recipient_query"]
    matches = session.outbound_matches(site, recipient)
    # This benchmark measures source linkage before the optional response/status gate.
    # No archived scanner record or successful response is invented.
    combined = correlate(session, [])
    return dict(source_links=len(matches), review_candidates=len(combined))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("-o", "--output", required=True, type=Path)
    args = parser.parse_args()
    cases, lag, timing_flag = prepare(args.archive)
    predictions = [predict(events) for events, _ in cases]
    result = dict(dataset="Leaky Forms, desktop_no_action_nyc_crawl.csv, data record 13",
                  archive_sha256=hashlib.sha256(args.archive.read_bytes()).hexdigest(),
                  timestamp_delta_seconds=lag, archived_after_fill_flag=timing_flag,
                  control="counterfactual replacement of outgoing address",
                  cases=[dict(case=i, expected_link=expected, **pred,
                              correct=bool(pred["source_links"]) == expected)
                         for i, ((_, expected), pred) in enumerate(zip(cases, predictions), 1)])
    with args.output.open("x") as stream:
        json.dump(result, stream, indent=2)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
