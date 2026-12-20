"""Local privacy inventory. Only fixed vocabulary summaries reach the model."""
import json
from collections import Counter

TYPES = {"document", "stylesheet", "image", "media", "font", "script", "xhr", "fetch",
         "manifest", "texttrack", "eventsource", "ping", "other"}


class Counts(Counter):
    def __init__(self):
        super().__init__()
        self.responses = Counter()
        self.cookies = Counter()
        self.unknown = Counter()


def policy_rules(path):
    if not path:
        return {}
    rules = json.loads(path.read_text())
    allowed = {f"{scope}_origin_{kind}_request" for scope in ("same","other") for kind in TYPES}
    if not isinstance(rules, dict) or not rules.keys() <= allowed:
        raise ValueError("Policy must map request categories to expectations")
    for rule in rules.values():
        if (not isinstance(rule, dict) or not rule or
                not rule.keys() <= {"expected", "allow_set_cookie"} or
                any(type(value) is not bool for value in rule.values())):
            raise ValueError("Use boolean expected or allow_set_cookie fields")
    return rules


def enrich(report, counts, rules):
    for event in report["observations"]:
        kind = event["kind"]
        rule = rules.get(kind, {})
        n = event["count"]
        responses = getattr(counts, "responses", {}).get(kind, 0)
        cookies = getattr(counts, "cookies", {}).get(kind, 0)
        unknown = getattr(counts, "unknown", {}).get(kind, 0)
        cookie_state = ("observed" if cookies else "unknown" if unknown or responses < n
                        else "not observed")
        event.update(response_count=responses, set_cookie_count=cookies,
                     set_cookie_state=cookie_state, policy=rule, comparisons=[])
        if "expected" in rule:
            event["comparisons"].append("expected category" if rule["expected"] else "unexpected category")
        if rule.get("allow_set_cookie") is False:
            event["comparisons"].append({"observed":"cookie policy conflict", "unknown":"cookie evidence incomplete",
                                         "not observed":"no cookie conflict observed"}[cookie_state])
        event["confidence"] = "observed request category only"
        event["follow_up"] = ("Compare the declared purpose and cookie permissions with the app owner. "
                              "Reconcile any mismatch before changing the notice or configuration.")
    report["policy"] = rules
    report["unobserved_rules"] = sorted(set(rules)-set(counts))
    for hit in report.get("hits", []):
        event = next(e for e in report["observations"] if e["id"] == hit["original_id"])
        hit["document"] += (" | response " + ("observed" if event["response_count"] else "unconfirmed")
                            + " | Set-Cookie " + event["set_cookie_state"] + " | "
                            + (", ".join(event["comparisons"]) or "no applicable comparison"))


def graph(report):
    nodes = {"S":"Browser session"}
    edges = []
    def connect(a, relation, b):
        edges.append(dict(source=a, relation=relation, target=b))
    for i, event in enumerate(report["observations"], 1):
        eid = event["id"]
        nodes[eid] = event["kind"] + " x" + str(event["count"])
        connect("S","observed",eid)
        rid = f"B{i}"
        nodes[rid] = f'{event["response_count"]} responses. Set-Cookie {event["set_cookie_state"]}'
        connect(eid,"aggregate",rid)
        if event["comparisons"]:
            pid = f"P{i}"
            nodes[pid] = ", ".join(event["comparisons"])
            connect(eid,"policy comparison",pid)
    for hit in report.get("hits", []):
        ref = hit["citation"]
        nodes[ref] = "Retrieved " + ref
        connect(ref,"summarizes",hit["original_id"])
    for i, item in enumerate(report["generation"].get("assessments", []), 1):
        hid = f"H{i}"
        nodes[hid] = hid + " model " + item["decision"]
        for ref in dict.fromkeys(item["citations"]):
            connect(hid,"cites",ref)
    case = report.get("review_case", {})
    for item in case.get("findings", []) + case.get("hypotheses", []):
        key = item["id"]
        nodes[key] = "Privacy hypothesis" if key.startswith("H") else "Individual finding"
        for ref in item["citations"]:
            connect(key, "cites", ref)
        if key.startswith("H"):
            for member in item["findings"]:
                connect(key, "compares", member)
    return dict(nodes=nodes, edges=edges)


def mermaid(data):
    lines = ["# Passive privacy evidence", "", "Edges show observations and citations only.", "", "~~~mermaid", "flowchart LR"]
    lines.extend(f'  {key}["{key} · {label}"]' for key,label in data["nodes"].items())
    lines.extend(f'  {e["source"]} -->|{e["relation"]}| {e["target"]}' for e in data["edges"])
    return "\n".join(lines+["~~~",""])
