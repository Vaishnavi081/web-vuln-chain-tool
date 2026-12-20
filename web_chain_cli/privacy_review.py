"""Ask Groq for privacy observations and optional comparisons of aggregate categories."""
import json

from web_chain_cli.case_review import validate

MODEL = "openai/gpt-oss-20b"


def array(fields):
    return dict(type="array", items=dict(type="object", properties=fields,
                required=list(fields), additionalProperties=False))


def supported(events, refs, a, b):
    if a["claim"].casefold() == b["claim"].casefold():
        return False
    left, right = a["citations"][0], b["citations"][0]
    if set(refs) != {left, right} or len(refs) != len(set(refs)):
        return False
    x, y = events[left], events[right]
    if left == right:
        return any("conflict" in label or label.startswith("unexpected ") for label in x["comparisons"])
    if x["kind"].split("_origin_")[-1] != y["kind"].split("_origin_")[-1]:
        return False
    def observed_fields(e):
        return {k: v for k,v in e.items() if k.endswith("_state") and v != "unknown"}
    u, v = observed_fields(x), observed_fields(y)
    return x["kind"] != y["kind"] and any(u[k] != v[k] for k in u.keys() & v.keys())


def propose(report):
    from reasoning.llm_client import _call_groq
    events = {e["id"]: e for e in report["observations"]}
    evidence = {h["original_id"]: h["document"] for h in report["hits"]}
    if not evidence:
        return {"status": "no_matches"}, None
    text = {"type":"string"}
    fields = dict(id=text, claim=text, limits=text,
                  citations=dict(type="array", items=dict(type="string", enum=list(evidence))))
    properties = dict(findings=array(fields), hypotheses=array(dict(fields,
        findings=dict(type="array", items=text))))
    schema = dict(type="object", properties=properties, required=list(properties),
                  additionalProperties=False)
    prompt = (
        "You are a privacy reviewer. Use only the supplied aggregate browser summaries. "
        "Write concise printable single-line plain text. Provide individual findings F1, F2, "
        "etc. Each states one observed fact or explicit policy expectation, cites exactly "
        "one E ID and explains limits. Include standalone observations. "
        "Optional H1, H2 etc compare two F IDs. Only two relationships are allowed. "
        "Compare explicitly different known observations for the same resource type across "
        "origin categories, citing both E IDs. Or describe a recorded policy mismatch in one "
        "category using the supplied expectation and observation, citing that single E ID. "
        "Missing evidence does not establish absence. Header presence does not prove user impact. "
        "Otherwise return an empty hypotheses array. Never infer a policy, tracker, storage, "
        "ownership, vulnerability or cause. "
        "Do not give instructions. Use empty arrays where unsupported."
    )
    payload = json.dumps(dict(question=report["query"], records=evidence))
    reply = json.loads(_call_groq(payload, 3500, prompt, 0, model=MODEL, response_schema=schema))
    if not isinstance(reply, dict) or any(not isinstance(reply.get(k), list) for k in properties):
        raise ValueError("Malformed privacy review")
    generation = dict(status="completed", model=MODEL, withheld=0)
    case = dict(evidence=evidence, findings=reply["findings"], hypotheses=[], source="groq_privacy")
    if not case["findings"]:
        generation["withheld"] = len(reply["hypotheses"])
        return generation, None
    validate(case)
    by_id = {f["id"]:f for f in case["findings"]}
    if any(len(f["citations"]) != 1 for f in case["findings"]):
        raise ValueError("Each finding requires one category")
    for item in reply["hypotheses"]:
        try:
            validate(dict(case, hypotheses=case["hypotheses"]+[item]))
            a, b = (by_id[key] for key in item["findings"])
            if not supported(events, item["citations"], a, b):
                raise ValueError("Unsupported comparison")
        except (TypeError, KeyError, ValueError):
            generation["withheld"] += 1
        else:
            case["hypotheses"].append(item)
    return generation, case
