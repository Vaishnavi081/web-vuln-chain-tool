"""Blinded incident classification. Scoring is a separate local operation."""
import argparse
import json
import random
from pathlib import Path

from web_chain_cli.dependency_review import JOINT_REASONING
from web_chain_cli.ranking import rank, MODEL

ROOT = Path(__file__).resolve().parent
METHODS = ("llm-only", "tfidf", "bm25", "semantic", "hybrid")
MODEL_ID = "openai/gpt-oss-20b"
NOTES = [
    "A procedure allowing a change does not establish that the change was made.",
    "Timing of a service outage can support a sequence without identifying its cause.",
    "Check whether affected systems actually depended on the unavailable resource.",
    "For removal or deletion, distinguish the intended scope from the objects actually removed.",
    "A network partition can separate nodes. Look for an observed change in connectivity or membership.",
    "Configuration changes may activate dormant behavior. Check which configuration took effect.",
    "A backup or recovery plan does not show that restoration succeeded.",
    "Loss of monitoring or alerts may conceal failures without causing the original failure.",
    "A capacity limit matters when demand or resource loss reaches that limit.",
    "A shared identifier can connect records when it refers to the same operation.",
    "Replication delay can separate the state seen by different database readers.",
    "The number of affected users describes impact without identifying the initiating event.",
]
SYSTEM = ("Assess a historical operational incident for human review. "
          + JOINT_REASONING +
          "Guidance is general advice only. Quote an exact nonempty substring of E1. "
          "Give the outcome, F1 role, F2 role and synthesis before choosing the decision.")
FIELDS = ("e1_quote", "outcome", "f1_role", "f2_role", "reason", "decision")
SCHEMA = dict(type="object", additionalProperties=False, required=list(FIELDS),
              properties={key: (dict(type="string", enum=["flag","abstain"])
                                if key == "decision" else dict(type="string"))
                          for key in FIELDS})


def retrieve(packet, method):
    if method == "llm-only":
        return []
    ids = list(range(len(NOTES)))
    scores, _ = rank(NOTES, " ".join(packet[k] for k in ("F1","F2","E1")), method, ids)
    return [dict(index=i, score=float(scores[i]), text=NOTES[i])
            for i in sorted(ids, key=lambda i: (-scores[i], i)) if scores[i] > 0][:2]


def run(output):
    from reasoning.llm_client import _call_groq
    packets = sorted((ROOT / "packets").glob("*.json"))
    if len(packets) != 12:
        raise ValueError("Expected 12 packets")
    rng = random.Random(701)
    rng.shuffle(packets)
    tasks = []
    for path in packets:
        packet = json.loads(path.read_text())
        if set(packet) != {"F1","F2","E1"} or not all(isinstance(x,str) for x in packet.values()):
            raise ValueError(path)
        methods = list(METHODS)
        rng.shuffle(methods)
        for method in methods:
            tasks.append((method, path.name, packet, retrieve(packet, method)))
    output.mkdir(parents=True, exist_ok=True)
    manifest = output / "protocol.json"
    data = json.dumps(dict(model=MODEL_ID, encoder=MODEL, system=SYSTEM, schema=SCHEMA,
                           notes=NOTES, tasks=tasks), indent=2)
    if manifest.exists() and manifest.read_text() != data:
        raise ValueError("Protocol changed. Use a new output directory.")
    if not manifest.exists():
        manifest.write_text(data)
    for n, (method, name, packet, notes) in enumerate(tasks, 1):
        dest = output / method / name
        if dest.exists():
            continue
        dest.parent.mkdir(exist_ok=True)
        print(n, method, name, flush=True)
        payload = dict(context=packet, guidance=[x["text"] for x in notes])
        raw = _call_groq(json.dumps(payload), 1500, SYSTEM, 4, model=MODEL_ID, response_schema=SCHEMA)
        try:
            answer = json.loads(raw)
        except ValueError:
            answer = {"invalid_response": raw}
        record = dict(context=packet, review=answer, retrieved=notes, method=method, model=MODEL_ID)
        tmp = dest.with_suffix(".tmp")
        tmp.write_text(json.dumps(record, indent=2))
        tmp.replace(dest)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    run(parser.parse_args().output)
