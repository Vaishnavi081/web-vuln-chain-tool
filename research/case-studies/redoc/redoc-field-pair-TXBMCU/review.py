import json,secrets
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from benchmarking.evidence_fusion import correlate,propose
from benchmarking.live_evidence import origin
from reasoning.llm_client import _call_groq
out=Path(__file__).resolve().parent
model="openai/gpt-oss-20b"
def only_groq(prompt,**kwargs):return _call_groq(prompt,model=model,**kwargs)
files=list(out.glob("*-inputs.json"))
secrets.SystemRandom().shuffle(files)
with patch("reasoning.llm_client.ask_llm",only_groq):
    for path in files:
        key=path.name.split("-")[0]
        payloads=json.loads(path.read_text())
        data=json.loads((out/(key+"-capture.json")).read_text())
        ev=data["events"]
        doc=next(e for e in ev if e["kind"]=="initiating_document")
        routes={r["value"]:doc["route_id"] for r in data["findings"]}
        assert len(routes)==1
        session=SimpleNamespace(scope=origin(next(iter(routes))),route_id=routes.__getitem__,events=ev,candidates=data["candidates"])
        calls=[]
        def select(ctx):
            assert ctx==payloads[len(calls)]
            reply=propose(ctx)
            calls.append(reply)
            return reply
        results=correlate(session,data["findings"],select)
        assert len(calls)==len(payloads)
        with (out/(key+"-decision.json")).open("x") as f:json.dump(dict(model=model,replies=calls,results=results),f,indent=2)
        print(key,[r["status"] for r in results])
