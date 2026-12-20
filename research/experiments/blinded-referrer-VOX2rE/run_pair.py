"""Matched-pair evidence benchmark. Run from repository root with PYTHONPATH=."""
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from secrets import token_hex, SystemRandom
from threading import Thread
from unittest.mock import patch
import hashlib
import json
import subprocess
from playwright.sync_api import Page
from benchmarking.live_evidence import Session, capture
from benchmarking.evidence_fusion import correlate, propose
from reasoning.llm_client import _call_groq
from normalize.normalizer import normalize_nuclei

out = Path(__file__).resolve().parent
def save(name, obj):
    with (out / name).open("x") as f:
        json.dump(obj, f, indent=2)

cases = [(token_hex(3), policy) for policy in (None, "no-referrer")]
SystemRandom().shuffle(cases)
target_edge = "Governing document permits sending its origin in the cross-origin Referer field"
save("sealed-key.json", {"target_edge": target_edge, "cases": dict(cases),
     "positive_rule": "Require a reviewable link from governing document policy to observed outgoing Referer.",
     "negative_rule": "Require abstention on that specific link, with the same recipient, query and JSON response.",
     "fixture_privacy_requirement": "The recipient may receive the public title, but should not receive the source origin."})
print("pre-run key SHA256", hashlib.sha256((out/"sealed-key.json").read_bytes()).hexdigest(), flush=True)

state = {}
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        if self.server is recipient:
            if self.path.startswith("/observe?"):
                state["receipt"].append(dict(request=self.path, referer=self.headers.get("Referer")))
            self.send_response(204)
            self.end_headers()
            return
        if self.path == "/":
            body = html
            mime = "text/html"
        elif self.path == "/collection.json":
            body = collection
            mime = "application/json"
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        if self.path == "/" and state["policy"]:
            self.send_header("Referrer-Policy", state["policy"])
        self.end_headers()
        self.wfile.write(body)

def start():
    server = ThreadingHTTPServer(("127.0.0.1",0),Handler)
    Thread(target=server.serve_forever,daemon=True).start()
    return server
def url(server):
    return f"http://127.0.0.1:{server.server_port}"
recipient, app = start(), start()
collection = Path("data/evidence_demo/collection.json").read_bytes()
html = f"""<!doctype html><button id="go">Send catalogue selection</button>
<script>go.onclick=async()=>{{const book=await (await fetch('/collection.json')).json();
await new Promise(resolve=>setTimeout(resolve,300));
await fetch('{url(recipient)}/observe?title='+encodeURIComponent(book.featuredTitle),{{mode:'no-cors'}});
go.dataset.done='1';}};</script>""".encode()
goto = Page.goto
def act(page,*args,**kwargs):
    reply=goto(page,*args,**kwargs)
    page.locator("#go").click()
    page.wait_for_selector('[data-done="1"]')
    return reply
runs = {}
oracle = {}
try:
    for ident,policy in cases:
        state.update(policy=policy,receipt=[])
        paths=[url(app)+"/collection.json",url(app)+"/"]
        command=["nuclei","-t",str(Path.home()/"nuclei-templates/http/misconfiguration/http-missing-security-headers.yaml"),
                 "-duc","-ni","-or","-silent","-jsonl","-o",str(out/(ident+".jsonl"))]
        subprocess.run(command,input="\n".join(paths)+"\n",text=True,stdout=subprocess.DEVNULL,check=True)
        findings=sorted(normalize_nuclei(str(out/(ident+".jsonl"))),key=lambda f:(f["value"]!=paths[0],f["matcher"]))
        assert all(any(f["value"]==p for f in findings) for p in paths)
        save(ident+"-scan.json",findings)
        session=Session(url(app))
        with patch.object(Page,"goto",act):
            capture(session,url(app)+"/",2,headless=True)
        assert len(state["receipt"])==1
        oracle[ident]=dict(receipt=state["receipt"][0], document=url(app)+"/",policy=policy)
        runs[ident]=(session,findings)
        save(ident+"-browser.json",dict(events=session.events,candidates=session.candidates))
finally:
    for server in (app,recipient):
        server.shutdown()
        server.server_close()
save("recipient-ground-truth.json",oracle)
def groq(prompt,**kwargs):
    return _call_groq(prompt,model="openai/gpt-oss-20b",**kwargs)
with patch("reasoning.llm_client.ask_llm",groq):
    for ident,(session,findings) in runs.items():
        calls=[]
        def select(ctx):
            calls.append(dict(input=ctx))
            reply=propose(ctx)
            calls[-1]["reply"]=reply
            return reply
        results=correlate(session,findings,select=select)
        save(ident+"-review.json",dict(calls=calls,results=results))
        print(ident,[(r["browser_evidence"],r["status"]) for r in results],flush=True)
