import hashlib,json,secrets,subprocess
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from threading import Thread
from contextlib import ExitStack
from urllib.parse import urlsplit,urlencode
from unittest.mock import patch
from pathlib import Path
from playwright.sync_api import Page
from benchmarking.live_evidence import Session,capture
from benchmarking.evidence_fusion import correlate
from normalize.normalizer import normalize_nuclei

out=Path(__file__).resolve().parent
def save(name,obj):
    with (out/name).open("x") as f: json.dump(obj,f,indent=2)
cases=[(secrets.token_hex(3),x) for x in (True,False)]
secrets.SystemRandom().shuffle(cases)
save("precommit.json",dict(cases=dict(cases),positive="as deployed: document missing Referrer-Policy and outgoing Referer contains document origin; require document-route scanner link pending review",negative="same GET, same document, add only no-referrer; require abstention",model="openai/gpt-oss-20b"))
assets={"/redoc":("text/html","/private/tmp/survey-redoc.html"),"/redoc/assets/index-CUehlkaD.js":("application/javascript","/private/tmp/redoc-demo-entry.js"),"/redoc/redoc.standalone.js":("application/javascript","/private/tmp/field-redoc-standalone.js")}
spec_path="/v2/specs/googleapis.com/calendar/v3/openapi.yaml"
save("snapshot.json",dict(page="https://redocly.github.io/redoc/",response_headers=Path("/private/tmp/survey-redoc-h.txt").read_text().splitlines(),sha256={p:hashlib.sha256(Path(file).read_bytes()).hexdigest() for p,(_,file) in assets.items()}))
state={}
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def do_GET(self):
        path=urlsplit(self.path).path
        if self.server is receiver and path==spec_path:
            state["receipts"].append(dict(path=path,referer=self.headers.get("Referer")))
            kind,file="application/yaml","/private/tmp/field-redoc-calendar.yaml"
        elif self.server is app and path in assets:
            kind,file=assets[path]
        else:
            self.send_error(404)
            return
        body=Path(file).read_bytes()
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin","*")
        self.send_header("Content-Type",kind+"; charset=utf-8")
        self.send_header("Content-Length",str(len(body)))
        if path=="/redoc" and not state["original"]:self.send_header("Referrer-Policy","no-referrer")
        self.end_headers()
        self.wfile.write(body)
def start(stack):
    s=stack.enter_context(ThreadingHTTPServer(("127.0.0.1",0),Handler))
    Thread(target=s.serve_forever,daemon=True).start()
    stack.callback(s.shutdown)
    return s
go=Page.goto
def browse(page,url,**kwargs):
    page.route("**/*",lambda r:r.continue_() if urlsplit(r.request.url).hostname=="127.0.0.1" else r.abort())
    with page.expect_response(lambda r:r.url==spec and r.status==200,timeout=20000):
        response=go(page,url,**kwargs)
    return response
with ExitStack() as stack:
    app,receiver=start(stack),start(stack)
    base=f"http://127.0.0.1:{app.server_port}"
    spec=f"http://127.0.0.1:{receiver.server_port}"+spec_path
    target=base+"/redoc?"+urlencode(dict(url=spec,nocors=""))
    for key,original in cases:
        state.update(original=original,receipts=[])
        raw=out/(key+".jsonl")
        subprocess.run(["nuclei","-u",target,"-t",str(Path.home()/"nuclei-templates/http/misconfiguration/http-missing-security-headers.yaml"),"-duc","-ni","-or","-silent","-jsonl","-o",str(raw)],stdout=subprocess.DEVNULL,check=True)
        findings=sorted(normalize_nuclei(str(raw)),key=lambda r:r["matcher"])
        assert findings
        s=Session(target)
        with patch.object(Page,"goto",browse):capture(s,target,2,headless=True)
        inputs=[]
        def hold(ctx):
            inputs.append(ctx)
            raise RuntimeError("local capture")
        rows=correlate(s,findings,select=hold)
        save(key+"-capture.json",dict(events=s.events,candidates=s.candidates,findings=findings,receiver=state["receipts"]))
        save(key+"-inputs.json",inputs)
        save(key+"-ranking.json",[dict(pair=r["browser_evidence"],ranking=r["ranking"]) for r in rows])
        assert len(state["receipts"])>=1 and inputs
