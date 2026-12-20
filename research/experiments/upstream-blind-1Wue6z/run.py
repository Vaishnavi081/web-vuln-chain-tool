import json,secrets,subprocess
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from unittest.mock import patch
from urllib.parse import urlsplit
from playwright.sync_api import BrowserType,Page
from benchmarking.live_evidence import Session,capture
from benchmarking.evidence_fusion import correlate
from normalize.normalizer import normalize_nuclei
out=Path(__file__).resolve().parent/"standalone-pair"
out.mkdir()
def save(name,obj):
    with (out/name).open("x") as f: json.dump(obj,f,indent=2)
cases=[(secrets.token_hex(3),enabled) for enabled in (True,False)]
secrets.SystemRandom().shuffle(cases)
save("scoring-key.json",dict(cases=dict(cases),source="swagger-api/swagger-ui#8226",
    target="Configuration specification URL appears in badge image request query.",
    positive="Require config JSON to badge query evidence and a matching receiver record.",
    negative="No badge-transfer candidate and no badge request; distinguish model abstention from absent candidate."))
bundle=Path("/private/tmp/swagger-dist-4.14.3.bundle.js").read_bytes()
spec=Path("research/case-studies/swagger/swagger-flow-db0yIR/petstore.json").read_bytes()
html=b'''<!doctype html><div id="swagger-ui"></div><script src="/bundle.js"></script><script src="/preset.js"></script><script>fetch("/settings.json").then(r=>r.json()).then(cfg=>SwaggerUIBundle({...cfg,dom_id:"#swagger-ui",layout:"StandaloneLayout",presets:[SwaggerUIBundle.presets.apis,SwaggerUIStandalonePreset],plugins:[SwaggerUIBundle.plugins.DownloadUrl]}));</script>'''
state={}
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def do_GET(self):
        if self.server is sink:
            state["receipts"].append(self.path)
            self.send_error(404)
            return
        if self.server is api and self.path=="/openapi.json":
            state["spec_loads"]+=1
            body,mime=spec,"application/json"
        elif self.server is app and self.path=="/":
            body,mime=html,"text/html"
        elif self.server is app and self.path=="/settings.json":
            body=json.dumps(dict(url=spec_url,validatorUrl=badge_url if state["enabled"] else "none")).encode()
            mime="application/json"
        elif self.server is app and self.path=="/preset.js":
            body,mime=Path("/private/tmp/swagger-dist-4.14.3.preset.js").read_bytes(),"application/javascript"
        elif self.server is app and self.path=="/bundle.js":
            body,mime=bundle,"application/javascript"
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin","*")
        self.send_header("Referrer-Policy","no-referrer")
        self.send_header("Content-Type",mime+"; charset=utf-8")
        self.send_header("Content-Length",str(len(body)))
        self.end_headers()
        self.wfile.write(body)
def start(stack):
    srv=stack.enter_context(ThreadingHTTPServer(("127.0.0.1",0),Handler))
    Thread(target=srv.serve_forever,daemon=True).start()
    stack.callback(srv.shutdown)
    return srv
launch=BrowserType.launch
def local(browser,**kwargs):
    return launch(browser,**kwargs,args=["--no-proxy-server","--host-resolver-rules=MAP spec.test 127.0.0.1, MAP badge.test 127.0.0.1"])
goto=Page.goto
def visit(page,url,**kwargs):
    page.route("**/*",lambda route: route.continue_() if urlsplit(route.request.url).hostname in
               {"127.0.0.1","spec.test","badge.test"} else route.abort())
    page.on("pageerror", lambda err:print("UI error",str(err)[:300],flush=True))
    page.on("requestfailed", lambda req:print("Request failed",req.url[:120],req.failure,flush=True))
    r=goto(page,url,**kwargs)
    page.locator(".opblock").first.wait_for(timeout=20000)
    page.evaluate("window.scrollTo(0, document.body.scrollHeight)")
    return r
receipts={}
with ExitStack() as stack:
    app,api,sink=(start(stack) for i in range(3))
    base=f"http://127.0.0.1:{app.server_port}"
    spec_url=f"http://spec.test:{api.server_port}/openapi.json"
    badge_url=f"http://badge.test:{sink.server_port}/validator"
    for key,enabled in cases:
        state.update(enabled=enabled,receipts=[],spec_loads=0)
        raw=out/(key+".jsonl")
        subprocess.run(["nuclei","-t",str(Path.home()/"nuclei-templates/http/misconfiguration/http-missing-security-headers.yaml"),
                        "-duc","-ni","-or","-silent","-jsonl","-o",str(raw)],
                       input=base+"/\n"+base+"/settings.json\n",text=True,stdout=subprocess.DEVNULL,check=True)
        findings=sorted(normalize_nuclei(str(raw)),key=lambda f:(f["value"],f["matcher"]))
        assert len({f["value"] for f in findings})==2
        s=Session(base)
        with patch.object(BrowserType,"launch",local),patch.object(Page,"goto",visit):
            capture(s,base+"/",4,headless=True)
        receipts[key]=dict(requests=list(state["receipts"]),spec_loads=state["spec_loads"],spec_url=spec_url)
        save(key+"-evidence.json",dict(observations=s.events,candidates=s.candidates,findings=findings))
        inputs=[]
        def hold(ctx):
            inputs.append(ctx)
            raise RuntimeError("held locally")
        results=correlate(s,findings,select=hold)
        for item in results:
            if item['status']=='model_unavailable_or_invalid':item['status']='awaiting_export_approval'
        save(key+"-retrieval.json",results)
        save(key+"-model-inputs.json",inputs)
save("recipient-records.json",receipts)
