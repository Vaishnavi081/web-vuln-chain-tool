import html,json,secrets
from pathlib import Path
from http.server import ThreadingHTTPServer,BaseHTTPRequestHandler
from threading import Thread
from contextlib import ExitStack
from unittest.mock import patch
from playwright.sync_api import Page
from benchmarking.live_evidence import Session,capture
from benchmarking.evidence_fusion import correlate
from reasoning.llm_client import _call_groq

out=Path(__file__).parent
entries=json.loads(Path('/private/tmp/production-ma.har').read_bytes())['log']['entries']
arms=list(json.loads((out/'scoring-key.json').read_text())['zero_based_indices'].items())
secrets.SystemRandom().shuffle(arms)
state={}
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def do_GET(self):
        if self.server is app and self.path=='/':
            body=state['page'].encode()
            self.send_response(200)
            self.send_header('Referrer-Policy','no-referrer')
            self.send_header('Content-Type','text/html;charset=utf-8')
            self.end_headers()
            self.wfile.write(body)
        else:self.send_error(404)
    def do_POST(self):
        assert self.server is sink
        recv=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        assert recv['domAttributes']['innerText']==state['label']
        state['count']+=1
        self.send_response(204)
        self.send_header('Access-Control-Allow-Origin','*')
        self.end_headers()
def serve(stack):
    srv=stack.enter_context(ThreadingHTTPServer(('127.0.0.1',0),Handler))
    Thread(target=srv.serve_forever,daemon=True).start()
    stack.callback(srv.shutdown)
    return srv
go=Page.goto
def visit(page,*args,**kw):
    r=go(page,*args,**kw)
    with page.expect_response(lambda r:r.request.method=='POST'):
        page.locator('#control').click()
    return r
def groq(prompt,**kw):
    state['prompts'].append(json.loads(prompt))
    return _call_groq(prompt,model='openai/gpt-oss-20b',**kw)
results=[]
with ExitStack() as stack:
    app,sink=serve(stack),serve(stack)
    for case,index in arms:
        dom=json.loads(entries[index]['request']['postData']['text'])['domAttributes']
        label=dom['innerText']
        if dom['tagName']=='SELECT':
            control='<select id="control">'+''.join('<option>'+html.escape(v)+'</option>' for v in label.splitlines())+'</select>'
        else:control='<label id="control">'+html.escape(label)+'</label>'
        script="""<script>control.onclick=e=>fetch('http://127.0.0.1:PORT/wa/',{method:'POST',
           headers:{'Content-Type':'text/plain;charset=UTF-8'},body:JSON.stringify({signalType:'CLICK',
           domAttributes:{innerText:e.target.innerText}})});</script>""".replace('PORT',str(sink.server_port))
        state.update(page=control+script,label=label,count=0,prompts=[])
        url=f'http://127.0.0.1:{app.server_port}/'
        s=Session(url)
        with patch.object(Page,'goto',visit):capture(s,url,1,headless=True)
        assert state['count']==1
        with patch('reasoning.llm_client.ask_llm',groq):review=correlate(s,[])
        results.append(dict(case=case,source='local reconstruction from archived event label',
            receiver_checked=True,observations=s.events,candidates=s.candidates,reviews=review,groq_inputs=state['prompts']))
with (out/'browser-pair.json').open('x') as f:json.dump(results,f,indent=2)
print([(r['case'],[(v.get('transfer_review',{}).get('status')) for v in r['reviews']]) for r in results])
