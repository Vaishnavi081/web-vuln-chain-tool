import hashlib,json,secrets,subprocess
from pathlib import Path
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from threading import Thread
from urllib.parse import urlsplit,parse_qsl
from unittest.mock import patch
from benchmarking.live_evidence import Session,origin
from benchmarking.evidence_fusion import correlate,propose
from reasoning.llm_client import _call_groq
from normalize.normalizer import normalize_nuclei
d=Path(__file__).parent
def save(name,obj):
    with (d/name).open('x') as f:json.dump(obj,f,indent=2)
raw=Path('/private/tmp/production-maine.har').read_bytes()
e=json.loads(raw)['log']['entries']
cases=[(secrets.token_hex(3),i) for i in (624,851)]
secrets.SystemRandom().shuffle(cases)
save('key.json',dict(index_base=0,cases=dict(cases),sha256=hashlib.sha256(raw).hexdigest(),document=582,
    edge="reported medication name and dose in outbound analytics event parameter ep.value; origin-only disclosure cannot score",
    negative="same page, receiver, route, method and status; scroll event without medication"))
doc=e[582]
home=doc['request']['url']
headers={h['name'].lower():h['value'] for h in doc['response']['headers']}
# Replay only security headers for the header matcher, with an inert body.
security={'content-security-policy','referrer-policy','strict-transport-security','permissions-policy',
          'cross-origin-resource-policy','cross-origin-opener-policy','cross-origin-embedder-policy',
          'x-frame-options','x-content-type-options','x-permitted-cross-domain-policies'}
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def do_GET(self):
        self.send_response(200)
        for k in security & headers.keys(): self.send_header(k,headers[k])
        self.send_header('Content-Type','text/html')
        self.end_headers()
with ThreadingHTTPServer(('127.0.0.1',0),Handler) as srv:
    Thread(target=srv.serve_forever,daemon=True).start()
    try:
        subprocess.run(['nuclei','-u',f'http://127.0.0.1:{srv.server_port}/','-t',
            str(Path.home()/'nuclei-templates/http/misconfiguration/http-missing-security-headers.yaml'),'-duc','-ni','-or','-silent','-jsonl','-o',str(d/'headers.jsonl')],stdout=subprocess.DEVNULL,check=True)
    finally:srv.shutdown()
findings=sorted(normalize_nuclei(str(d/'headers.jsonl')),key=lambda r:r['matcher'])
assert {r['matcher'] for r in findings}<=security-headers.keys()
for r in findings:r['value']=home
def groq(prompt,**kw):return _call_groq(prompt,model='openai/gpt-oss-20b',**kw)
for key,index in cases:
    session=Session(home)
    row=e[index]; req=row['request']; dst=req['url']
    assert doc['pageref']==row['pageref'] and row['_resourceType']=='fetch'
    # Replay preceding same-page JSON through the existing browser observer.
    for prior in e[583:index]:
        content=prior['response']['content']
        if prior.get('pageref')!=row['pageref'] or 'json' not in content.get('mimeType','') or content.get('encoding') or not content.get('text'):continue
        try: obj=json.loads(content['text'])
        except ValueError:continue
        session.inspect_json(prior['request']['url'],obj,'')
    h={a['name'].lower():a['value'] for a in req['headers']}
    matches=session.outbound_matches(home,dst,h.get('content-type',''),req.get('postData',{}).get('text','').encode())
    session.record_outbound(dst,req['method'],row['response']['status'],matches)
    ref=h.get('referer')
    assert ref and origin(ref)==session.scope
    session.record_referrer(home,'referrer-policy' in headers,dst,req['method'],row['response']['status'],'contains initiating origin')
    calls=[]
    def select(ctx):
        calls.append(dict(input=ctx))
        reply=propose(ctx)
        calls[-1]['reply']=reply
        return reply
    with patch('reasoning.llm_client.ask_llm',groq): results=correlate(session,findings,select)
    save(key+'-review.json',dict(calls=calls,results=results))
    q=dict(parse_qsl(urlsplit(dst).query))
    save(key+'-score.json',dict(har_index=index,method=req['method'],status=row['response']['status'],
         event=q.get('en'),documented_field_present='fluoxetine' in q.get('ep.value','').lower(),
         origin_in_referer=True,wrapper_value_matches=len(matches),model_calls=len(calls),
         results=[dict(pair=r['browser_evidence'],status=r['status'],links=r.get('links',[])) for r in results]))
    print(key,index,[(r['browser_evidence'],r['status']) for r in results])
