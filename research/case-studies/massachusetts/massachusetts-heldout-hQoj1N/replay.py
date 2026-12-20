import json, hashlib, secrets
from datetime import datetime,timedelta
from pathlib import Path
from unittest.mock import patch
from benchmarking.live_evidence import Session,origin
from benchmarking.evidence_fusion import correlate
from reasoning.llm_client import _call_groq
out=Path(__file__).parent
def save(name,obj):
    with (out/name).open('x') as f:json.dump(obj,f,indent=2)
data=Path('/private/tmp/production-ma.har').read_bytes()
log=json.loads(data)['log']
entries=log['entries']
pages={p['id']:p['title'] for p in log['pages']}
arms=[(secrets.token_hex(3),i) for i in [30,31]]
secrets.SystemRandom().shuffle(arms)
save('scoring-key.json',dict(sha256=hashlib.sha256(data).hexdigest(),zero_based_indices=dict(arms),
    edge="clicked pregnancy label in LinkedIn domAttributes.innerText",negative="preceding same-page CLICK on another control",
    wrapper_hashes={p:hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in
                    ['web_chain_cli/live_evidence.py','web_chain_cli/evidence_fusion.py','reasoning/llm_client.py']}))
scores=[]
for key,index in arms:
    entry=entries[index]; req=entry['request']; page=entry['pageref']; home=pages[page]
    s=Session(home)
    s.inspect_page_url(home)
    cutoff=datetime.fromisoformat(entry['startedDateTime'])
    for x in entries[:index]:
        if x.get('pageref')!=page:continue
        if datetime.fromisoformat(x['startedDateTime'])+timedelta(milliseconds=x['time'])>cutoff:continue
        c=x['response']['content']
        if not (200<=x['response']['status']<300 and 'json' in c['mimeType'] and c.get('text') and not c.get('encoding')):continue
        try:obj=json.loads(c['text'])
        except ValueError:continue
        s.inspect_json(x['request']['url'],obj,'')
    assert not any(x.get('_resourceType')=='document' and x.get('pageref')==page for x in entries)
    h={h['name'].lower():h['value'] for h in req['headers']}
    mime=h.get('content-type',req['postData']['mimeType'])
    body=req['postData']['text'].encode()
    matches=s.outbound_matches(home,req['url'],mime,body)
    s.record_outbound(req['url'],req['method'],entry['response']['status'],matches)
    calls=[]
    def groq(prompt,**kwargs):
        calls.append(True)
        return _call_groq(prompt,model='openai/gpt-oss-20b',**kwargs)
    with patch('reasoning.llm_client.ask_llm',groq):results=correlate(s,[])
    oracle=json.loads(body)
    scores.append(dict(case=key,index=index,page=page,method=req['method'],status=entry['response']['status'],
        mime=mime,event=oracle['signalType'],element=oracle['domAttributes']['tagName'],
        documented_value_in_innerText=oracle['domAttributes']['innerText']=='This person is pregnant',
        source_observations=len(s.events),matches=len(matches),candidates=s.candidates,results=results,groq_calls=len(calls)))
save('results.json',scores)
print(scores)
