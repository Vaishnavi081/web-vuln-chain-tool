import hashlib,json,sys
from pathlib import Path

root = Path(__file__).resolve().parent
out = Path(sys.argv[1])
key = json.loads((root/'key.json').read_text())
rows = []
for k,label in key.items():
    raw = (root/'packets'/f'{k}.json').read_bytes()
    assert hashlib.sha256(raw).hexdigest() == label['sha256']
    path = out/f'{k}.json'
    row = dict(id=k, **label)
    rows.append(row)
    if not path.exists():
        row['decision']='missing'
        continue
    r = json.loads(path.read_text())
    a = r['review']
    assert r['context']==json.loads(raw) and a['e1_quote'] in r['context']['E1']
    assert r['provenance']['input_sha256']==label['sha256']
    row.update(decision=a['decision'],relationship=a['relationship'],status=r['reasoning_status'],
               forwarded=bool(r['review_case']['hypotheses']),correct=a['decision']==label['label'])
for r in rows:
    print(r['id'],r['name'],r['label'],r['decision'],r.get('relationship'))
all_rows=rows
rows=[r for r in rows if r['decision']!='missing']
if not rows: sys.exit('No completed reviews')
def metrics(field):
    tp,fp,fn,tn=[sum((r['label']=='flag',r[field]==('flag' if field=='decision' else True))==(x,y)
                     for r in rows) for x,y in [(1,1),(0,1),(1,0),(0,0)]]
    return dict(tp=tp,fp=fp,fn=fn,tn=tn,precision=tp/(tp+fp) if tp+fp else None,
                recall=tp/(tp+fn) if tp+fn else None,f1=2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None)
scores={f:metrics(f) for f in ['decision','forwarded']}
print(scores)
pairs = [name for name in sorted({r['name'] for r in rows}) if sum(r['name']==name for r in rows)==2]
complete=[r for r in rows if r['name'] in pairs]
paired=None
if complete:
    original=rows
    rows=complete
    paired=metrics('decision')
    rows=original
print('Complete pairs:',pairs,paired)
(out/'results.json').write_text(json.dumps(dict(completed=len(rows),total=len(all_rows),scores=scores,complete_incidents=pairs,paired_decisions=paired,cases=all_rows),indent=2))
