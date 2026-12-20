import subprocess, sys, time
from pathlib import Path

root = Path(__file__).resolve().parent
out = Path(sys.argv[1])
out.mkdir(exist_ok=True, parents=True)
for packet in sorted((root/'packets').glob('*.json')):
    path = out/packet.name
    if path.exists():
        continue
    for delay in (0,15,35,65):
        time.sleep(delay)
        proc = subprocess.run([str(Path(sys.executable).with_name('exploit-chain')), 'dependency-review',
                           str(packet), '--query','operational incident dependency evidence','-o',str(path)],
                          capture_output=True,text=True)
        if "429" not in proc.stderr or "quota exhausted" in proc.stderr:
            break
    print(packet.stem,proc.returncode, 'saved' if path.exists() else proc.stderr[-150:],flush=True)
    if '429' in proc.stderr:
        break
