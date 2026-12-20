"""Offline scanner normalization, graph construction and candidate-chain proposal."""
import argparse, json
from pathlib import Path
from .chain_graph import build_graph, normalize_exports, propose_chains

TOOLS = ("nuclei", "ffuf", "arjun", "katana")
OBJECTIVES = ("admin-access", "data-access", "security-impact")

def main(argv=None):
    parser = argparse.ArgumentParser(prog="exploit-chain chain")
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("build", help="normalize saved scanner exports and build a graph")
    propose = sub.add_parser("propose", help="enumerate candidate paths from a graph")
    for p in (build,):
        for tool in TOOLS: p.add_argument(f"--{tool}-report", type=Path, action="append", default=[])
        p.add_argument("-o", "--output", type=Path, required=True)
    propose.add_argument("--graph", type=Path, required=True); propose.add_argument("--objective", choices=OBJECTIVES, default="security-impact")
    propose.add_argument("--max-depth", type=int, default=3); propose.add_argument("-o", "--output", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.command == "build":
        exports = [(tool, path.read_bytes()) for tool in TOOLS for path in getattr(args, f"{tool}_report")]
        if not exports: parser.error("Supply at least one saved scanner export")
        result = build_graph(normalize_exports(exports))
    else:
        result = propose_chains(json.loads(args.graph.read_text()), args.max_depth, args.objective)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x") as stream: json.dump(result, stream, indent=2); stream.write("\n")
    print(json.dumps({"status": result.get("status", "ok"), "findings": len(result.get("nodes", [])), "edges": len(result.get("edges", [])), "chains": len(result.get("chains", [])), "output": str(args.output)}))
    return 0
