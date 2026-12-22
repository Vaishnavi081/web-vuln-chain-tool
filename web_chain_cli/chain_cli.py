"""Offline scanner normalization, graph construction and candidate-chain proposal."""
import argparse, json
from pathlib import Path
from .chain_graph import (
    CLASS_PROGRESSION_RULES, build_graph, normalize_exports, propose_chains,
)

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
    build.add_argument("--progression-rules", type=Path,
                       help="JSON list of candidate class-progression rules")
    propose.add_argument("--graph", type=Path, required=True); propose.add_argument("--objective", choices=OBJECTIVES, default="security-impact")
    propose.add_argument("--goal-capability", type=Path,
                         help="JSON object naming the required terminal capability")
    propose.add_argument("--edge-weights", type=Path,
                         help="JSON object overriding generic edge ranking weights")
    propose.add_argument("--limit", type=int, default=100,
                         help="Maximum ranked paths to save (default: 100)")
    propose.add_argument("--max-depth", type=int, default=3); propose.add_argument("-o", "--output", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.command == "build":
        exports = [(tool, path.read_bytes()) for tool in TOOLS for path in getattr(args, f"{tool}_report")]
        if not exports: parser.error("Supply at least one saved scanner export")
        try:
            rules = (json.loads(args.progression_rules.read_text())
                     if args.progression_rules else CLASS_PROGRESSION_RULES)
            result = build_graph(normalize_exports(exports), progression_rules=rules)
        except (OSError, ValueError, TypeError) as exc:
            parser.error(f"Invalid progression rules or scanner export: {exc}")
    else:
        try:
            goal = json.loads(args.goal_capability.read_text()) if args.goal_capability else None
            weights = json.loads(args.edge_weights.read_text()) if args.edge_weights else None
            result = propose_chains(json.loads(args.graph.read_text()), args.max_depth,
                                    args.objective, goal_capability=goal,
                                    edge_weights=weights, limit=args.limit)
        except (OSError, ValueError, TypeError) as exc:
            parser.error(f"Invalid graph or goal capability: {exc}")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x") as stream: json.dump(result, stream, indent=2); stream.write("\n")
    print(json.dumps({"status": result.get("status", "ok"), "findings": len(result.get("nodes", [])), "edges": len(result.get("edges", [])), "chains": len(result.get("chains", [])), "output": str(args.output)}))
    return 0
