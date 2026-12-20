"""Compatibility import for web_chain_cli.evidence_fusion."""
import sys
from web_chain_cli import evidence_fusion as implementation

sys.modules[__name__] = implementation
