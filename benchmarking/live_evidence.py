"""Compatibility import for web_chain_cli.live_evidence."""
import sys
from web_chain_cli import live_evidence as implementation

sys.modules[__name__] = implementation
