"""Compatibility import for web_chain_cli.receiver_evidence."""
import sys
from web_chain_cli import receiver_evidence as implementation

sys.modules[__name__] = implementation
