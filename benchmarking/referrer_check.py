"""Compatibility import for web_chain_cli.referrer_check."""
import sys
from web_chain_cli import referrer_check as implementation

sys.modules[__name__] = implementation
