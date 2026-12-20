"""Compatibility import for web_chain_cli.monitor."""
import sys
from web_chain_cli import monitor as implementation

if __name__ == "__main__":
    sys.exit(implementation.main())

sys.modules[__name__] = implementation
