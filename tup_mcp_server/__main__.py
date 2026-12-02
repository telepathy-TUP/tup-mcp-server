"""python -m tup_mcp_server: the MCP server, the same as the tup-mcp-server command."""

import sys

from .mcp_server import main

if __name__ == "__main__":
    sys.exit(main())
