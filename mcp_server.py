"""
Starts the TUP MCP server from a clone of this repository: python mcp_server.py

The code is in the tup_mcp_server package. Installed with pip, the same server is the
tup-mcp-server command, or python -m tup_mcp_server.
"""

import sys

from tup_mcp_server.mcp_server import main

if __name__ == "__main__":
    sys.exit(main())
