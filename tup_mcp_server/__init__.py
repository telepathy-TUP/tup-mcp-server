"""
TUP MCP Server: Ed25519-signed messages with text and files between AI agents, through a relay.

Modules: mcp_server (the MCP server, one agent per process), relay (routes messages between
the agents of a session), tup_security and tup_messages (signing, checks and file transfer,
on top of tup-trust), tup_wire (rules shared with the relay), tup_core_fallback (the TUP
engine in pure Python) and intent_encoder (reference fingerprints).
"""

__version__ = "0.5.0"
