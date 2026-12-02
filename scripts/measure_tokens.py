"""
Measures what the model reads and writes when it uses TUP-MCP, in characters, with a rough
token range (characters / 4 to characters / 2.5: an estimate, not a tokenizer count).

    python scripts/measure_tokens.py [--baseline-ref 808a16c]

1. Tool definitions, which the MCP client sends to the model on every turn: the default
   tools, the full set with TUP_MCP_ADVANCED=1 and, if git still has it, version 0.2.0
   (--baseline-ref), all measured the same way (name, description and input schema as
   compact JSON).
2. What the receiving model reads per message: a short text, and a 5 MB file (its entry in
   tup_get_messages, one 200-line slice and one search), next to what 0.2.0's
   tup_get_pending_intents returned for the same short text.
3. What the sending model writes: the tool arguments for a short text and for a file.

Everything is written to a temporary folder that is deleted at the end.
"""

import argparse
import asyncio
import hashlib
import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

TEXT = "Review the authentication module"
NOTE = "Attached are the November measurements."
SESSION = "collab-01"
FILE_NAME = "measurements.txt"


def estimate(chars: int) -> str:
    return f"{chars:>9,} chars  ~{chars // 4:,}-{int(chars / 2.5):,} tokens"


def content_text(result) -> str:
    """The text blocks an MCP client gets from FastMCP.call_tool (what it shows the model)."""
    blocks = result[0] if isinstance(result, tuple) else result
    return "".join(getattr(b, "text", "") for b in blocks)


def definition_size(tool) -> int:
    return len(json.dumps({"name": tool.name, "description": tool.description,
                           "input_schema": tool.inputSchema}, separators=(",", ":"), ensure_ascii=False))


def big_report(lines: int = 128_000) -> bytes:
    """About 5 MB of text: line i is 'registro <i>: sensor <..> valor <..>'."""
    return "".join(f"registro {i:07d}: sensor {i % 97:02d} valor {i * 31 % 100003:06d}\n"
                   for i in range(1, lines + 1)).encode("ascii")


# ---------------------------------------------------------------------- subprocess side

def worker(kind: str, module_dir: str) -> None:
    """Measures this version's server, or the old mcp_server.py in module_dir, and prints one JSON line."""
    logging.disable(logging.INFO)
    if Path(module_dir).resolve() == REPO:
        from tup_mcp_server import mcp_server
    else:
        # Until 0.4.0 the modules were top-level files, and an old mcp_server.py imports its helpers by
        # those names: point them at this version's modules, as before the move to a package.
        import importlib
        for name in ("tup_core_fallback", "intent_encoder", "tup_wire", "tup_security", "tup_messages"):
            sys.modules[name] = importlib.import_module(f"tup_mcp_server.{name}")
        sys.path.insert(0, module_dir)
        mcp_server = importlib.import_module("mcp_server")

    if kind == "definitions":
        tools = asyncio.run(mcp_server.mcp.list_tools())
        print(json.dumps({t.name: definition_size(t) for t in tools}))
    elif kind == "old-message":  # 0.2.0: a 64-number intent through tup_get_pending_intents
        from tup_mcp_server import tup_security
        from tup_mcp_server.intent_encoder import get_encoder
        agent = tup_security.get_agent("agent_a")
        vector = tup_security.normalize_vector(get_encoder().encode(TEXT, dimensions=64))
        spec = mcp_server.tup_core.ActionSpec("REVIEW", "FORWARD", 64, 64)
        message = agent.sign_intent("demo", "agent_b", spec.to_dict(), vector)
        mcp_server.PENDING_INTENTS["demo"] = [mcp_server.tup_core.Intent(spec, vector, message["signature"])]
        result = asyncio.run(mcp_server.mcp.call_tool("tup_get_pending_intents", {"session_id": "demo"}))
        print(json.dumps({"chars": len(content_text(result))}))


def run_worker(kind: str, module_dir: Path, home: Path, advanced: bool = False):
    env = {**os.environ, "TUP_MCP_HOME": str(home / "mcp"), "TELEPATHY_HOME": str(home / "telepathy"),
           "PYTHONPATH": str(REPO), "PYTHONIOENCODING": "utf-8"}
    env.pop("TUP_MCP_ADVANCED", None)
    if advanced:
        env["TUP_MCP_ADVANCED"] = "1"
    out = subprocess.run([sys.executable, str(Path(__file__).resolve()), "--worker", kind,
                          "--module-dir", str(module_dir)],
                         cwd=module_dir, env=env, capture_output=True, encoding="utf-8",
                         errors="replace", timeout=180)
    if out.returncode != 0:
        last = out.stderr.strip().splitlines()[-1:] or [f"exit code {out.returncode}"]
        print(f"   ({kind} in {module_dir.name} failed: {last[0]})")
        return None
    return json.loads(out.stdout.strip().splitlines()[-1])


def baseline_dir(ref: str, tmp: Path):
    """mcp_server.py of `ref` in a folder of its own, or None if git does not have it."""
    try:
        source = subprocess.run(["git", "show", f"{ref}:mcp_server.py"], cwd=REPO,
                                capture_output=True, check=True, timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    folder = tmp / "baseline"
    folder.mkdir()
    (folder / "mcp_server.py").write_bytes(source)
    return folder


# ---------------------------------------------------------------------- this version, in process

async def current_messages() -> dict:
    from tup_mcp_server import mcp_server
    from tup_mcp_server import tup_messages

    def queue(operation, text, files):
        mcp_server.PENDING_MESSAGES[SESSION].append(tup_messages.ReceivedMessage(
            number=len(mcp_server.PENDING_MESSAGES[SESSION]) + 1, sender="alice",
            operation=operation, text=text, files=files, intent=None))

    async def call(tool, **arguments):
        return len(content_text(await mcp_server.mcp.call_tool(tool, {"session_id": SESSION, **arguments})))

    sizes = {}
    queue("REVIEW", TEXT, [])
    sizes["text"] = await call("tup_get_messages")

    data = big_report()
    digest = hashlib.sha256(data).hexdigest()
    folder = tup_messages.inbox_dir("bob", SESSION)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{digest[:16]}_{FILE_NAME}"
    path.write_bytes(data)
    queue("MESSAGE", NOTE, [tup_messages.ReceivedFile(digest[:16], FILE_NAME, len(data), digest, path)])
    sizes["file"] = await call("tup_get_messages")

    mcp_server.SESSION_CONFIGS[SESSION] = {"relay_url": mcp_server.DEFAULT_RELAY_URL, "role": "bob",
                                           "partner_role": "alice", "session_token": "-"}
    sizes["slice"] = await call("tup_read_file", file_id=digest[:16])
    sizes["search"] = await call("tup_read_file", file_id=digest[:16], search="registro 0099999:")
    sizes["file_bytes"] = len(data)
    return sizes


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0].strip())
    parser.add_argument("--baseline-ref", default="808a16c",
                        help="git revision of the version to compare with (default: 0.2.0, 808a16c)")
    parser.add_argument("--worker", help=argparse.SUPPRESS)
    parser.add_argument("--module-dir", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.worker:
        worker(args.worker, args.module_dir)
        return 0

    tmp = Path(tempfile.mkdtemp(prefix="tup-measure-"))
    os.environ["TELEPATHY_HOME"] = str(tmp / "telepathy")
    os.environ["TUP_MCP_HOME"] = str(tmp / "mcp")
    os.environ.pop("TUP_MCP_ADVANCED", None)
    logging.disable(logging.INFO)
    try:
        old_dir = baseline_dir(args.baseline_ref, tmp)
        old_defs = run_worker("definitions", old_dir, tmp / "w-old") if old_dir else None
        old_message = run_worker("old-message", old_dir, tmp / "w-old-msg") if old_dir else None
        defs = run_worker("definitions", REPO, tmp / "w-default")
        advanced = run_worker("definitions", REPO, tmp / "w-advanced", advanced=True)
        sizes = asyncio.run(current_messages())
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    mb = sizes["file_bytes"] / 1_000_000
    old_label = f"0.2.0 ({args.baseline_ref})"
    print("TUP-MCP: what the model reads and writes")
    print("(characters; tokens estimated as characters/4 to characters/2.5, not counted by a tokenizer)\n")

    print("1. Tool definitions, sent to the model on every turn")
    if old_defs:
        print(f"   {old_label}, {len(old_defs)} tools".ljust(50) + estimate(sum(old_defs.values())))
    else:
        print(f"   {old_label}: not available in this git checkout")
    if defs:
        print(f"   now, default, {len(defs)} tools".ljust(50) + estimate(sum(defs.values())))
    if advanced:
        print(f"   now, TUP_MCP_ADVANCED=1, {len(advanced)} tools".ljust(50) + estimate(sum(advanced.values())))
    if defs:
        print("   default tools one by one:")
        for name, size in defs.items():
            print(f"     {name}".ljust(50) + estimate(size))

    print("\n2. What the receiving model reads per message")
    print(f"   a short text ({len(TEXT)} characters)")
    if old_message:
        print(f"     {old_label} tup_get_pending_intents".ljust(50) + estimate(old_message["chars"])
              + "  (a 64-number fingerprint; the text never arrived)")
    print("     now tup_get_messages".ljust(50) + estimate(sizes["text"]) + "  (the text included)")
    print(f"   a {mb:.1f} MB file with a short note")
    print(f"     {old_label}".ljust(50) + "could not be sent")
    print("     now tup_get_messages".ljust(50) + estimate(sizes["file"]))
    print("     now tup_read_file, 200 lines".ljust(50) + estimate(sizes["slice"]))
    print("     now tup_read_file, search with 1 match".ljust(50) + estimate(sizes["search"]))

    print("\n3. What the sending model writes (tool arguments)")
    old_text = {"session_id": SESSION, "intent_text": TEXT, "operation": "REVIEW"}
    new_text = {"session_id": SESSION, "text": TEXT, "operation": "REVIEW"}
    new_file = {"session_id": SESSION, "text": NOTE, "files": [FILE_NAME]}
    reply = (f"Sent to 'bob', signed and recorded: {len(NOTE)} characters of text, "
             f"{FILE_NAME} ({sizes['file_bytes']} bytes).")
    print(f"   short text, {old_label} tup_encode_and_send".ljust(50) + estimate(len(json.dumps(old_text))))
    print("   short text, now tup_send".ljust(50) + estimate(len(json.dumps(new_text))))
    print(f"   {mb:.1f} MB file, {old_label}".ljust(50)
          + f"the whole content as intent_text (>{sizes['file_bytes']:,} chars), more than one response holds")
    print(f"   {mb:.1f} MB file, now tup_send with its path".ljust(50) + estimate(len(json.dumps(new_file))))
    print("     and the confirmation it reads".ljust(50) + estimate(len(reply)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
