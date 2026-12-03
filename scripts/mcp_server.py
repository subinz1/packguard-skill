#!/usr/bin/env python3
"""
PackGuard Model Context Protocol (MCP) Server
Exposes pre-flight package hallucination & slopsquatting verification directly to AI coding agents over stdio.
"""

import os
import sys
import json
import subprocess

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PACKGUARD_PY = os.path.join(SCRIPT_DIR, 'packguard.py')

TOOLS = [
    {
        "name": "packguard_audit",
        "description": "Audits dependencies in package.json, requirements.txt, pyproject.toml and source code imports for hallucinations and slopsquatting.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "File or directory to audit (default: .)"},
                "offline": {"type": "boolean", "description": "Use local cache and popular catalog only"},
                "no_code": {"type": "boolean", "description": "Skip scanning source code imports"}
            }
        }
    },
    {
        "name": "packguard_verify_package",
        "description": "Verifies whether a single package exists on the official npm or PyPI registry.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {"type": "string", "description": "Package name to verify"},
                "ecosystem": {"type": "string", "enum": ["npm", "pypi"], "description": "Package registry to check"}
            },
            "required": ["package"]
        }
    }
]

def handle_call_tool(tool_name: str, arguments: dict):
    if tool_name == "packguard_audit":
        path = arguments.get("path", ".")
        offline = arguments.get("offline", False)
        no_code = arguments.get("no_code", False)
        cmd = [sys.executable, PACKGUARD_PY, "audit", path, "--json"]
        if offline:
            cmd.append("--offline")
        if no_code:
            cmd.append("--no-code")
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        return {"content": [{"type": "text", "text": res.stdout or res.stderr}]}

    elif tool_name == "packguard_verify_package":
        package = arguments.get("package", "")
        eco = arguments.get("ecosystem", "pypi")
        cmd = [sys.executable, PACKGUARD_PY, "check", package]
        if eco == "npm":
            cmd.append("--npm")
        else:
            cmd.append("--pypi")
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        return {"content": [{"type": "text", "text": res.stdout or res.stderr}]}

    return {"isError": True, "content": [{"type": "text", "text": f"Unknown tool: {tool_name}"}]}

def run_server():
    while True:
        try:
            line = sys.stdin.readline()
            if not line:
                break
            req = json.loads(line)
            method = req.get("method")
            req_id = req.get("id")

            if method == "tools/list":
                resp = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
            elif method == "tools/call":
                params = req.get("params", {})
                name = params.get("name")
                args = params.get("arguments", {})
                result = handle_call_tool(name, args)
                resp = {"jsonrpc": "2.0", "id": req_id, "result": result}
            else:
                resp = {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Method not found"}}

            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
        except (KeyboardInterrupt, SystemExit):
            break
        except Exception as e:
            sys.stderr.write(f"[PackGuard MCP Server Error] {e}\n")
            sys.stderr.flush()

if __name__ == '__main__':
    run_server()
