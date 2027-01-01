from __future__ import annotations

import argparse
import json
import logging
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from paloalto_mcp.http_transport import serve_http

from paloalto_mcp.oauth_pkce import TokenStore, is_token_expired, login_with_pkce, refresh_access_token

logger = logging.getLogger("paloalto_mcp")


TOOLS: list[dict[str, Any]] = [
    {
        "name": "panos_status",
        "description": "Check PAN-OS firewall system info and software version",
        "inputSchema": {
            "type": "object",
            "properties": {}
        }
    },
    {
        "name": "panos_ops",
        "description": "PAN-OS rules, objects, interfaces, VPN, logs & commit: op_cmd, list_security_rules, list_nat_rules, list_addresses, list_services, list_interfaces, list_vpn_tunnels, query_logs, commit_status, commit",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "op_cmd",
                        "list_security_rules",
                        "list_nat_rules",
                        "list_addresses",
                        "list_services",
                        "list_interfaces",
                        "list_vpn_tunnels",
                        "query_logs",
                        "commit_status",
                        "commit"
                    ]
                },
                "params": {
                    "type": "object",
                    "default": {}
                }
            },
            "required": [
                "action"
            ]
        }
    },
    {
        "name": "panos_batch",
        "description": "Execute multiple panos_ops steps in one MCP call",
        "inputSchema": {
            "type": "object",
            "properties": {
                "steps": {
                    "type": "array",
                    "items": {
                        "type": "object"
                    }
                }
            },
            "required": [
                "steps"
            ]
        }
    },
    {
        "name": "panos_oauth",
        "description": "Manage optional OAuth 2.1 + PKCE SSO authentication for paloalto-mcp (status, login, logout)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "status",
                        "login",
                        "logout"
                    ],
                    "description": "OAuth action to perform"
                },
                "scope": {
                    "type": "string",
                    "description": "Optional OAuth scopes (defaults to openid profile email)"
                }
            },
            "required": [
                "action"
            ]
        }
    }
]

def _oauth_token_store() -> TokenStore:
    custom = os.environ.get("PANOS_OAUTH_TOKEN_FILE", "").strip()
    path = Path(custom).expanduser() if custom else Path.home() / ".config" / "paloalto-mcp" / "oauth_token.json"
    return TokenStore(path)


def _get_config() -> tuple[str, str, ssl.SSLContext]:
    base_url = os.environ.get("PANOS_URL", "").strip().rstrip("/")
    if not (base_url.startswith("https://") or base_url.startswith("http://")):
        raise ValueError("PANOS_URL must be set and start with https:// or http://")
    api_key = os.environ.get("PANOS_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("PANOS_API_KEY must be set")
    verify = os.environ.get("PANOS_VERIFY_SSL", "true").strip().lower() not in ("0", "false", "no")
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return base_url, api_key, ctx


def _panos_xml(params: dict[str, str]) -> dict[str, Any]:
    base_url, api_key, ctx = _get_config()
    qs = urllib.parse.urlencode(params)
    req = urllib.request.Request(f"{base_url}/api/?{qs}", headers={"X-PAN-KEY": api_key})  # nosec B310 - validated http/https scheme
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=60) as resp:  # nosec B310
            raw = resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"PAN-OS HTTP {exc.code}: {exc.read().decode('utf-8', errors='replace')[:400]}") from exc
    upper = raw.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        raise ValueError("Unsafe XML constructs are not allowed")
    root = ET.fromstring(raw)  # nosec B314 - DOCTYPE/ENTITY rejected above
    return {"status": root.get("status"), "xml": raw[:20000]}


def _dispatch_tool(name: str, args: dict[str, Any]) -> Any:
    if name == "panos_status":
        return _panos_xml({"type": "op", "cmd": "<show><system><info></info></system></show>"})
    if name == "panos_ops":
        act = args["action"]
        p = args.get("params", {})
        vsys = str(p.get("vsys", "vsys1"))
        base_vsys = f"/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='{vsys}']"
        if act == "op_cmd":
            return _panos_xml({"type": "op", "cmd": str(p["cmd"])})
        if act == "list_security_rules":
            return _panos_xml({"type": "config", "action": "get", "xpath": f"{base_vsys}/rulebase/security/rules"})
        if act == "list_nat_rules":
            return _panos_xml({"type": "config", "action": "get", "xpath": f"{base_vsys}/rulebase/nat/rules"})
        if act == "list_addresses":
            return _panos_xml({"type": "config", "action": "get", "xpath": f"{base_vsys}/address"})
        if act == "list_services":
            return _panos_xml({"type": "config", "action": "get", "xpath": f"{base_vsys}/service"})
        if act == "list_interfaces":
            return _panos_xml({"type": "op", "cmd": "<show><interface>all</interface></show>"})
        if act == "list_vpn_tunnels":
            return _panos_xml({"type": "op", "cmd": "<show><vpn><flow></flow></vpn></show>"})
        if act == "query_logs":
            log_type = str(p.get("log_type", "traffic"))
            nlogs = min(int(p.get("count", 25)), 200)
            q = {"type": "log", "log-type": log_type, "nlogs": str(nlogs)}
            if "query" in p:
                q["query"] = str(p["query"])
            return _panos_xml(q)
        if act == "commit_status":
            return _panos_xml({"type": "op", "cmd": "<show><jobs><all></all></jobs></show>"})
        if act == "commit":
            if not p.get("confirm"):
                raise ValueError("commit requires params.confirm=true")
            return _panos_xml({"type": "commit", "cmd": "<commit></commit>"})
        raise ValueError(f"Unknown PAN-OS action: {act}")
    if name == "panos_oauth":
        act = args["action"]
        store = _oauth_token_store()
        if act == "status":
            tok = store.load()
            return {
                "has_cached_token": bool(tok and tok.get("access_token")),
                "expired": is_token_expired(tok) if tok else True,
                "oauth_configured": bool(os.environ.get("PANOS_OAUTH_CLIENT_ID") and os.environ.get("PANOS_OAUTH_AUTH_URL") and os.environ.get("PANOS_OAUTH_TOKEN_URL")),
                "token_file": str(store.path),
            }
        if act == "logout":
            store.clear()
            return {"logged_out": True}
        if act == "login":
            cid = os.environ.get("PANOS_OAUTH_CLIENT_ID", "").strip()
            aurl = os.environ.get("PANOS_OAUTH_AUTH_URL", "").strip()
            turl = os.environ.get("PANOS_OAUTH_TOKEN_URL", "").strip()
            if not (cid and aurl and turl):
                raise RuntimeError("Set PANOS_OAUTH_CLIENT_ID, PANOS_OAUTH_AUTH_URL, and PANOS_OAUTH_TOKEN_URL")
            scope = str(args.get("scope") or os.environ.get("PANOS_OAUTH_SCOPE") or "openid profile email")
            tok = login_with_pkce(auth_url=aurl, token_url=turl, client_id=cid, scope=scope, store=store)
            return {"logged_in": True, "has_refresh_token": bool(tok.get("refresh_token")), "expires_in": tok.get("expires_in")}
        raise ValueError(f"Unknown oauth action: {act}")

    if name == "panos_batch":
        results = []
        for idx, step in enumerate(args.get("steps", [])):
            tname = step.get("tool", "")
            if tname == "panos_batch":
                raise ValueError("Nested panos_batch not allowed")
            results.append({"step": idx, "tool": tname, "result": _dispatch_tool(tname, step.get("args", {}))})
        return {"completed": len(results), "results": results}
    raise ValueError(f"Unknown tool: {name}")


def handle_rpc_request(req: dict[str, Any]) -> dict[str, Any] | None:
    req_id = req.get("id")
    method = req.get("method")
    if method == "notifications/initialized":
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}, "prompts": {}, "resources": {}}, "serverInfo": {"name": "paloalto-mcp", "version": "0.2.0"}}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": [{"name": "audit_rules", "description": "Inspect PAN-OS security rules and recent threat logs", "arguments": []}]}}
    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": [{"uri": "panos://capabilities", "name": "PAN-OS MCP Capabilities", "mimeType": "application/json"}]}}
    if method == "resources/read":
        uri = str((req.get("params") or {}).get("uri") or "")
        if uri == "panos://capabilities":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"contents": [{"uri": uri, "mimeType": "application/json", "text": json.dumps({"tools": [t["name"] for t in TOOLS]})}]}}
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": f"Unknown resource: {uri}"}}
    if method == "tools/call":
        params = req.get("params", {})
        try:
            res = _dispatch_tool(params.get("name", ""), params.get("arguments", {}))
            return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]}}
        except Exception as exc:
            logger.exception("Tool failed")
            return {"jsonrpc": "2.0", "id": req_id, "result": {"isError": True, "content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}]}}
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def main() -> None:
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument("--http", action="store_true", help="Run Streamable HTTP transport instead of stdio")
    parser.add_argument("--host", default=os.environ.get("MCP_HTTP_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("MCP_HTTP_PORT", "8000")))
    args, _ = parser.parse_known_args()
    if args.http or os.environ.get("MCP_TRANSPORT", "").strip().lower() == "http":
        serve_http(server_name="paloalto-mcp", tools_count=len(TOOLS), rpc_handler=handle_rpc_request, host=args.host, port=args.port)
        return
    logging.basicConfig(stream=sys.stderr, level=getattr(logging, os.environ.get("LOG_LEVEL", "WARNING").upper(), logging.WARNING))
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except json.JSONDecodeError as exc:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_rpc_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
