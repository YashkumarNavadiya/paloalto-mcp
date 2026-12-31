from __future__ import annotations

import json
import logging
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from typing import Any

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
    }
]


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
