# paloalto-mcp

[![Paloalto MCP server](https://mcprush.com/badge/palo-alto-pan-os-mcp/card.svg)](https://mcprush.com/to/palo-alto-pan-os-mcp?ref=badge)

[![PyPI](https://img.shields.io/pypi/v/paloalto-mcp.svg)](https://pypi.org/project/paloalto-mcp/) [![CI](https://github.com/YashkumarNavadiya/paloalto-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/YashkumarNavadiya/paloalto-mcp/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE) [![MCP Registry](https://img.shields.io/badge/MCP_Registry-Published-38bdf8.svg)](https://registry.modelcontextprotocol.io/)

Token-efficient, zero-dependency Model Context Protocol (MCP) server for Palo Alto Networks PAN-OS firewall API

## Highlights

- **Zero runtime dependencies** — pure Python standard library (`urllib`, `json`, `subprocess`, `ssl`), minimal supply-chain footprint.
- **Token-efficient output** — compact structured JSON responses designed to conserve LLM context.
- **Dual transport** — `stdio` (default for desktop clients) and `--http` (Streamable HTTP on `127.0.0.1:8000/mcp`).
- **Token-first + optional Enterprise SSO** — works immediately with static API tokens, with optional OAuth 2.1 + PKCE (`0600` local token cache).

## Quickstart & Client Configuration

### Claude Desktop / Cursor / VS Code (`uvx`)

```json
{
  "mcpServers": {
    "paloalto": {
      "command": "uvx",
      "args": [
        "paloalto-mcp"
      ],
      "env": {
        "PANOS_API_KEY": "your-panos-api-key",
        "PANOS_URL": "your-panos-url"
      }
    }
  }
}
```

### CLI Usage (`pip` / `pipx`)

```bash
pip install paloalto-mcp
paloalto-mcp           # stdio (default)
paloalto-mcp --http    # Streamable HTTP on 127.0.0.1:8000/mcp
```

## Tools (4)

| Tool | Description | Parameters |
|---|---|---|
| `panos_status` | Check PAN-OS firewall system info and software version | — |
| `panos_ops` | PAN-OS rules, objects, interfaces, VPN, logs & commit: op_cmd, list_security_rules, list_nat_rules, list_addresses, list_services, list_interfaces, list_vpn_tunnels, query_logs, commit_status, commit | `action`*, `params` |
| `panos_batch` | Execute multiple panos_ops steps in one MCP call | `steps`* |
| `panos_oauth` | Manage optional OAuth 2.1 + PKCE SSO authentication for paloalto-mcp (status, login, logout) | `action`*, `scope` |

*Parameters marked with `*` are required.*

## Environment Variables

| Variable | Required | Secret | Description |
|---|---|---|---|
| `PANOS_API_KEY` | No | Yes | Configuration value for PANOS_API_KEY |
| `PANOS_URL` | No | No | Configuration value for PANOS_URL |
| `PANOS_VERIFY_SSL` | No | No | Configuration value for PANOS_VERIFY_SSL |
| `PANOS_OAUTH_CLIENT_ID` | No | No | OAuth 2.1 + PKCE client ID for optional SSO login |
| `PANOS_OAUTH_AUTH_URL` | No | No | OAuth 2.1 authorization endpoint URL |
| `PANOS_OAUTH_TOKEN_URL` | No | No | OAuth 2.1 token endpoint URL |
| `PANOS_OAUTH_TOKEN` | No | Yes | Direct OAuth Bearer token (optional) |

## Enterprise SSO (OAuth 2.1 + PKCE) — Optional

Static API key / token auth remains the **default** — if you configure your standard API token env var, no OAuth setup is required.

For enterprise SSO (Okta, Microsoft Entra ID, Google Workspace, Ping, or native OIDC), configure:

```bash
export PALOALTO_OAUTH_CLIENT_ID="your-public-client-id"
export PALOALTO_OAUTH_AUTH_URL="https://sso.example.com/oauth2/authorize"
export PALOALTO_OAUTH_TOKEN_URL="https://sso.example.com/oauth2/token"
export PALOALTO_OAUTH_SCOPE="openid profile email"  # optional
```

Then invoke the `paloalto_oauth` tool with `{"action": "login"}` to complete browser PKCE login (tokens are cached locally with `0600` permissions and auto-refreshed), or pass a gateway-issued token via `PALOALTO_OAUTH_TOKEN`.

## Security & License

- Scanned with `bandit` and tested with `pytest` on every commit via GitHub Actions CI.
- Dependabot vulnerability alerts and automated security updates enabled.
- **License:** MIT — see [LICENSE](LICENSE).

<!-- mcp-name: io.github.YashkumarNavadiya/paloalto-mcp -->
