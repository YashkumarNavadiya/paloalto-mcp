# paloalto-mcp

[![Palo Alto PAN-OS MCP server](https://mcprush.com/badge/palo-alto-pan-os-mcp/card.svg)](https://mcprush.com/to/palo-alto-pan-os-mcp?ref=badge)

[![CI](https://github.com/YashkumarNavadiya/paloalto-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/YashkumarNavadiya/paloalto-mcp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Token-efficient, zero-dependency **MCP server for Palo Alto Networks PAN-OS** — inspect firewall system info, security rules, jobs, and traffic/threat logs.

## Installation
```json
{
  "mcpServers": {
    "paloalto": {
      "command": "uvx",
      "args": ["paloalto-mcp"],
      "env": {
        "PANOS_URL": "https://your-firewall",
        "PANOS_API_KEY": "your-api-key"
      }
    }
  }
}
```

## License
MIT — see [LICENSE](LICENSE).

---

*Independent community MCP server; not affiliated with Palo Alto Networks.*

<!-- mcp-name: io.github.YashkumarNavadiya/paloalto-mcp -->

## Enterprise SSO (OAuth 2.1 + PKCE) — Optional

Static API key / token auth remains the **default** — if you already set your standard API token env var, no OAuth setup is required.

For enterprise SSO (Okta, Microsoft Entra ID, Google Workspace, Ping, or native OIDC), configure:

```bash
export PANOS_OAUTH_CLIENT_ID="your-public-client-id"
export PANOS_OAUTH_AUTH_URL="https://sso.example.com/oauth2/authorize"
export PANOS_OAUTH_TOKEN_URL="https://sso.example.com/oauth2/token"
export PANOS_OAUTH_SCOPE="openid profile email"  # optional
```

Then run the `panos_oauth` tool with `{"action": "login"}` to complete browser PKCE login (tokens are stored locally with `0600` permissions and auto-refreshed), or pass a gateway-issued token directly via `PANOS_OAUTH_TOKEN`.
