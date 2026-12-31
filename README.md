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
