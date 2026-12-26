# fortinet-mcp-server

A small, read-only MCP server for the FortiGate (FortiOS) REST API. Runs over stdio.

## Tools
- **System:** `system_status`, `resource_usage`, `license_status`, `ha_peers`
- **Network:** `interface_status`, `list_interfaces`, `list_static_routes`, `routing_table`, `dhcp_leases`
- **Firewall:** `list_policies`, `get_policy`, `policy_hit_counts`, `list_addresses`,
  `list_address_groups`, `list_services`, `list_virtual_ips`
- **VPN:** `ipsec_tunnels`
- **Logs:** `traffic_logs`, `system_event_logs`

## Security
- Sends GET requests only.
- HTTPS with certificate verification is required. Redirects are not followed.
- Credential fields are redacted by name. This is pattern-based, not a guarantee.
- IP addresses, device names and usernames are **not** anonymised. Get privacy approval before
  using real data.
- The API user's profile is the real permission boundary. Make it read-only.

## Setup
1. On the FortiGate, create a REST API admin with a read-only profile and trusted hosts.
2. Run `uv sync`.
3. Add the server to your MCP client:

```json
{
  "mcpServers": {
    "fortigate": {
      "command": "uv",
      "args": ["run", "--directory", "/absolute/path/to/project", "fortigate-mcp"],
      "env": {
        "FORTIGATE_URL": "https://fortigate.example.com",
        "FORTIGATE_TOKEN": ""
      }
    }
  }
}
```

Optional variables: `FORTIGATE_VDOM` (default `root`), `FORTIGATE_CA_BUNDLE` (path to a private
CA certificate) and `FORTIGATE_TIMEOUT` (seconds, default 30).

## Development
`uv run pytest` and `uv run ruff check .`

## Status
Tested against mocked responses only, not against a FortiGate.
