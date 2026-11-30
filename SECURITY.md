# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |
| `< 0.1.0` | No |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Report vulnerabilities privately through GitHub Security Advisories:

- https://github.com/oscarbol09/mcp-redoubt/security/advisories/new

Include as much of the following as possible so the issue can be reproduced quickly:

- Affected version, OS, and transport mode (`stdio` or `Streamable HTTP`).
- Minimal `redoubt.yaml` policy configuration (with any real tokens removed).
- Exact JSON-RPC payload, HTTP request, or command sequence demonstrating the bypass.
- Observed behavior vs. expected fail-closed behavior.

## Scope

In scope for `mcp-redoubt`:

- Bypasses of RFC 8785 schema pinning (`internal/pin`) or `notifications/tools/list_changed` drift detection.
- Bypasses of fail-closed policy evaluation (`internal/policy`), rate limiting, or idempotency suppression (`internal/idempotency`).
- Authentication, `Origin` allowlist, localhost/DNS-rebinding protections, or cross-origin credential leakage in `internal/transport` and `internal/upstream`.
- Shell or command injection in `internal/upstream`.
- Secret leakage in audit logs or sanitized tool outputs (`internal/redact`, `internal/audit`).
- Accidental writes to `os.Stdout` during `stdio` transport mode.

Out of scope:

- Vulnerabilities inside third-party upstream MCP servers that `mcp-redoubt` wraps, unless `mcp-redoubt` fails to enforce a documented boundary around them.
- Semantic prompt injection phrased in benign natural language inside tool descriptions or outputs where no deterministic signature or pin violation applies (see the Known Limitations section in `README.md`).
