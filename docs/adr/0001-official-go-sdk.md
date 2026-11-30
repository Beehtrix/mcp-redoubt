# ADR 0001: Adopt the Official MCP Go SDK (`modelcontextprotocol/go-sdk`)

- **Status:** Accepted
- **Date:** 2026-11-29

## Context

`mcp-redoubt` acts as a security and idempotency proxy between MCP clients (Claude Code, Cursor, custom agents) and downstream MCP servers across both `stdio` and `Streamable HTTP`. Two Go SDK options exist: the official `github.com/modelcontextprotocol/go-sdk` and the community `github.com/mark3labs/mcp-go`.

## Decision

Use `github.com/modelcontextprotocol/go-sdk` (`v1` track) as the protocol edge library for `mcp.Server`, `mcp.Client`, `CommandTransport`, `StreamableHTTPHandler`, and `StreamableClientTransport`.

## Consequences

- **Positive:** Direct alignment with MCP protocol revisions (Streamable HTTP, `Mcp-Session-Id`, capability negotiation) and built-in `AddReceivingMiddleware` / `AddSendingMiddleware` hooks.
- **Negative:** Slightly lower-level ergonomics than `mcp-go` for simple tool servers, which is mitigated by isolating all SDK usage inside `internal/transport` and `internal/upstream`.
