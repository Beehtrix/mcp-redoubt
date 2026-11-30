# Roadmap

This document tracks the planned evolution of `mcp-redoubt` from its `v0.1.0` baseline toward production observability, multi-upstream federation, and team gateway controls.

## v0.1.0 — Core Fail-Closed Guard (Shipped)

- Dual transport edge (`stdio` wrapper and hardened `Streamable HTTP`) decoupled from the guard engine via `internal/envelope`.
- RFC 8785 (JCS) + SHA-256 schema pinning (`enforce`, `tofu`, `audit`) and `notifications/tools/list_changed` invalidation.
- Static metadata scanner for invisible Unicode characters, directive injection patterns, and `max_tools` catalog budgets.
- Fail-closed YAML + bounded CEL (`cel.dev/cel-go`) policy evaluation.
- Embedded `bbolt` TTL idempotency breaker (`block` / `replay`) and per-session token-bucket rate limiter.
- Pre-serialization secret redaction and structured JSONL audit sink.
- CLI subcommands (`wrap`, `serve`, `pin`, `doctor`, `audit`, `version`), benchmarks, Dockerfile, and GoReleaser configuration.

## v0.2.0 — Human-in-the-Loop & OpenTelemetry

- Interactive Human-in-the-Loop (HitL) approval gate for `destructive` tools (TTY prompt in local `wrap` mode and signed/TTL webhook approval in `serve` mode).
- OpenTelemetry (OTLP) traces and Prometheus metrics for decision latency, policy denials, drift blocks, and duplicate call suppression.
- Configurable audit log rotation and size caps.

## v0.3.0 — Safe Multi-Upstream Federation

- Aggregate multiple downstream `stdio` and `Streamable HTTP` servers behind a single proxy endpoint with strict tool namespacing (`<server>__<tool>`) to prevent cross-server tool shadowing.
- Optional on-demand tool discovery meta-tools to reduce client context-window bloat across large catalogs.
- Optional CGO-free SQLite (`modernc.org/sqlite`) backend for relational audit queries alongside `bbolt`.

## v0.4.0 — Sequence-Aware Rules & OAuth 2.1 Resource Server

- Session sequence policies (e.g., flagging or blocking a sensitive local read followed by an external network egress tool call within the same session).
- Full OAuth 2.1 / RFC 8707 (`aud` and `resource` indicator) token validation for remote team gateways while preserving strict zero token-passthrough guarantees.

## Non-Goals

- Running an LLM or semantic classifier inside the synchronous tool-call hot path.
- Building a web SPA dashboard inside the proxy binary.
- Acting as a container runtime or VM orchestrator for upstream MCP servers.
