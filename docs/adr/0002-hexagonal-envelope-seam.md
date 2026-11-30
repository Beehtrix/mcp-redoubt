# ADR 0002: Decouple Transports from the Guard Engine via Normalized Envelopes

- **Status:** Accepted
- **Date:** 2026-11-29

## Context

The MCP specification for remote transports and authorization continues to evolve quickly. Tightly coupling schema pinning, policy evaluation, and idempotency checks to `net/http` handlers or `stdio` readers would make protocol upgrades invasive and require heavy network mocks in unit tests.

## Decision

Place a hexagonal seam (`internal/envelope`) between transport adapters and the core `internal/guard` engine. Transport adapters normalize inbound requests (`tools/list`, `tools/call`, notifications) into transport-agnostic `CallEnvelope` values and delegate enforcement to `guard.Engine`.

## Consequences

- **Positive:** `internal/guard`, `internal/pin`, `internal/scanner`, `internal/policy`, and `internal/idempotency` have zero HTTP or OS pipe dependencies and run deterministically in unit tests.
- **Negative:** Requires explicit translation between SDK types and `CallEnvelope` at the transport boundary.
