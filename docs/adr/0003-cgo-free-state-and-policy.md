# ADR 0003: CGO-Free Embedded State (`bbolt`), Policy (`cel-go`), and JCS Hashing

- **Status:** Accepted
- **Date:** 2026-11-29

## Context

`mcp-redoubt` must ship as a single static binary across Linux, macOS, and Windows without requiring C toolchains or runtime dependencies on developer workstations or CI runners.

## Decision

1. **Embedded State:** Use `go.etcd.io/bbolt` (pure Go, ACID key-value store) for pinned tool hashes and TTL idempotency keys.
2. **Policy Expressions:** Use `github.com/google/cel-go` compiled from declarative YAML rules, giving bounded, non-Turing-complete evaluation.
3. **Canonical Hashing:** Use RFC 8785 JSON Canonicalization Scheme (JCS) prior to SHA-256 hashing so semantically identical JSON objects yield identical digests regardless of key ordering.

## Consequences

- **Positive:** Full `CGO_ENABLED=0` cross-compilation, sub-millisecond in-process lookups, and deterministic digests for anti-rug-pull pinning and retry-storm detection.
- **Negative:** `bbolt` lacks ad-hoc SQL querying; audit logs are therefore emitted as structured JSONL for external inspection and CLI filtering.
