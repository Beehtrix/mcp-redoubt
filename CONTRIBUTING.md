# Contributing to mcp-redoubt

Thank you for your interest in contributing to `mcp-redoubt`. This repository is maintained with a focus on deterministic systems engineering, minimal dependencies, and strict `CGO_ENABLED=0` portability.

## Development Setup

- Go `1.27+` (see `go.mod`).
- Optional: `golangci-lint` (v2+ compatible with Go 1.27) for local static checks.

Build the static binary and run the full test suite:

```bash
CGO_ENABLED=0 go build -trimpath -o bin/mcp-redoubt ./cmd/mcp-redoubt
go vet ./...
CGO_ENABLED=0 go test -count=1 ./...
```

On Linux and macOS (with CGO available), always run the race detector before opening a pull request:

```bash
CGO_ENABLED=1 go test -race -count=1 ./...
```

Run native fuzzing on canonicalization and metadata scanning:

```bash
go test -fuzz=FuzzCanonicalize -fuzztime=10s ./internal/pin
go test -fuzz=FuzzScanTool -fuzztime=10s ./internal/scanner
```

## Architectural Rules

1. **Keep the core transport-agnostic:** All security decisions (`internal/guard`, `internal/pin`, `internal/scanner`, `internal/policy`, `internal/idempotency`) operate on `internal/envelope` types and must never import `net/http` or OS pipe plumbing.
2. **Never write diagnostics to `os.Stdout`:** `stdio` MCP transport owns `stdout` exclusively for JSON-RPC frames. All logs, CLI errors, and diagnostics go to `os.Stderr` (or configured audit log files).
3. **Never invoke a shell for upstream processes:** Launch subprocesses via `exec.CommandContext(ctx, binary, args...)` with explicit argument separation and allowlist validation.
4. **Fail closed:** Ambiguous configurations, missing pins (in `enforce` mode), CEL evaluation errors, and unknown tools must deny execution by default.
5. **Document architectural trade-offs:** Significant design changes belong in a short Architecture Decision Record under `docs/adr/`.

## Pull Requests and Commits

- Keep pull requests focused on a single logical change with accompanying tests (table-driven tests, `t.Parallel()`, and `goleak.VerifyNone` for concurrent components).
- Follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat(scope): ...`, `fix(scope): ...`, `docs(scope): ...`) and explain *why* the change is needed in the commit body.
- Format all Go files with `gofmt` before submitting.
