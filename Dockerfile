# syntax=docker/dockerfile:1

FROM golang:1.27 AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/mcp-redoubt ./cmd/mcp-redoubt

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/mcp-redoubt /usr/local/bin/mcp-redoubt
ENTRYPOINT ["/usr/local/bin/mcp-redoubt"]
