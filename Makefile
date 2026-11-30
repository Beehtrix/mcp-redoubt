.PHONY: build test test-race vet lint fmt clean

BINARY := mcp-redoubt

build:
	CGO_ENABLED=0 go build -trimpath -o bin/$(BINARY) ./cmd/mcp-redoubt

test:
	CGO_ENABLED=0 go test -count=1 ./...

test-race:
	go test -race -count=1 ./...

vet:
	go vet ./...

lint:
	golangci-lint run

fmt:
	gofmt -w .

clean:
	rm -rf bin dist coverage.txt
