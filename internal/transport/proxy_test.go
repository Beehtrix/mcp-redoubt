package transport_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Oscarbol09/mcp-redoubt/internal/envelope"
	"github.com/Oscarbol09/mcp-redoubt/internal/testutil/testmcp"
	"github.com/Oscarbol09/mcp-redoubt/internal/transport"
	"github.com/Oscarbol09/mcp-redoubt/internal/upstream"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.uber.org/goleak"
)

type passthroughGuard struct {
	upstream    upstream.Client
	blockTool   string
	maxArgBytes int
}

func (g *passthroughGuard) ListTools(ctx context.Context, _ envelope.SessionContext) ([]envelope.ToolDef, error) {
	return g.upstream.ListTools(ctx)
}

func (g *passthroughGuard) CallTool(ctx context.Context, req envelope.CallRequest) (*envelope.CallResult, error) {
	if g.maxArgBytes > 0 && len(req.Arguments) > g.maxArgBytes {
		return nil, envelope.ErrPayloadTooLarge
	}
	if req.ToolName == g.blockTool {
		return nil, envelope.ErrPolicyDenied
	}
	return g.upstream.CallTool(ctx, req.ToolName, req.Arguments)
}

func TestProxyServer_RoutesListAndCallThroughGuardSeam(t *testing.T) {
	defer goleak.VerifyNone(t)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Upstream test MCP server
	h := testmcp.New()
	upClientT, upServerT := mcp.NewInMemoryTransports()
	upErr := make(chan error, 1)
	go func() {
		upErr <- h.Server.Run(ctx, upServerT)
	}()

	upClient, err := upstream.ConnectTransport(ctx, upClientT, upstream.Options{})
	if err != nil {
		t.Fatalf("ConnectTransport() error: %v", err)
	}
	defer func() {
		_ = upClient.Close()
	}()

	guard := &passthroughGuard{
		upstream:    upClient,
		blockTool:   "delete_note",
		maxArgBytes: 256,
	}

	proxy := transport.NewProxyServer(guard, transport.Options{
		MaxPayloadBytes: 256,
		TransportType:   envelope.TransportInMemory,
	})

	// Frontend client -> ProxyServer
	frontClientT, frontServerT := mcp.NewInMemoryTransports()
	proxyErr := make(chan error, 1)
	go func() {
		proxyErr <- proxy.Run(ctx, frontServerT)
	}()

	frontClient := mcp.NewClient(&mcp.Implementation{Name: "test-frontend", Version: "0.1.0"}, nil)
	frontSession, err := frontClient.Connect(ctx, frontClientT, nil)
	if err != nil {
		t.Fatalf("frontClient.Connect() error: %v", err)
	}
	defer func() {
		_ = frontSession.Close()
		cancel()
		if rerr := <-proxyErr; rerr != nil && !errors.Is(rerr, context.Canceled) && !errors.Is(rerr, mcp.ErrConnectionClosed) {
			t.Errorf("proxy exit error: %v", rerr)
		}
		if rerr := <-upErr; rerr != nil && !errors.Is(rerr, context.Canceled) && !errors.Is(rerr, mcp.ErrConnectionClosed) {
			t.Errorf("upstream exit error: %v", rerr)
		}
	}()

	// 1. Verify tools/list returns upstream catalog through the proxy
	listRes, err := frontSession.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("frontSession.ListTools() error: %v", err)
	}
	if len(listRes.Tools) != 4 {
		t.Fatalf("tools len = %d, want 4", len(listRes.Tools))
	}

	// 2. Verify allowed tool call reaches upstream
	echoRes, err := frontSession.CallTool(ctx, &mcp.CallToolParams{
		Name:      "echo",
		Arguments: json.RawMessage(`{"message":"hello-proxy"}`),
	})
	if err != nil {
		t.Fatalf("CallTool(echo) error: %v", err)
	}
	if echoRes.IsError || len(echoRes.Content) == 0 {
		t.Fatalf("unexpected echo result: %+v", echoRes)
	}
	tc, ok := echoRes.Content[0].(*mcp.TextContent)
	if !ok || tc.Text != "echo: hello-proxy" {
		t.Fatalf("echo text = %#v, want 'echo: hello-proxy'", echoRes.Content[0])
	}

	// 3. Verify blocked tool is denied without hitting upstream
	blockedRes, err := frontSession.CallTool(ctx, &mcp.CallToolParams{
		Name:      "delete_note",
		Arguments: json.RawMessage(`{"key":"welcome"}`),
	})
	if err != nil {
		t.Fatalf("CallTool(delete_note) unexpected transport error: %v", err)
	}
	if !blockedRes.IsError {
		t.Fatalf("expected IsError=true for blocked tool, got %+v", blockedRes)
	}
	if h.CallCount("delete_note") != 0 {
		t.Fatalf("upstream delete_note was invoked %d times, want 0", h.CallCount("delete_note"))
	}

	// 4. Verify oversized payload is rejected before guard/upstream
	oversized := `{"message":"` + strings.Repeat("a", 512) + `"}`
	_, err = frontSession.CallTool(ctx, &mcp.CallToolParams{
		Name:      "echo",
		Arguments: json.RawMessage(oversized),
	})
	if err == nil {
		t.Fatal("expected error for oversized payload, got nil")
	}
	if !strings.Contains(err.Error(), envelope.ErrPayloadTooLarge.Error()) {
		t.Fatalf("unexpected error: %v", err)
	}
	if h.CallCount("echo") != 1 {
		t.Fatalf("upstream echo call count = %d, want 1", h.CallCount("echo"))
	}
}
