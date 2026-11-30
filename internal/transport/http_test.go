package transport_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Oscarbol09/mcp-redoubt/internal/config"
	"github.com/Oscarbol09/mcp-redoubt/internal/envelope"
	"github.com/Oscarbol09/mcp-redoubt/internal/guard"
	"github.com/Oscarbol09/mcp-redoubt/internal/idempotency"
	"github.com/Oscarbol09/mcp-redoubt/internal/pin"
	"github.com/Oscarbol09/mcp-redoubt/internal/policy"
	"github.com/Oscarbol09/mcp-redoubt/internal/redact"
	"github.com/Oscarbol09/mcp-redoubt/internal/store"
	"github.com/Oscarbol09/mcp-redoubt/internal/testutil/testmcp"
	"github.com/Oscarbol09/mcp-redoubt/internal/transport"
	"github.com/Oscarbol09/mcp-redoubt/internal/upstream"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.uber.org/goleak"
)

func TestValidateHTTPOptions_RejectsUnauthenticatedRemoteBind(t *testing.T) {
	t.Parallel()

	if err := transport.ValidateHTTPOptions(transport.HTTPOptions{
		ListenAddr: "0.0.0.0:8080",
	}); err == nil {
		t.Fatal("expected error binding 0.0.0.0 without AllowRemote + BearerToken")
	}

	if err := transport.ValidateHTTPOptions(transport.HTTPOptions{
		ListenAddr:  "0.0.0.0:8080",
		AllowRemote: true,
	}); err == nil {
		t.Fatal("expected error binding remotely without BearerToken")
	}

	if err := transport.ValidateHTTPOptions(transport.HTTPOptions{
		ListenAddr:  "0.0.0.0:8080",
		AllowRemote: true,
		BearerToken: "valid-secret-token",
	}); err != nil {
		t.Fatalf("expected valid remote authenticated config, got: %v", err)
	}
}

func TestStreamableHTTP_OriginAuthAndEndToEndGuard(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreAnyFunction("net/http.(*persistConn).readLoop"), goleak.IgnoreAnyFunction("net/http.(*persistConn).writeLoop"))

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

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
	defer func() { _ = upClient.Close() }()

	st := store.NewMemoryStore()
	verifier := pin.NewVerifier(st, pin.ModeTOFU)
	eval, err := policy.NewEvaluator([]config.RuleConfig{
		{Name: "allow-echo", Tools: []string{"echo"}, Risk: config.RiskRead, Effect: config.EffectAllow},
		{Name: "allow-write", Tools: []string{"write_note"}, Risk: config.RiskWrite, Effect: config.EffectAllow},
	})
	if err != nil {
		t.Fatalf("NewEvaluator() error: %v", err)
	}

	engine := guard.NewEngine(
		upClient,
		verifier,
		eval,
		idempotency.NewBreaker(st, idempotency.Options{TTL: 30 * time.Second, Mode: idempotency.ModeBlock, RequestsPerMinute: 120, Burst: 20}),
		redact.New(nil),
		nil,
		guard.Options{MaxTools: 10},
	)

	proxy := transport.NewProxyServer(engine, transport.Options{
		TransportType: envelope.TransportStreamableHTTP,
	})

	handler, err := transport.NewHTTPHandler(proxy, transport.HTTPOptions{
		ListenAddr:     "127.0.0.1:0",
		AllowedOrigins: []string{"http://localhost:3000"},
		BearerToken:    "redoubt-bearer-123",
	})
	if err != nil {
		t.Fatalf("NewHTTPHandler() error: %v", err)
	}

	srv := httptest.NewServer(handler)
	defer func() {
		srv.Close()
		cancel()
		if rerr := <-upErr; rerr != nil && !errors.Is(rerr, context.Canceled) && !errors.Is(rerr, mcp.ErrConnectionClosed) {
			t.Errorf("upstream exit error: %v", rerr)
		}
	}()

	// 1. Missing bearer token -> 401
	reqUnauth, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/mcp", strings.NewReader(`{}`))
	respUnauth, err := srv.Client().Do(reqUnauth)
	if err != nil {
		t.Fatalf("unauth request error: %v", err)
	}
	_ = respUnauth.Body.Close()
	if respUnauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth status = %d, want 401", respUnauth.StatusCode)
	}

	// 2. Disallowed Origin header -> 403 (DNS rebinding / CSWSH defense)
	reqBadOrigin, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/mcp", strings.NewReader(`{}`))
	reqBadOrigin.Header.Set("Authorization", "Bearer redoubt-bearer-123")
	reqBadOrigin.Header.Set("Origin", "https://evil.attacker.example")
	respBadOrigin, err := srv.Client().Do(reqBadOrigin)
	if err != nil {
		t.Fatalf("bad origin request error: %v", err)
	}
	_ = respBadOrigin.Body.Close()
	if respBadOrigin.StatusCode != http.StatusForbidden {
		t.Fatalf("bad origin status = %d, want 403", respBadOrigin.StatusCode)
	}

	// 3. Authenticated Streamable HTTP client with allowed Origin succeeds
	httpClient := &http.Client{
		Transport: &headerInjectorTransport{
			base: srv.Client().Transport,
			headers: map[string]string{
				"Authorization": "Bearer redoubt-bearer-123",
				"Origin":        "http://localhost:3000",
			},
		},
	}

	mcpClient := mcp.NewClient(&mcp.Implementation{Name: "http-agent", Version: "1.0"}, nil)
	session, err := mcpClient.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:   srv.URL + "/mcp",
		HTTPClient: httpClient,
	}, nil)
	if err != nil {
		t.Fatalf("StreamableClientTransport Connect() error: %v", err)
	}
	defer func() { _ = session.Close() }()

	res, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "echo",
		Arguments: json.RawMessage(`{"message":"streamable-ok"}`),
	})
	if err != nil || res.IsError {
		t.Fatalf("CallTool(echo) failed: res=%+v err=%v", res, err)
	}
	if got := res.Content[0].(*mcp.TextContent).Text; got != "echo: streamable-ok" {
		t.Fatalf("echo text = %q, want 'echo: streamable-ok'", got)
	}

	// delete_note is not allowed by policy -> blocked without hitting upstream
	delRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "delete_note",
		Arguments: json.RawMessage(`{"key":"welcome"}`),
	})
	if err != nil || !delRes.IsError {
		t.Fatalf("expected IsError=true for delete_note, got res=%+v err=%v", delRes, err)
	}
	if h.CallCount("delete_note") != 0 {
		t.Fatalf("delete_note hit upstream %d times, want 0", h.CallCount("delete_note"))
	}
}

type headerInjectorTransport struct {
	base    http.RoundTripper
	headers map[string]string
}

func (t *headerInjectorTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	for k, v := range t.headers {
		clone.Header.Set(k, v)
	}
	rt := t.base
	if rt == nil {
		rt = http.DefaultTransport
	}
	return rt.RoundTrip(clone)
}
