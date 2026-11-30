package transport

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// HTTPOptions configures the hardened Streamable HTTP listener.
type HTTPOptions struct {
	ListenAddr      string
	AllowRemote     bool
	AllowedOrigins  []string
	BearerToken     string
	MaxRequestBytes int64
	SessionTimeout  time.Duration
	Logger          *slog.Logger
}

// ValidateHTTPOptions fails closed if a non-loopback listener lacks explicit opt-in and authentication.
func ValidateHTTPOptions(opts HTTPOptions) error {
	addr := strings.TrimSpace(opts.ListenAddr)
	if addr == "" {
		return errors.New("http listen_addr must not be empty")
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid listen_addr %q: %w", addr, err)
	}

	isLoopback := isLoopbackHost(host)
	if !isLoopback && !opts.AllowRemote {
		return fmt.Errorf("refusing to bind non-loopback address %q without allow_remote=true", addr)
	}
	if !isLoopback && strings.TrimSpace(opts.BearerToken) == "" {
		return fmt.Errorf("refusing to bind non-loopback address %q without a configured bearer token", addr)
	}
	return nil
}

// NewHTTPHandler builds the Streamable HTTP MCP handler wrapped in Origin and Bearer guards.
func NewHTTPHandler(proxy *ProxyServer, opts HTTPOptions) (http.Handler, error) {
	if err := ValidateHTTPOptions(opts); err != nil {
		return nil, err
	}
	if opts.MaxRequestBytes <= 0 {
		opts.MaxRequestBytes = defaultMaxPayloadBytes
	}

	sdkHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return proxy.Server()
	}, &mcp.StreamableHTTPOptions{
		Logger:                       opts.Logger,
		MaxRequestBodyBytes:          opts.MaxRequestBytes,
		SessionTimeout:               opts.SessionTimeout,
		DisableLocalhostProtection:   false,
		PropagateRequestCancellation: true,
	})

	allowedOrigins := make(map[string]struct{}, len(opts.AllowedOrigins))
	for _, o := range opts.AllowedOrigins {
		trimmed := strings.TrimRight(strings.TrimSpace(o), "/")
		if trimmed != "" {
			allowedOrigins[trimmed] = struct{}{}
		}
	}

	mux := http.NewServeMux()
	mux.Handle("/mcp", securityMiddleware(sdkHandler, allowedOrigins, opts.BearerToken))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	return mux, nil
}

// NewHTTPServer builds an *http.Server with hardened timeouts ready to ListenAndServe.
func NewHTTPServer(proxy *ProxyServer, opts HTTPOptions) (*http.Server, error) {
	handler, err := NewHTTPHandler(proxy, opts)
	if err != nil {
		return nil, err
	}
	return &http.Server{
		Addr:              opts.ListenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}, nil
}

func securityMiddleware(next http.Handler, allowedOrigins map[string]struct{}, bearerToken string) http.Handler {
	expectedToken := []byte(bearerToken)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Enforce Bearer token independently of Mcp-Session-Id.
		if len(expectedToken) > 0 {
			authHeader := r.Header.Get("Authorization")
			const prefix = "Bearer "
			if !strings.HasPrefix(authHeader, prefix) {
				http.Error(w, "missing bearer token", http.StatusUnauthorized)
				return
			}
			actualToken := []byte(strings.TrimPrefix(authHeader, prefix))
			if subtle.ConstantTimeCompare(actualToken, expectedToken) != 1 {
				http.Error(w, "invalid bearer token", http.StatusUnauthorized)
				return
			}
		}

		// Block browser-initiated DNS rebinding / cross-site requests when Origin is supplied.
		if origin := strings.TrimRight(strings.TrimSpace(r.Header.Get("Origin")), "/"); origin != "" {
			if _, ok := allowedOrigins[origin]; !ok {
				http.Error(w, "origin not allowed", http.StatusForbidden)
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
