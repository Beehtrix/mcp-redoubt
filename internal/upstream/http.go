package upstream

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// HTTPConfig configures a remote Streamable HTTP upstream MCP connection.
type HTTPConfig struct {
	Endpoint    string
	BearerToken string
	Timeout     time.Duration
}

// ValidateEndpointURL ensures upstream URLs use HTTPS (or loopback HTTP), have a host, and carry no embedded credentials.
func ValidateEndpointURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("invalid upstream url: %w", err)
	}
	if u.Host == "" {
		return nil, errors.New("upstream url must include host")
	}
	if u.User != nil {
		return nil, errors.New("upstream url must not contain embedded userinfo")
	}
	host := u.Hostname()
	isLoopback := strings.EqualFold(host, "localhost")
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		isLoopback = true
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !isLoopback {
			return nil, fmt.Errorf("refusing plaintext http upstream %q outside loopback", raw)
		}
	default:
		return nil, fmt.Errorf("unsupported upstream url scheme %q", u.Scheme)
	}
	return u, nil
}

// ConnectHTTP connects to a remote Streamable HTTP MCP server without forwarding caller credentials.
func ConnectHTTP(ctx context.Context, cfg HTTPConfig, opts Options) (*SDKClient, error) {
	parsed, err := ValidateEndpointURL(cfg.Endpoint)
	if err != nil {
		return nil, err
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	targetOrigin := parsed.Scheme + "://" + parsed.Host
	httpClient := &http.Client{
		Timeout: timeout,
		Transport: &originScopedAuthTransport{
			base:         http.DefaultTransport,
			targetOrigin: targetOrigin,
			bearerToken:  cfg.BearerToken,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			reqOrigin := req.URL.Scheme + "://" + req.URL.Host
			if reqOrigin != targetOrigin {
				return errors.New("cross-origin redirect blocked by mcp-redoubt upstream policy")
			}
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}

	return ConnectTransport(ctx, &mcp.StreamableClientTransport{
		Endpoint:   parsed.String(),
		HTTPClient: httpClient,
	}, opts)
}

type originScopedAuthTransport struct {
	base         http.RoundTripper
	targetOrigin string
	bearerToken  string
}

func (t *originScopedAuthTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	reqOrigin := clone.URL.Scheme + "://" + clone.URL.Host
	if t.bearerToken != "" && reqOrigin == t.targetOrigin {
		clone.Header.Set("Authorization", "Bearer "+t.bearerToken)
	} else {
		clone.Header.Del("Authorization")
	}
	return t.base.RoundTrip(clone)
}
