package redact_test

import (
	"testing"

	"github.com/Oscarbol09/mcp-redoubt/internal/envelope"
	"github.com/Oscarbol09/mcp-redoubt/internal/redact"
)

func TestRedactor_RemovesSentinelAndPatternSecrets(t *testing.T) {
	t.Parallel()

	r := redact.New([]string{"super-secret-sentinel-token-42"})

	in := "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def and key sk-1234567890abcdef123456 and super-secret-sentinel-token-42"
	got := r.String(in)

	for _, leaked := range []string{"eyJhbGciOiJIUzI1NiJ9.abc.def", "sk-1234567890abcdef123456", "super-secret-sentinel-token-42"} {
		if contains(got, leaked) {
			t.Fatalf("redactor leaked %q in %q", leaked, got)
		}
	}

	res := r.Result(&envelope.CallResult{
		Content: []envelope.ContentBlock{{Type: "text", Text: "token=super-secret-sentinel-token-42"}},
	})
	if contains(res.Content[0].Text, "super-secret-sentinel-token-42") {
		t.Fatalf("Result() leaked sentinel secret: %q", res.Content[0].Text)
	}
}

func contains(s, sub string) bool {
	return len(sub) > 0 && len(s) >= len(sub) && indexString(s, sub) >= 0
}

func indexString(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
