package redact

import (
	"os"
	"regexp"
	"strings"

	"github.com/Oscarbol09/mcp-redoubt/internal/envelope"
)

const placeholder = "[REDACTED]"

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(bearer\s+)[A-Za-z0-9\-._~+/]+=*`),
	regexp.MustCompile(`\b(sk-[A-Za-z0-9]{16,})\b`),
	regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{20,})\b`),
	regexp.MustCompile(`\b(xox[baprs]-[A-Za-z0-9-]{10,})\b`),
	regexp.MustCompile(`\b(AKIA[0-9A-Z]{16})\b`),
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`),
}

// Redactor scrubs known secret values and common credential patterns before data leaves a trust boundary.
type Redactor struct {
	literals []string
}

// New creates a Redactor that scrubs explicit literal secrets and credential regex matches.
func New(literals []string) *Redactor {
	filtered := make([]string, 0, len(literals))
	for _, s := range literals {
		if len(s) >= 6 {
			filtered = append(filtered, s)
		}
	}
	return &Redactor{literals: filtered}
}

// FromEnvVars resolves non-empty environment variables by name and returns a Redactor guarding them.
func FromEnvVars(names []string) *Redactor {
	var secrets []string
	for _, name := range names {
		if val := strings.TrimSpace(os.Getenv(name)); len(val) >= 6 {
			secrets = append(secrets, val)
		}
	}
	return New(secrets)
}

// String redacts secret literals and patterns from s.
func (r *Redactor) String(s string) string {
	if s == "" || r == nil {
		return s
	}
	out := s
	for _, lit := range r.literals {
		if strings.Contains(out, lit) {
			out = strings.ReplaceAll(out, lit, placeholder)
		}
	}
	for _, re := range secretPatterns {
		out = re.ReplaceAllStringFunc(out, func(m string) string {
			if strings.HasPrefix(strings.ToLower(m), "bearer ") {
				return m[:7] + placeholder
			}
			return placeholder
		})
	}
	return out
}

// Result returns a copy of res with every text block scrubbed.
func (r *Redactor) Result(res *envelope.CallResult) *envelope.CallResult {
	if res == nil || r == nil {
		return res
	}
	out := &envelope.CallResult{
		IsError: res.IsError,
		Content: make([]envelope.ContentBlock, len(res.Content)),
	}
	for i, b := range res.Content {
		out.Content[i] = envelope.ContentBlock{
			Type: b.Type,
			Text: r.String(b.Text),
		}
	}
	return out
}
