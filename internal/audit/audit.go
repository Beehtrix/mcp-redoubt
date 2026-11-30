package audit

import (
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"
)

// Decision records the guard outcome for a single MCP request.
type Decision string

const (
	DecisionAllow  Decision = "allow"
	DecisionDeny   Decision = "deny"
	DecisionReplay Decision = "replay"
)

// Event captures a single auditable MCP proxy action.
type Event struct {
	Timestamp time.Time `json:"ts"`
	TraceID   string    `json:"trace_id"`
	SessionID string    `json:"session_id"`
	Principal string    `json:"principal,omitempty"`
	Transport string    `json:"transport"`
	Method    string    `json:"method"`
	ToolName  string    `json:"tool_name,omitempty"`
	Decision  Decision  `json:"decision"`
	Reason    string    `json:"reason,omitempty"`
	ArgsHash  string    `json:"args_hash,omitempty"`
	LatencyMs int64     `json:"latency_ms"`
}

// Sink receives structured audit events.
type Sink interface {
	Record(event Event) error
}

// RedactFunc sanitizes strings before they are serialized to audit logs.
type RedactFunc func(string) string

// JSONLSink writes thread-safe newline-delimited JSON audit events.
type JSONLSink struct {
	mu     sync.Mutex
	w      io.Writer
	redact RedactFunc
}

// NewJSONLSink creates a structured audit sink over w (e.g., os.Stderr or a 0600 log file).
func NewJSONLSink(w io.Writer, redact RedactFunc) *JSONLSink {
	return &JSONLSink{w: w, redact: redact}
}

// Record serializes and writes a single audit event after applying secret redaction.
func (s *JSONLSink) Record(event Event) error {
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}
	if s.redact != nil {
		event.Reason = s.redact(event.Reason)
		event.Principal = s.redact(event.Principal)
		event.ToolName = s.redact(event.ToolName)
	}

	payload, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("marshal audit event: %w", err)
	}
	payload = append(payload, '\n')

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.w.Write(payload); err != nil {
		return fmt.Errorf("write audit event: %w", err)
	}
	return nil
}

// NopSink discards all audit events; useful for focused unit tests.
type NopSink struct{}

// Record implements Sink.
func (NopSink) Record(Event) error { return nil }
