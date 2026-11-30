package audit_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Oscarbol09/mcp-redoubt/internal/audit"
)

func TestJSONLSink_EmitsStructuredRecordWithoutLeakingSecrets(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	sink := audit.NewJSONLSink(&buf, func(s string) string {
		return strings.ReplaceAll(s, "sk-secret-sentinel-999", "[REDACTED]")
	})

	event := audit.Event{
		Timestamp: time.Date(2026, 11, 29, 19, 0, 0, 0, time.UTC),
		TraceID:   "trace-001",
		SessionID: "sess-abc",
		Transport: "stdio",
		Method:    "tools/call",
		ToolName:  "write_note",
		Decision:  audit.DecisionDeny,
		Reason:    "secret sk-secret-sentinel-999 leaked in diagnostic reason",
		ArgsHash:  "sha256:deadbeef",
		LatencyMs: 2,
	}

	if err := sink.Record(event); err != nil {
		t.Fatalf("Record() unexpected error: %v", err)
	}

	raw := buf.String()
	if strings.Contains(raw, "sk-secret-sentinel-999") {
		t.Fatalf("audit output leaked sentinel secret: %s", raw)
	}
	if !strings.Contains(raw, "[REDACTED]") {
		t.Fatalf("expected redacted marker in output: %s", raw)
	}

	var decoded map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &decoded); err != nil {
		t.Fatalf("expected valid JSONL line, got error: %v; line=%q", err, raw)
	}
	if decoded["decision"] != string(audit.DecisionDeny) {
		t.Fatalf("decision = %v, want %q", decoded["decision"], audit.DecisionDeny)
	}
	if decoded["tool_name"] != "write_note" {
		t.Fatalf("tool_name = %v, want write_note", decoded["tool_name"])
	}
}
