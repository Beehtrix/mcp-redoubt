package store_test

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/Oscarbol09/mcp-redoubt/internal/store"
)

func TestStores_ContractParity(t *testing.T) {
	t.Parallel()

	adapters := []struct {
		name string
		open func(t *testing.T) store.Store
	}{
		{
			name: "memory",
			open: func(t *testing.T) store.Store {
				return store.NewMemoryStore()
			},
		},
		{
			name: "bbolt",
			open: func(t *testing.T) store.Store {
				path := filepath.Join(t.TempDir(), "redoubt.db")
				s, err := store.OpenBoltStore(path)
				if err != nil {
					t.Fatalf("OpenBoltStore() error: %v", err)
				}
				t.Cleanup(func() { _ = s.Close() })
				return s
			},
		},
	}

	for _, adapter := range adapters {
		adapter := adapter
		t.Run(adapter.name, func(t *testing.T) {
			t.Parallel()
			s := adapter.open(t)

			// Pin lifecycle
			if _, ok, err := s.GetPin("echo"); err != nil || ok {
				t.Fatalf("expected missing pin, got ok=%v err=%v", ok, err)
			}
			if err := s.PutPin("echo", "sha256:abc123"); err != nil {
				t.Fatalf("PutPin() error: %v", err)
			}
			got, ok, err := s.GetPin("echo")
			if err != nil || !ok || got != "sha256:abc123" {
				t.Fatalf("GetPin() = (%q, %v, %v), want (sha256:abc123, true, nil)", got, ok, err)
			}
			all, err := s.ListPins()
			if err != nil || len(all) != 1 || all["echo"] != "sha256:abc123" {
				t.Fatalf("ListPins() = (%v, %v), want 1 entry", all, err)
			}

			// Idempotency lifecycle: reserve -> in-flight duplicate -> complete -> replay -> expire
			now := time.Date(2026, 11, 29, 19, 0, 0, 0, time.UTC)
			ttl := 10 * time.Second
			key := "sess1:write_note:sha256:111"

			rec, acquired, err := s.AcquireIdempotency(key, now, ttl)
			if err != nil || !acquired || rec.State != store.IdempotencyInFlight {
				t.Fatalf("first AcquireIdempotency() = (%+v, %v, %v)", rec, acquired, err)
			}

			// Concurrent duplicate while in-flight must NOT acquire
			rec2, acquired2, err := s.AcquireIdempotency(key, now.Add(1*time.Second), ttl)
			if err != nil || acquired2 || rec2.State != store.IdempotencyInFlight {
				t.Fatalf("in-flight AcquireIdempotency() = (%+v, %v, %v)", rec2, acquired2, err)
			}

			// Complete stores payload for replay
			payload := json.RawMessage(`{"content":[{"type":"text","text":"wrote k"}],"isError":false}`)
			if cerr := s.CompleteIdempotency(key, payload, now.Add(2*time.Second), ttl); cerr != nil {
				t.Fatalf("CompleteIdempotency() error: %v", cerr)
			}

			rec3, acquired3, err := s.AcquireIdempotency(key, now.Add(3*time.Second), ttl)
			if err != nil || acquired3 || rec3.State != store.IdempotencyCompleted {
				t.Fatalf("completed AcquireIdempotency() = (%+v, %v, %v)", rec3, acquired3, err)
			}
			if string(rec3.Response) != string(payload) {
				t.Fatalf("replayed payload = %s, want %s", rec3.Response, payload)
			}

			// After TTL expiration, key can be acquired again
			rec4, acquired4, err := s.AcquireIdempotency(key, now.Add(15*time.Second), ttl)
			if err != nil || !acquired4 || rec4.State != store.IdempotencyInFlight {
				t.Fatalf("expired AcquireIdempotency() = (%+v, %v, %v)", rec4, acquired4, err)
			}
		})
	}
}
