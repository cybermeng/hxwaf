package counter

import (
	"errors"
	"fmt"
	"math"
	"testing"

	"hxwaf/control-plane/internal/bundle"
	"hxwaf/control-plane/internal/cp"
)

func TestGlobalCounterAggregationAutoBanNeverDropAndBoundedKeys(t *testing.T) {
	priv, pub, err := bundle.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	store, err := cp.NewStore(priv, pub, []string{"10.10.0.0/16"})
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	const maxKeys = 128
	agg := NewAggregator(store, maxKeys)
	admin := cp.Actor{ID: "alice", Tenant: "default", Role: cp.RoleSecurityAdmin}
	op := cp.Actor{ID: "edge-node", Tenant: "default", Role: cp.RoleOperator}

	saved, err := agg.AddRule(admin, CounterRule{
		ID:                "login-bruteforce",
		Dimension:         "client_ip",
		WindowSeconds:     60,
		GlobalThreshold:   5,
		AutoBanTTLSeconds: 120,
		Reason:            "global-login-bruteforce",
	})
	if err != nil {
		t.Fatalf("add rule: %v", err)
	}
	if saved.Tenant != "default" {
		t.Fatalf("expected tenant default on saved rule, got %q", saved.Tenant)
	}

	// Node 1 reports 2 hits, Node 2 reports 3 hits -> global total 5 triggers automatic ban!
	r1, err := agg.IngestBatch(op, "edge-1", []CountEvent{
		{Dimension: "client_ip", Key: "203.0.113.77", Count: 2},
	})
	if err != nil || len(r1.TriggeredBans) != 0 {
		t.Fatalf("unexpected r1: %+v err=%v", r1, err)
	}

	r2, err := agg.IngestBatch(op, "edge-2", []CountEvent{
		{Dimension: "client_ip", Key: "203.0.113.77", Count: 3},
		{Dimension: "client_ip", Key: "10.10.1.50", Count: 10}, // Never-Drop protected!
	})
	if err != nil {
		t.Fatalf("ingest r2: %v", err)
	}
	if len(r2.TriggeredBans) != 1 || r2.TriggeredBans[0] != "203.0.113.77" || r2.NeverDropSkipped != 1 {
		t.Fatalf("expected 1 auto-ban and 1 never-drop skip, got %+v", r2)
	}

	delta := store.EmergencyDeltaSince("default", 0)
	if !delta.SnapshotRequired || delta.Snapshot == nil || len(delta.Snapshot.Entries) != 1 {
		t.Fatalf("expected banned IP in emergency store delta, got %+v", delta)
	}

	// Random-key flood must keep tracked keys strictly <= maxKeys.
	flood := make([]CountEvent, 0, 400)
	for i := 0; i < 400; i++ {
		flood = append(flood, CountEvent{
			Dimension: "client_ip",
			Key:       fmt.Sprintf("198.51.%d.%d", i/250, (i%250)+1),
			Count:     1,
		})
	}
	if _, err := agg.IngestBatch(op, "edge-1", flood); err != nil {
		t.Fatalf("ingest flood: %v", err)
	}
	if agg.TrackedKeys() > maxKeys {
		t.Fatalf("tracked keys %d exceeded cap %d", agg.TrackedKeys(), maxKeys)
	}
}

func TestCounterAggregatorOverflowAndValidationGuards(t *testing.T) {
	priv, pub, err := bundle.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	store, err := cp.NewStore(priv, pub, nil)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	agg := NewAggregator(store, 64)
	admin := cp.Actor{ID: "alice", Tenant: "default", Role: cp.RoleSecurityAdmin}
	op := cp.Actor{ID: "edge-node", Tenant: "default", Role: cp.RoleOperator}

	// Unsupported dimension must fail validation.
	if _, err := agg.AddRule(admin, CounterRule{
		ID:                "bad-dim",
		Dimension:         "unknown_dim",
		WindowSeconds:     60,
		GlobalThreshold:   5,
		AutoBanTTLSeconds: 60,
	}); !errors.Is(err, ErrInvalidRule) {
		t.Fatalf("expected ErrInvalidRule for unsupported dimension, got %v", err)
	}

	// Default Reason and normalized Tenant/Dimension are returned.
	saved, err := agg.AddRule(admin, CounterRule{
		ID:                "overflow-guard",
		Dimension:         " CLIENT_IP ",
		WindowSeconds:     60,
		GlobalThreshold:   10,
		AutoBanTTLSeconds: 60,
	})
	if err != nil {
		t.Fatalf("add valid rule: %v", err)
	}
	if saved.Tenant != "default" || saved.Dimension != "client_ip" || saved.Reason != "global-counter:overflow-guard" {
		t.Fatalf("unexpected normalized rule: %+v", saved)
	}

	// Saturating addition must prevent uint64 wrap-around bypass.
	if _, err := agg.IngestBatch(op, "edge-1", []CountEvent{
		{Dimension: "client_ip", Key: "198.51.100.99", Count: 1},
	}); err != nil {
		t.Fatalf("first event: %v", err)
	}
	res, err := agg.IngestBatch(op, "edge-2", []CountEvent{
		{Dimension: "client_ip", Key: "198.51.100.99", Count: math.MaxUint64},
	})
	if err != nil {
		t.Fatalf("max uint64 event: %v", err)
	}
	if len(res.TriggeredBans) != 1 || res.TriggeredBans[0] != "198.51.100.99" {
		t.Fatalf("expected ban after saturating add, got %+v", res)
	}

	// Oversized batch must return ErrInvalidBatch.
	huge := make([]CountEvent, maxBatchEvents+1)
	if _, err := agg.IngestBatch(op, "edge-1", huge); !errors.Is(err, ErrInvalidBatch) {
		t.Fatalf("expected ErrInvalidBatch for huge batch, got %v", err)
	}
}
