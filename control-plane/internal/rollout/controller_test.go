package rollout

import (
	"encoding/json"
	"errors"
	"testing"

	"hxwaf/control-plane/internal/bundle"
	"hxwaf/control-plane/internal/cp"
)

func setupTwoVersions(t *testing.T) (*cp.Store, cp.Actor, cp.Actor) {
	t.Helper()
	priv, pub, err := bundle.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	store, err := cp.NewStore(priv, pub, []string{"10.10.0.0/16"})
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	admin := cp.Actor{ID: "alice", Tenant: "default", Role: cp.RoleSecurityAdmin}
	approver := cp.Actor{ID: "bob", Tenant: "default", Role: cp.RoleApprover}
	viewer := cp.Actor{ID: "carol", Tenant: "default", Role: cp.RoleViewer}

	for _, raw := range []string{
		`{"rules":[{"id":"v1","expr":"http.uri == \"/a\""}]}`,
		`{"rules":[{"id":"v2","expr":"http.uri == \"/b\""}]}`,
	} {
		d, err := store.CreateDraft(admin, "rule", json.RawMessage(raw))
		if err != nil {
			t.Fatalf("create draft: %v", err)
		}
		if _, err := store.SubmitDraft(admin, d.ID); err != nil {
			t.Fatalf("submit: %v", err)
		}
		if _, err := store.ApproveDraft(approver, d.ID, "ok"); err != nil {
			t.Fatalf("approve: %v", err)
		}
		if _, err := store.PublishDraft(approver, d.ID, ""); err != nil {
			t.Fatalf("publish: %v", err)
		}
	}
	return store, admin, viewer
}

func TestWavePromotionAndSingleVersionACAAutoRollback(t *testing.T) {
	store, admin, viewer := setupTwoVersions(t)
	ctrl := NewController(store)

	thresholds := ACAThresholds{
		MaxError5xxRate:   0.01,
		MaxP99LatencyMs:   10.0,
		MaxBlockRateDelta: 0.05,
	}
	waves := [][]string{
		{"canary-1"},
		{"prod-a", "prod-b"},
	}

	// Non-existent baselineVersion must be rejected.
	if _, err := ctrl.StartRollout(admin, 99, 2, waves, thresholds); !errors.Is(err, cp.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing baselineVersion, got %v", err)
	}

	r, err := ctrl.StartRollout(admin, 1, 2, waves, thresholds)
	if err != nil {
		t.Fatalf("start rollout: %v", err)
	}
	if r.State != StateInProgress || r.CurrentWave != 0 {
		t.Fatalf("unexpected initial rollout: %+v", r)
	}

	// Viewer cannot evaluate ACA.
	if _, err := ctrl.EvaluateACA(viewer, []CellMetrics{
		{Cell: "canary-1", Error5xxRate: 0.0, P99LatencyMs: 1.0, BlockRateDelta: 0.0},
	}); !errors.Is(err, cp.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for viewer EvaluateACA, got %v", err)
	}

	// Wave 0 passes ACA -> promotes to wave 1.
	r, err = ctrl.EvaluateACA(admin, []CellMetrics{
		{Cell: "canary-1", Error5xxRate: 0.001, P99LatencyMs: 2.5, BlockRateDelta: 0.01},
	})
	if err != nil {
		t.Fatalf("aca pass: %v", err)
	}
	if r.State != StateInProgress || r.CurrentWave != 1 {
		t.Fatalf("expected promotion to wave 1, got %+v", r)
	}
	pvProdA, err := store.LatestBundleForCell("default", "prod-a")
	if err != nil || pvProdA.Version != 2 {
		t.Fatalf("expected prod-a on v2, got %+v err=%v", pvProdA, err)
	}

	// Wave 1 breaches P99 latency -> all promoted cells roll back to ONE single monotonic version (v3).
	r, err = ctrl.EvaluateACA(admin, []CellMetrics{
		{Cell: "prod-a", Error5xxRate: 0.001, P99LatencyMs: 2.0, BlockRateDelta: 0.0},
		{Cell: "prod-b", Error5xxRate: 0.001, P99LatencyMs: 25.0, BlockRateDelta: 0.0},
	})
	if err != nil {
		t.Fatalf("aca rollback: %v", err)
	}
	if r.State != StateRolledBack || r.RollbackVersion != 3 {
		t.Fatalf("expected single-version rollback v3, got %+v", r)
	}
	for _, cell := range []string{"canary-1", "prod-a", "prod-b"} {
		pv, err := store.LatestBundleForCell("default", cell)
		if err != nil || pv.Version != 3 {
			t.Fatalf("expected cell %s on rollback v3, got %+v err=%v", cell, pv, err)
		}
	}
}
