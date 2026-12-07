package cp

import (
	"encoding/json"
	"errors"
	"testing"

	"hxwaf/control-plane/internal/bundle"
)

func TestFourEyesApprovalPublishRollbackTenantIsolationAndNeverDrop(t *testing.T) {
	priv, pub, err := bundle.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	store, err := NewStore(priv, pub, []string{"10.10.0.0/16"})
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	admin := Actor{ID: "alice", Tenant: "default", Role: RoleSecurityAdmin}
	approver := Actor{ID: "bob", Tenant: "default", Role: RoleApprover}
	viewer := Actor{ID: "carol", Tenant: "default", Role: RoleViewer}

	if err := store.EnsureTenant(admin, "tenant-b"); err != nil {
		t.Fatalf("ensure tenant: %v", err)
	}

	payloadV1 := json.RawMessage(`{"rules":[{"id":"r1","expr":"http.uri == \"/admin\""}]}`)
	if _, err := store.CreateDraft(viewer, "unauthorized", payloadV1); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for viewer, got %v", err)
	}

	// Reject backtracking lookahead regex in payload validator.
	badPayload := json.RawMessage(`{"rules":[{"id":"r-bad","expr":"http.uri matches \"(?=admin)\""}]}`)
	if _, err := store.CreateDraft(admin, "bad-regex", badPayload); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("expected ErrInvalidPayload for lookaround regex, got %v", err)
	}

	draft, err := store.CreateDraft(admin, "block-admin", payloadV1)
	if err != nil {
		t.Fatalf("create draft: %v", err)
	}
	if _, err := store.SubmitDraft(admin, draft.ID); err != nil {
		t.Fatalf("submit draft: %v", err)
	}

	sameAuthorApprover := Actor{ID: "alice", Tenant: "default", Role: RoleApprover}
	if _, err := store.ApproveDraft(sameAuthorApprover, draft.ID, "self"); !errors.Is(err, ErrFourEyesViolation) {
		t.Fatalf("expected ErrFourEyesViolation, got %v", err)
	}

	if _, err := store.ApproveDraft(approver, draft.ID, "LGTM"); err != nil {
		t.Fatalf("approve draft: %v", err)
	}

	pv1, err := store.PublishDraft(approver, draft.ID, "")
	if err != nil {
		t.Fatalf("publish v1: %v", err)
	}
	if pv1.Version != 1 {
		t.Fatalf("expected version 1, got %d", pv1.Version)
	}

	// Tenant isolation: tenant-b cannot see default's active bundle or versions.
	if _, err := store.LatestBundleForCell("tenant-b", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for tenant-b bundle, got %v", err)
	}
	tenantBViewer := Actor{ID: "dave", Tenant: "tenant-b", Role: RoleViewer}
	if vers, err := store.ListVersionsForActor(tenantBViewer); err != nil || len(vers) != 0 {
		t.Fatalf("expected 0 versions for tenant-b, got %v err=%v", vers, err)
	}

	// Publish v2 then one-click rollback to v1 across multiple cells in a single version.
	payloadV2 := json.RawMessage(`{"rules":[{"id":"r2","expr":"http.uri == \"/bad\""}]}`)
	d2, err := store.CreateDraft(admin, "v2", payloadV2)
	if err != nil {
		t.Fatalf("create d2: %v", err)
	}
	if _, err := store.SubmitDraft(admin, d2.ID); err != nil {
		t.Fatalf("submit d2: %v", err)
	}
	if _, err := store.ApproveDraft(approver, d2.ID, "ok"); err != nil {
		t.Fatalf("approve d2: %v", err)
	}
	pv2, err := store.PublishDraft(approver, d2.ID, "")
	if err != nil {
		t.Fatalf("publish v2: %v", err)
	}
	if pv2.Version != 2 {
		t.Fatalf("expected version 2, got %d", pv2.Version)
	}

	pv3, err := store.RollbackCellsToVersion(admin, 1, []string{"cell-a", "cell-b"})
	if err != nil {
		t.Fatalf("rollback to v1: %v", err)
	}
	if pv3.Version != 3 || pv3.RollbackFromVersion != 1 {
		t.Fatalf("unexpected rollback version: %+v", pv3)
	}
	verified, err := bundle.VerifyEnvelope(2, 1, pv3.Envelope, pub)
	if err != nil {
		t.Fatalf("verify rolled-back envelope: %v", err)
	}
	if string(verified) != string(payloadV1) {
		t.Fatalf("expected rolled-back payload %s, got %s", payloadV1, verified)
	}

	// Bounded emergency TTL and Never-Drop protection.
	if _, err := store.AddEmergencyBan(admin, "198.51.100.77", 0, "forever"); !errors.Is(err, ErrInvalidTTL) {
		t.Fatalf("expected ErrInvalidTTL for ttl=0, got %v", err)
	}
	for _, protected := range []string{"10.10.1.5", "10.0.0.0/8", "0.0.0.0/0"} {
		if _, err := store.AddEmergencyBan(admin, protected, 60, "test"); !errors.Is(err, ErrNeverDropProtected) {
			t.Fatalf("expected ErrNeverDropProtected for %s, got %v", protected, err)
		}
	}
	list, err := store.AddEmergencyBan(admin, "198.51.100.77", 60, "scanner")
	if err != nil {
		t.Fatalf("add emergency ban: %v", err)
	}
	if len(list.Entries) != 1 || list.Entries[0].CIDR != "198.51.100.77/32" {
		t.Fatalf("unexpected emergency list: %+v", list)
	}
	if tbList := store.CurrentEmergencyList("tenant-b"); len(tbList.Entries) != 0 {
		t.Fatalf("expected isolated empty emergency list for tenant-b, got %+v", tbList)
	}
	events, err := store.ListAuditEventsForActor(viewer)
	if err != nil || len(events) == 0 {
		t.Fatalf("expected non-empty audit log for viewer, err=%v", err)
	}

	// Delta channel: since=0 returns full snapshot; since=1 replays only compact delta; unban cancels upsert.
	delta0 := store.EmergencyDeltaSince("default", 0)
	if !delta0.SnapshotRequired || delta0.Snapshot == nil || len(delta0.Snapshot.Entries) != 1 {
		t.Fatalf("expected snapshot delta at since=0, got %+v", delta0)
	}
	if _, err := store.AddEmergencyBan(admin, "198.51.100.88", 60, "delta-ban"); err != nil {
		t.Fatalf("add second ban: %v", err)
	}
	delta1 := store.EmergencyDeltaSince("default", 1)
	if delta1.SnapshotRequired || delta1.Version != 2 || len(delta1.Upserts) != 1 || delta1.Upserts[0].CIDR != "198.51.100.88/32" {
		t.Fatalf("expected incremental upsert delta, got %+v", delta1)
	}
	if _, err := store.RemoveEmergencyBan(admin, "198.51.100.88"); err != nil {
		t.Fatalf("remove second ban: %v", err)
	}
	delta2 := store.EmergencyDeltaSince("default", 2)
	if delta2.SnapshotRequired || delta2.Version != 3 || len(delta2.Deletes) != 1 || delta2.Deletes[0] != "198.51.100.88/32" {
		t.Fatalf("expected incremental delete delta, got %+v", delta2)
	}
	// Combined window since=1..3 where 198.51.100.88 was added then deleted compacts to delete.
	delta13 := store.EmergencyDeltaSince("default", 1)
	if len(delta13.Upserts) != 0 || len(delta13.Deletes) != 1 || delta13.Deletes[0] != "198.51.100.88/32" {
		t.Fatalf("expected compacted delta since=1..3, got %+v", delta13)
	}
}
