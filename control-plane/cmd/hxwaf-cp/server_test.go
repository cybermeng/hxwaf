package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"hxwaf/control-plane/internal/bundle"
	"hxwaf/control-plane/internal/counter"
	"hxwaf/control-plane/internal/cp"
	"hxwaf/control-plane/internal/rollout"
)

func doReqWithToken(t *testing.T, h http.Handler, method, path, token string, rawBody []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader(rawBody))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func doJSONReq(t *testing.T, h http.Handler, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf []byte
	if body != nil {
		var err error
		buf, err = json.Marshal(body)
		if err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	return doReqWithToken(t, h, method, path, token, buf)
}

func TestControlPlaneAuthRBACAndEndToEndHTTPWorkflow(t *testing.T) {
	priv, pub, err := bundle.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	store, err := cp.NewStore(priv, pub, []string{"10.10.0.0/16"})
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	tokens := map[string]cp.Actor{
		"tok-alice": {ID: "alice", Tenant: "default", Role: cp.RoleSecurityAdmin},
		"tok-bob":   {ID: "bob", Tenant: "default", Role: cp.RoleApprover},
		"tok-carol": {ID: "carol", Tenant: "default", Role: cp.RoleViewer},
	}
	srv := NewServer(store, rollout.NewController(store), counter.NewAggregator(store, 4096), tokens)

	// 0. Unauthenticated or forged X-HXWAF-* headers without Bearer token must return 401.
	for _, ep := range []string{"/api/v1/versions", "/api/v1/audit", "/api/v1/rollouts/current"} {
		req := httptest.NewRequest("GET", ep, nil)
		req.Header.Set("X-HXWAF-Actor", "alice")
		req.Header.Set("X-HXWAF-Role", "security_admin")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for unauthenticated %s, got %d", ep, rec.Code)
		}
	}

	// 1. Create -> Submit -> 4-eyes Approve -> Publish
	rec := doJSONReq(t, srv, "POST", "/api/v1/drafts", "tok-alice", map[string]any{
		"title":   "virtual-patch-cve",
		"payload": json.RawMessage(`{"rules":[{"id":"vp-1","expr":"http.uri == \"/vuln\""}]}`),
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create draft code=%d body=%s", rec.Code, rec.Body.String())
	}
	var draft cp.PolicyDraft
	_ = json.Unmarshal(rec.Body.Bytes(), &draft)

	if r := doJSONReq(t, srv, "POST", "/api/v1/drafts/"+draft.ID+"/submit", "tok-alice", nil); r.Code != http.StatusOK {
		t.Fatalf("submit code=%d", r.Code)
	}
	// Malformed JSON in optional body must return 400 Bad Request, not 200.
	if r := doReqWithToken(t, srv, "POST", "/api/v1/drafts/"+draft.ID+"/approve", "tok-bob", []byte("{bad")); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed JSON, got %d", r.Code)
	}
	if r := doJSONReq(t, srv, "POST", "/api/v1/drafts/"+draft.ID+"/approve", "tok-bob", map[string]string{"comment": "ok"}); r.Code != http.StatusOK {
		t.Fatalf("approve code=%d", r.Code)
	}
	if r := doJSONReq(t, srv, "POST", "/api/v1/drafts/"+draft.ID+"/publish", "tok-bob", map[string]string{}); r.Code != http.StatusOK {
		t.Fatalf("publish code=%d body=%s", r.Code, r.Body.String())
	}

	// Viewer can read versions/audit/rollouts with valid token.
	if r := doJSONReq(t, srv, "GET", "/api/v1/versions", "tok-carol", nil); r.Code != http.StatusOK {
		t.Fatalf("viewer versions code=%d", r.Code)
	}

	// 2. Data plane pulls signed bundle and verifies Ed25519 signature.
	dpBundle := doJSONReq(t, srv, "GET", "/api/v1/dataplane/bundles/latest", "", nil)
	if dpBundle.Code != http.StatusOK {
		t.Fatalf("dataplane latest bundle code=%d", dpBundle.Code)
	}
	var env bundle.SignedBundleEnvelope
	if err := json.Unmarshal(dpBundle.Body.Bytes(), &env); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	if _, err := bundle.VerifyEnvelope(0, 1, env, pub); err != nil {
		t.Fatalf("verify envelope from dataplane endpoint: %v", err)
	}

	// 3. Emergency ban + Never-Drop HTTP 400 rejection + dataplane emergency pull.
	if r := doJSONReq(t, srv, "POST", "/api/v1/emergency/ban", "tok-alice", map[string]any{
		"cidr": "10.10.1.1", "ttl_seconds": 60, "reason": "bad",
	}); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for never-drop, got %d", r.Code)
	}
	if r := doJSONReq(t, srv, "POST", "/api/v1/emergency/ban", "tok-alice", map[string]any{
		"cidr": "203.0.113.55", "ttl_seconds": 60, "reason": "0day-probe",
	}); r.Code != http.StatusOK {
		t.Fatalf("expected 200 for ban, got %d", r.Code)
	}
	dpEmerg := doJSONReq(t, srv, "GET", "/api/v1/dataplane/emergency", "", nil)
	if dpEmerg.Code != http.StatusOK || !bytes.Contains(dpEmerg.Body.Bytes(), []byte("203.0.113.55/32")) {
		t.Fatalf("unexpected dataplane emergency response: %d %s", dpEmerg.Code, dpEmerg.Body.String())
	}
}

func TestV05FullLifecycleRolloutCounterAutoBanAndDeltaChannel(t *testing.T) {
	priv, pub, err := bundle.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	store, err := cp.NewStore(priv, pub, []string{"10.10.0.0/16"})
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	tokens := map[string]cp.Actor{
		"tok-alice": {ID: "alice", Tenant: "default", Role: cp.RoleSecurityAdmin},
		"tok-bob":   {ID: "bob", Tenant: "default", Role: cp.RoleApprover},
	}
	srv := NewServer(store, rollout.NewController(store), counter.NewAggregator(store, 4096), tokens)

	publishVersion := func(title, expr string) cp.PublishedVersion {
		r1 := doJSONReq(t, srv, "POST", "/api/v1/drafts", "tok-alice", map[string]any{
			"title":   title,
			"payload": json.RawMessage(fmt.Sprintf(`{"rules":[{"id":%q,"expr":%q}]}`, title, expr)),
		})
		if r1.Code != http.StatusCreated {
			t.Fatalf("create draft %s: %d %s", title, r1.Code, r1.Body.String())
		}
		var d cp.PolicyDraft
		if err := json.Unmarshal(r1.Body.Bytes(), &d); err != nil {
			t.Fatalf("unmarshal draft: %v", err)
		}
		if r := doJSONReq(t, srv, "POST", "/api/v1/drafts/"+d.ID+"/submit", "tok-alice", nil); r.Code != http.StatusOK {
			t.Fatalf("submit %s: %d %s", title, r.Code, r.Body.String())
		}
		if r := doJSONReq(t, srv, "POST", "/api/v1/drafts/"+d.ID+"/approve", "tok-bob", map[string]string{"comment": "lgtm"}); r.Code != http.StatusOK {
			t.Fatalf("approve %s: %d %s", title, r.Code, r.Body.String())
		}
		rPub := doJSONReq(t, srv, "POST", "/api/v1/drafts/"+d.ID+"/publish", "tok-bob", map[string]string{})
		if rPub.Code != http.StatusOK {
			t.Fatalf("publish %s: %d %s", title, rPub.Code, rPub.Body.String())
		}
		var pv cp.PublishedVersion
		if err := json.Unmarshal(rPub.Body.Bytes(), &pv); err != nil {
			t.Fatalf("unmarshal version: %v", err)
		}
		return pv
	}

	// (a) 4-eyes publish v1 & v2 -> wave rollout -> ACA breach -> single-version rollback v3.
	v1 := publishVersion("baseline-v1", `http.uri == "/v1"`)
	v2 := publishVersion("canary-v2", `http.uri == "/v2"`)
	if v1.Version != 1 || v2.Version != 2 {
		t.Fatalf("expected versions 1 and 2, got %d and %d", v1.Version, v2.Version)
	}

	rStart := doJSONReq(t, srv, "POST", "/api/v1/rollouts", "tok-alice", map[string]any{
		"baseline_version": v1.Version,
		"target_version":   v2.Version,
		"waves":            [][]string{{"cell-canary"}, {"cell-prod-a", "cell-prod-b"}},
		"thresholds": map[string]any{
			"max_error_5xx_rate":   0.01,
			"max_p99_latency_ms":   25.0,
			"max_block_rate_delta": 0.05,
		},
	})
	if rStart.Code != http.StatusCreated {
		t.Fatalf("start rollout: %d %s", rStart.Code, rStart.Body.String())
	}

	rACA := doJSONReq(t, srv, "POST", "/api/v1/rollouts/aca", "tok-alice", map[string]any{
		"metrics": []rollout.CellMetrics{
			{Cell: "cell-canary", Error5xxRate: 0.08, P99LatencyMs: 30.0, BlockRateDelta: 0.02},
		},
	})
	if rACA.Code != http.StatusOK {
		t.Fatalf("evaluate aca: %d %s", rACA.Code, rACA.Body.String())
	}
	var ro rollout.Rollout
	if err := json.Unmarshal(rACA.Body.Bytes(), &ro); err != nil {
		t.Fatalf("unmarshal rollout: %v", err)
	}
	if ro.State != rollout.StateRolledBack || ro.RollbackVersion != 3 {
		t.Fatalf("expected rolled_back to rollback_version=3, got state=%s rollback=%d", ro.State, ro.RollbackVersion)
	}

	// (b) Centralized counter rule (threshold=5) + multi-node ingestion + Never-Drop skip.
	rRule := doJSONReq(t, srv, "POST", "/api/v1/counter-rules", "tok-alice", counter.CounterRule{
		ID:                "rule-ip-burst",
		Dimension:         "client_ip",
		WindowSeconds:     60,
		GlobalThreshold:   5,
		AutoBanTTLSeconds: 120,
		Reason:            "global-burst",
	})
	if rRule.Code != http.StatusCreated {
		t.Fatalf("create counter rule: %d %s", rRule.Code, rRule.Body.String())
	}

	rNode1 := doJSONReq(t, srv, "POST", "/api/v1/dataplane/counters/report", "tok-alice", map[string]any{
		"node_id": "node-1",
		"events": []counter.CountEvent{
			{Dimension: "client_ip", Key: "198.51.100.44", Count: 2},
			{Dimension: "client_ip", Key: "10.10.1.9", Count: 10},
		},
	})
	if rNode1.Code != http.StatusOK {
		t.Fatalf("node-1 report: %d %s", rNode1.Code, rNode1.Body.String())
	}
	var res1 counter.ReportResult
	_ = json.Unmarshal(rNode1.Body.Bytes(), &res1)
	if res1.NeverDropSkipped != 1 || len(res1.TriggeredBans) != 0 {
		t.Fatalf("expected 1 never-drop skip and 0 bans after node-1, got %+v", res1)
	}

	rNode2 := doJSONReq(t, srv, "POST", "/api/v1/dataplane/counters/report", "tok-alice", map[string]any{
		"node_id": "node-2",
		"events": []counter.CountEvent{
			{Dimension: "client_ip", Key: "198.51.100.44", Count: 3},
		},
	})
	if rNode2.Code != http.StatusOK {
		t.Fatalf("node-2 report: %d %s", rNode2.Code, rNode2.Body.String())
	}
	var res2 counter.ReportResult
	_ = json.Unmarshal(rNode2.Body.Bytes(), &res2)
	if len(res2.TriggeredBans) != 1 || res2.NeverDropSkipped != 0 {
		t.Fatalf("expected 1 triggered ban across nodes, got %+v", res2)
	}

	// (c) Emergency delta sync: snapshot at since=0, compact upsert on ban, compact delete on unban.
	rSnap := doJSONReq(t, srv, "GET", "/api/v1/dataplane/emergency/delta?since=0", "", nil)
	if rSnap.Code != http.StatusOK {
		t.Fatalf("delta since=0: %d %s", rSnap.Code, rSnap.Body.String())
	}
	var snapDelta cp.EmergencyDelta
	_ = json.Unmarshal(rSnap.Body.Bytes(), &snapDelta)
	if !snapDelta.SnapshotRequired || snapDelta.Snapshot == nil || snapDelta.Version == 0 {
		t.Fatalf("expected initial snapshot at since=0, got %+v", snapDelta)
	}
	vAfterAutoBan := snapDelta.Version

	if rBan := doJSONReq(t, srv, "POST", "/api/v1/emergency/ban", "tok-alice", map[string]any{
		"cidr": "203.0.113.88", "ttl_seconds": 60, "reason": "manual-ban",
	}); rBan.Code != http.StatusOK {
		t.Fatalf("manual ban: %d %s", rBan.Code, rBan.Body.String())
	}

	rUpsert := doJSONReq(t, srv, "GET", fmt.Sprintf("/api/v1/dataplane/emergency/delta?since=%d", vAfterAutoBan), "", nil)
	if rUpsert.Code != http.StatusOK {
		t.Fatalf("delta upsert: %d %s", rUpsert.Code, rUpsert.Body.String())
	}
	var upsertDelta cp.EmergencyDelta
	_ = json.Unmarshal(rUpsert.Body.Bytes(), &upsertDelta)
	if upsertDelta.SnapshotRequired || len(upsertDelta.Upserts) != 1 || upsertDelta.Upserts[0].CIDR != "203.0.113.88/32" {
		t.Fatalf("expected compact single upsert for 203.0.113.88/32, got %+v", upsertDelta)
	}

	if rUnban := doJSONReq(t, srv, "POST", "/api/v1/emergency/unban", "tok-alice", map[string]any{
		"cidr": "203.0.113.88",
	}); rUnban.Code != http.StatusOK {
		t.Fatalf("unban: %d %s", rUnban.Code, rUnban.Body.String())
	}

	rDel := doJSONReq(t, srv, "GET", fmt.Sprintf("/api/v1/dataplane/emergency/delta?since=%d", upsertDelta.Version), "", nil)
	if rDel.Code != http.StatusOK {
		t.Fatalf("delta delete: %d %s", rDel.Code, rDel.Body.String())
	}
	var delDelta cp.EmergencyDelta
	_ = json.Unmarshal(rDel.Body.Bytes(), &delDelta)
	if delDelta.SnapshotRequired || len(delDelta.Deletes) != 1 || delDelta.Deletes[0] != "203.0.113.88/32" {
		t.Fatalf("expected compact delete for 203.0.113.88/32, got %+v", delDelta)
	}
}

func TestRootIndexJSONHTMLAndUnknown404(t *testing.T) {
	priv, pub, err := bundle.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	store, err := cp.NewStore(priv, pub, []string{"10.10.0.0/16"})
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	srv := NewServer(store, rollout.NewController(store), counter.NewAggregator(store, 256), nil)

	rJSON := doJSONReq(t, srv, "GET", "/", "", nil)
	if rJSON.Code != http.StatusOK ||
		!bytes.Contains(rJSON.Body.Bytes(), []byte(`"hxwaf-cp"`)) ||
		!bytes.Contains(rJSON.Body.Bytes(), []byte(`/api/v1/versions`)) {
		t.Fatalf("unexpected root JSON response: %d %s", rJSON.Code, rJSON.Body.String())
	}

	reqHTML := httptest.NewRequest("GET", "/", nil)
	reqHTML.Header.Set("Accept", "text/html,application/xhtml+xml")
	recHTML := httptest.NewRecorder()
	srv.ServeHTTP(recHTML, reqHTML)
	if recHTML.Code != http.StatusOK ||
		!bytes.Contains([]byte(recHTML.Header().Get("Content-Type")), []byte("text/html")) ||
		!bytes.Contains(recHTML.Body.Bytes(), []byte("HXWAF Control Plane")) {
		t.Fatalf("unexpected root HTML response: %d ct=%s", recHTML.Code, recHTML.Header().Get("Content-Type"))
	}

	r404 := doJSONReq(t, srv, "GET", "/does-not-exist", "", nil)
	if r404.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown path, got %d", r404.Code)
	}
}
