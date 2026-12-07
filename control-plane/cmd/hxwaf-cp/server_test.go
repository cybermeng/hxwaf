package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"hxwaf/control-plane/internal/bundle"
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
	srv := NewServer(store, rollout.NewController(store), tokens)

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
