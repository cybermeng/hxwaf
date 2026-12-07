package main

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"hxwaf/control-plane/internal/counter"
	"hxwaf/control-plane/internal/cp"
	"hxwaf/control-plane/internal/rollout"
)

// TokenAuthenticator resolves Bearer tokens into trusted cp.Actor identities.
type TokenAuthenticator struct {
	tokens map[string]cp.Actor
}

// NewTokenAuthenticator creates an authenticator from token -> Actor bindings.
func NewTokenAuthenticator(tokens map[string]cp.Actor) *TokenAuthenticator {
	cpMap := make(map[string]cp.Actor, len(tokens))
	for tok, actor := range tokens {
		if tok != "" && actor.ID != "" && actor.Tenant != "" {
			cpMap[tok] = actor
		}
	}
	return &TokenAuthenticator{tokens: cpMap}
}

func (a *TokenAuthenticator) Authenticate(r *http.Request) (cp.Actor, bool) {
	if a == nil || len(a.tokens) == 0 {
		return cp.Actor{}, false
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	var bearer string
	if strings.HasPrefix(auth, "Bearer ") || strings.HasPrefix(auth, "bearer ") {
		bearer = strings.TrimSpace(auth[7:])
	}
	if bearer == "" {
		return cp.Actor{}, false
	}
	var matched cp.Actor
	found := 0
	for tok, actor := range a.tokens {
		if len(tok) == len(bearer) && subtle.ConstantTimeCompare([]byte(tok), []byte(bearer)) == 1 {
			matched = actor
			found = 1
		}
	}
	return matched, found == 1
}

// Server exposes the v0.5 Control Plane management API and Data Plane pull/counter endpoints.
type Server struct {
	store   *cp.Store
	rollout *rollout.Controller
	counter *counter.Aggregator
	auth    *TokenAuthenticator
	mux     *http.ServeMux
}

// NewServer constructs an HTTP handler for the Go Control Plane.
func NewServer(
	store *cp.Store,
	rc *rollout.Controller,
	agg *counter.Aggregator,
	tokens map[string]cp.Actor,
) *Server {
	s := &Server{
		store:   store,
		rollout: rc,
		counter: agg,
		auth:    NewTokenAuthenticator(tokens),
		mux:     http.NewServeMux(),
	}
	s.routes()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /{$}", s.handleRoot)
	s.mux.HandleFunc("GET /livez", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	s.mux.HandleFunc("GET /api/v1/pubkey", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"public_key_hex": s.store.PublicKeyHex()})
	})

	// Data-plane pull endpoints (ADR-0004: pull-only, immutable signed bundles + emergency snapshot/delta).
	s.mux.HandleFunc("GET /api/v1/dataplane/bundles/latest", s.handleDataplaneLatestBundle)
	s.mux.HandleFunc("GET /api/v1/dataplane/emergency", s.handleDataplaneEmergency)
	s.mux.HandleFunc("GET /api/v1/dataplane/emergency/delta", s.handleDataplaneEmergencyDelta)

	// Management & global counter endpoints (Bearer Auth + RBAC + 4-eyes + audit).
	s.mux.HandleFunc("POST /api/v1/counter-rules", s.withAuth(s.handleCreateCounterRule))
	s.mux.HandleFunc("GET /api/v1/counter-rules", s.withAuth(s.handleListCounterRules))
	s.mux.HandleFunc("POST /api/v1/dataplane/counters/report", s.withAuth(s.handleReportCounters))
	s.mux.HandleFunc("POST /api/v1/drafts", s.withAuth(s.handleCreateDraft))
	s.mux.HandleFunc("POST /api/v1/drafts/{id}/submit", s.withAuth(s.handleSubmitDraft))
	s.mux.HandleFunc("POST /api/v1/drafts/{id}/approve", s.withAuth(s.handleApproveDraft))
	s.mux.HandleFunc("POST /api/v1/drafts/{id}/publish", s.withAuth(s.handlePublishDraft))
	s.mux.HandleFunc("POST /api/v1/versions/{version}/rollback", s.withAuth(s.handleRollbackVersion))
	s.mux.HandleFunc("GET /api/v1/versions", s.withAuth(s.handleListVersions))

	s.mux.HandleFunc("POST /api/v1/rollouts", s.withAuth(s.handleStartRollout))
	s.mux.HandleFunc("POST /api/v1/rollouts/aca", s.withAuth(s.handleEvaluateACA))
	s.mux.HandleFunc("GET /api/v1/rollouts/current", s.withAuth(s.handleCurrentRollout))

	s.mux.HandleFunc("POST /api/v1/emergency/ban", s.withAuth(s.handleEmergencyBan))
	s.mux.HandleFunc("POST /api/v1/emergency/unban", s.withAuth(s.handleEmergencyUnban))
	s.mux.HandleFunc("GET /api/v1/audit", s.withAuth(s.handleListAudit))
}

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if strings.Contains(r.Header.Get("Accept"), "text/html") {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Length", strconv.Itoa(len(controlPlaneConsoleHTML)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(controlPlaneConsoleHTML))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"service":        "hxwaf-cp",
		"version":        "0.5.0-dev",
		"status":         "ok",
		"public_key_hex": s.store.PublicKeyHex(),
		"endpoints": []string{
			"GET /livez",
			"GET /api/v1/pubkey",
			"GET /api/v1/dataplane/bundles/latest",
			"GET /api/v1/dataplane/emergency",
			"GET /api/v1/dataplane/emergency/delta?since=0",
			"POST /api/v1/dataplane/counters/report",
			"GET /api/v1/versions",
			"POST /api/v1/drafts",
			"GET /api/v1/counter-rules",
			"POST /api/v1/counter-rules",
			"GET /api/v1/rollouts/current",
			"POST /api/v1/emergency/ban",
			"POST /api/v1/emergency/unban",
			"GET /api/v1/audit",
		},
	})
}

func (s *Server) withAuth(next func(http.ResponseWriter, *http.Request, cp.Actor)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actor, ok := s.auth.Authenticate(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized: valid bearer token required"})
			return
		}
		next(w, r, actor)
	}
}

func (s *Server) handleDataplaneLatestBundle(w http.ResponseWriter, r *http.Request) {
	tenant := strings.TrimSpace(r.URL.Query().Get("tenant"))
	if tenant == "" {
		tenant = "default"
	}
	cell := r.URL.Query().Get("cell")
	pv, err := s.store.LatestBundleForCell(tenant, cell)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, pv.Envelope)
}

func (s *Server) handleDataplaneEmergency(w http.ResponseWriter, r *http.Request) {
	tenant := strings.TrimSpace(r.URL.Query().Get("tenant"))
	if tenant == "" {
		tenant = "default"
	}
	writeJSON(w, http.StatusOK, s.store.CurrentEmergencyList(tenant))
}

func (s *Server) handleDataplaneEmergencyDelta(w http.ResponseWriter, r *http.Request) {
	tenant := strings.TrimSpace(r.URL.Query().Get("tenant"))
	if tenant == "" {
		tenant = "default"
	}
	var since uint64
	if rawSince := strings.TrimSpace(r.URL.Query().Get("since")); rawSince != "" {
		parsed, err := strconv.ParseUint(rawSince, 10, 64)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid since parameter"})
			return
		}
		since = parsed
	}
	writeJSON(w, http.StatusOK, s.store.EmergencyDeltaSince(tenant, since))
}

func (s *Server) handleCreateCounterRule(w http.ResponseWriter, r *http.Request, actor cp.Actor) {
	var rule counter.CounterRule
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&rule); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	saved, err := s.counter.AddRule(actor, rule)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, saved)
}

func (s *Server) handleListCounterRules(w http.ResponseWriter, _ *http.Request, actor cp.Actor) {
	rules, err := s.counter.ListRulesForActor(actor)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rules)
}

func (s *Server) handleReportCounters(w http.ResponseWriter, r *http.Request, actor cp.Actor) {
	var req struct {
		NodeID string               `json:"node_id"`
		Events []counter.CountEvent `json:"events"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	res, err := s.counter.IngestBatch(actor, req.NodeID, req.Events)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleCreateDraft(w http.ResponseWriter, r *http.Request, actor cp.Actor) {
	var req struct {
		Title   string          `json:"title"`
		Payload json.RawMessage `json:"payload"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	d, err := s.store.CreateDraft(actor, req.Title, req.Payload)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, d)
}

func (s *Server) handleSubmitDraft(w http.ResponseWriter, r *http.Request, actor cp.Actor) {
	d, err := s.store.SubmitDraft(actor, r.PathValue("id"))
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) handleApproveDraft(w http.ResponseWriter, r *http.Request, actor cp.Actor) {
	var req struct {
		Comment string `json:"comment"`
	}
	if err := decodeOptionalJSON(w, r.Body, 64<<10, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	d, err := s.store.ApproveDraft(actor, r.PathValue("id"), req.Comment)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) handlePublishDraft(w http.ResponseWriter, r *http.Request, actor cp.Actor) {
	var req struct {
		TargetCell string `json:"target_cell"`
	}
	if err := decodeOptionalJSON(w, r.Body, 64<<10, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	pv, err := s.store.PublishDraft(actor, r.PathValue("id"), req.TargetCell)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, pv)
}

func (s *Server) handleRollbackVersion(w http.ResponseWriter, r *http.Request, actor cp.Actor) {
	ver, err := strconv.ParseUint(r.PathValue("version"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid version"})
		return
	}
	var req struct {
		TargetCell string `json:"target_cell"`
	}
	if err := decodeOptionalJSON(w, r.Body, 64<<10, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	pv, err := s.store.RollbackToVersion(actor, ver, req.TargetCell)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, pv)
}

func (s *Server) handleListVersions(w http.ResponseWriter, _ *http.Request, actor cp.Actor) {
	vers, err := s.store.ListVersionsForActor(actor)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, vers)
}

func (s *Server) handleStartRollout(w http.ResponseWriter, r *http.Request, actor cp.Actor) {
	var req struct {
		BaselineVersion uint64                `json:"baseline_version"`
		TargetVersion   uint64                `json:"target_version"`
		Waves           [][]string            `json:"waves"`
		Thresholds      rollout.ACAThresholds `json:"thresholds"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	ro, err := s.rollout.StartRollout(
		actor,
		req.BaselineVersion,
		req.TargetVersion,
		req.Waves,
		req.Thresholds,
	)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, ro)
}

func (s *Server) handleEvaluateACA(w http.ResponseWriter, r *http.Request, actor cp.Actor) {
	var req struct {
		Metrics []rollout.CellMetrics `json:"metrics"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	ro, err := s.rollout.EvaluateACA(actor, req.Metrics)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ro)
}

func (s *Server) handleCurrentRollout(w http.ResponseWriter, _ *http.Request, actor cp.Actor) {
	ro, err := s.rollout.CurrentForActor(actor)
	if err != nil {
		writeError(w, err)
		return
	}
	if ro == nil {
		writeJSON(w, http.StatusOK, map[string]string{"state": "idle"})
		return
	}
	writeJSON(w, http.StatusOK, ro)
}

func (s *Server) handleEmergencyBan(w http.ResponseWriter, r *http.Request, actor cp.Actor) {
	var req struct {
		CIDR       string `json:"cidr"`
		TTLSeconds uint64 `json:"ttl_seconds"`
		Reason     string `json:"reason"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	list, err := s.store.AddEmergencyBan(actor, req.CIDR, req.TTLSeconds, req.Reason)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleEmergencyUnban(w http.ResponseWriter, r *http.Request, actor cp.Actor) {
	var req struct {
		CIDR string `json:"cidr"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	list, err := s.store.RemoveEmergencyBan(actor, req.CIDR)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleListAudit(w http.ResponseWriter, _ *http.Request, actor cp.Actor) {
	events, err := s.store.ListAuditEventsForActor(actor)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, events)
}

func decodeOptionalJSON(w http.ResponseWriter, body io.ReadCloser, limit int64, dst any) error {
	if body == nil {
		return nil
	}
	err := json.NewDecoder(http.MaxBytesReader(w, body, limit)).Decode(dst)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	buf, err := json.Marshal(v)
	if err != nil {
		buf = []byte(`{"error":"internal marshal error"}`)
		status = http.StatusInternalServerError
	}
	buf = append(buf, '\n')
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(buf)))
	w.WriteHeader(status)
	_, _ = w.Write(buf)
}

func writeError(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	switch {
	case errors.Is(err, cp.ErrUnauthorized):
		status = http.StatusForbidden
	case errors.Is(err, cp.ErrNotFound), errors.Is(err, rollout.ErrNoActiveRollout):
		status = http.StatusNotFound
	case errors.Is(err, cp.ErrFourEyesViolation),
		errors.Is(err, cp.ErrInvalidState),
		errors.Is(err, rollout.ErrRolloutActive):
		status = http.StatusConflict
	case errors.Is(err, cp.ErrNeverDropProtected),
		errors.Is(err, cp.ErrInvalidCIDR),
		errors.Is(err, cp.ErrInvalidTTL),
		errors.Is(err, cp.ErrInvalidPayload),
		errors.Is(err, rollout.ErrInvalidRollout),
		errors.Is(err, counter.ErrInvalidRule),
		errors.Is(err, counter.ErrInvalidBatch):
		status = http.StatusBadRequest
	}
	writeJSON(w, status, map[string]string{"error": err.Error()})
}
