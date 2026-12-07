package cp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"hxwaf/control-plane/internal/bundle"
)

const MaxEmergencyTTLSeconds = 7 * 24 * 3600

var (
	ErrUnauthorized       = errors.New("unauthorized: insufficient role or tenant mismatch")
	ErrNotFound           = errors.New("resource not found")
	ErrInvalidState       = errors.New("invalid workflow state")
	ErrFourEyesViolation  = errors.New("four-eyes violation: author cannot approve own draft")
	ErrNeverDropProtected = errors.New("never-drop infrastructure CIDR cannot be blocked")
	ErrInvalidCIDR        = errors.New("invalid IP or CIDR")
	ErrInvalidTTL         = errors.New("emergency ban ttl_seconds must be between 1 and 604800")
	ErrInvalidPayload     = errors.New("invalid policy payload JSON")
)

// Role defines RBAC permissions within a tenant.
type Role string

const (
	RoleViewer        Role = "viewer"
	RoleOperator      Role = "operator"
	RoleSecurityAdmin Role = "security_admin"
	RoleApprover      Role = "approver"
)

// Actor represents an authenticated control-plane caller.
type Actor struct {
	ID     string `json:"id"`
	Tenant string `json:"tenant"`
	Role   Role   `json:"role"`
}

// DraftStatus represents the lifecycle state of a policy draft.
type DraftStatus string

const (
	StatusDraft           DraftStatus = "draft"
	StatusPendingApproval DraftStatus = "pending_approval"
	StatusApproved        DraftStatus = "approved"
	StatusRejected        DraftStatus = "rejected"
	StatusPublished       DraftStatus = "published"
)

// PolicyDraft holds an uncompiled/compiled policy payload awaiting 4-eyes approval.
type PolicyDraft struct {
	ID        string          `json:"id"`
	Tenant    string          `json:"tenant"`
	Title     string          `json:"title"`
	Author    string          `json:"author"`
	Status    DraftStatus     `json:"status"`
	Approver  string          `json:"approver,omitempty"`
	Comment   string          `json:"comment,omitempty"`
	Payload   json.RawMessage `json:"payload"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// PublishedVersion records an immutable signed policy bundle version.
type PublishedVersion struct {
	Version             uint64                      `json:"version"`
	Tenant              string                      `json:"tenant"`
	DraftID             string                      `json:"draft_id,omitempty"`
	RollbackFromVersion uint64                      `json:"rollback_from_version,omitempty"`
	Envelope            bundle.SignedBundleEnvelope `json:"envelope"`
	PublishedBy         string                      `json:"published_by"`
	PublishedAt         time.Time                   `json:"published_at"`
}

// EmergencyEntry mirrors Rust hxwaf_bundle::EmergencyEntry.
type EmergencyEntry struct {
	CIDR        string `json:"cidr"`
	Action      string `json:"action"`
	ExpiresAtMs *int64 `json:"expires_at_ms,omitempty"`
	Reason      string `json:"reason"`
}

// EmergencyList mirrors Rust hxwaf_bundle::EmergencyList.
type EmergencyList struct {
	Version     uint64           `json:"version"`
	UpdatedAtMs uint64           `json:"updated_at_ms"`
	Entries     []EmergencyEntry `json:"entries"`
	Signature   *string          `json:"signature,omitempty"`
}

// EmergencyDelta represents an incremental or snapshot-fallback dynamic list update.
type EmergencyDelta struct {
	Version          uint64           `json:"version"`
	BaseVersion      uint64           `json:"base_version"`
	UpdatedAtMs      uint64           `json:"updated_at_ms"`
	SnapshotRequired bool             `json:"snapshot_required"`
	Upserts          []EmergencyEntry `json:"upserts"`
	Deletes          []string         `json:"deletes"`
	Snapshot         *EmergencyList   `json:"snapshot,omitempty"`
}

const maxEmergencyDeltaHistory = 1024

type deltaRecord struct {
	version uint64
	upsert  *EmergencyEntry
	delCIDR string
}

// AuditEvent is an append-only record of control-plane mutations.
type AuditEvent struct {
	Seq       uint64    `json:"seq"`
	Timestamp time.Time `json:"timestamp"`
	Tenant    string    `json:"tenant"`
	Actor     string    `json:"actor"`
	Role      Role      `json:"role"`
	Action    string    `json:"action"`
	Resource  string    `json:"resource"`
	Outcome   string    `json:"outcome"`
	Detail    string    `json:"detail,omitempty"`
}

type tenantEmergency struct {
	ver           uint64
	minHistoryVer uint64
	entries       map[string]EmergencyEntry
	history       []deltaRecord
}

// Store provides thread-safe multi-tenant state for policy drafts, 4-eyes approval,
// Ed25519 bundle signing, tenant-isolated emergency lists, and audit logging.
type Store struct {
	mu              sync.RWMutex
	privSeedHex     string
	pubKeyHex       string
	schemaVersion   uint32
	minDataplane    string
	tenants         map[string]bool
	neverDrop       []netip.Prefix
	draftSeq        uint64
	drafts          map[string]*PolicyDraft
	latestVersion   uint64
	versions        map[uint64]*PublishedVersion
	emergencyByTen  map[string]*tenantEmergency
	auditSeq        uint64
	auditLog        []AuditEvent
	cellActiveVer   map[string]map[string]uint64
	globalActiveVer map[string]uint64
	Validator       func(payload []byte) error
}

// NewStore initializes a control-plane store with an Ed25519 signing keypair and Never-Drop CIDRs.
func NewStore(privSeedHex, pubKeyHex string, neverDropCIDRs []string) (*Store, error) {
	prefixes := make([]netip.Prefix, 0, len(neverDropCIDRs))
	for _, raw := range neverDropCIDRs {
		p, err := parsePrefixOrAddr(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid never-drop CIDR %q: %w", raw, err)
		}
		prefixes = append(prefixes, p)
	}
	return &Store{
		privSeedHex:     privSeedHex,
		pubKeyHex:       pubKeyHex,
		schemaVersion:   1,
		minDataplane:    "0.2.0",
		tenants:         map[string]bool{"default": true},
		neverDrop:       prefixes,
		drafts:          make(map[string]*PolicyDraft),
		versions:        make(map[uint64]*PublishedVersion),
		emergencyByTen:  make(map[string]*tenantEmergency),
		cellActiveVer:   make(map[string]map[string]uint64),
		globalActiveVer: make(map[string]uint64),
		Validator:       defaultRulePayloadValidator,
	}, nil
}

func defaultRulePayloadValidator(payload []byte) error {
	if !json.Valid(payload) {
		return ErrInvalidPayload
	}
	var parsed struct {
		Rules []struct {
			ID     string `json:"id"`
			Expr   string `json:"expr"`
			Action string `json:"action"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(payload, &parsed); err != nil || parsed.Rules == nil {
		return ErrInvalidPayload
	}
	for _, r := range parsed.Rules {
		if strings.TrimSpace(r.ID) == "" || strings.TrimSpace(r.Expr) == "" {
			return fmt.Errorf("%w: rule missing id or expr", ErrInvalidPayload)
		}
		if r.Action != "" && r.Action != "allow" && r.Action != "block" && r.Action != "log" {
			return fmt.Errorf("%w: unsupported action %q", ErrInvalidPayload, r.Action)
		}
		for _, bad := range []string{"(?=", "(?!", "(?<=", "(?<!", "\\1", "\\2"} {
			if strings.Contains(r.Expr, bad) {
				return fmt.Errorf("%w: backtracking regex construct %q rejected", ErrInvalidPayload, bad)
			}
		}
	}
	return nil
}

// PublicKeyHex returns the Ed25519 public key hex configured for bundle verification.
func (s *Store) PublicKeyHex() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.pubKeyHex
}

// EnsureTenant registers a tenant namespace.
func (s *Store) EnsureTenant(actor Actor, tenant string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if actor.Role != RoleSecurityAdmin || strings.TrimSpace(tenant) == "" {
		s.appendAuditLocked(actor, "tenant.create", tenant, "denied", "requires security_admin")
		return ErrUnauthorized
	}
	s.tenants[tenant] = true
	s.appendAuditLocked(actor, "tenant.create", tenant, "ok", "")
	return nil
}

// CreateDraft creates a new policy draft in StatusDraft after rule validation.
func (s *Store) CreateDraft(actor Actor, title string, payload json.RawMessage) (*PolicyDraft, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.requireRoleLocked(actor, RoleSecurityAdmin); err != nil {
		s.appendAuditLocked(actor, "draft.create", title, "denied", err.Error())
		return nil, err
	}
	if s.Validator != nil {
		if err := s.Validator(payload); err != nil {
			return nil, err
		}
	}

	s.draftSeq++
	now := time.Now().UTC()
	id := fmt.Sprintf("draft-%d", s.draftSeq)
	d := &PolicyDraft{
		ID:        id,
		Tenant:    actor.Tenant,
		Title:     title,
		Author:    actor.ID,
		Status:    StatusDraft,
		Payload:   append(json.RawMessage(nil), payload...),
		CreatedAt: now,
		UpdatedAt: now,
	}
	s.drafts[id] = d
	s.appendAuditLocked(actor, "draft.create", id, "ok", title)
	cp := *d
	return &cp, nil
}

// SubmitDraft moves a draft into StatusPendingApproval.
func (s *Store) SubmitDraft(actor Actor, draftID string) (*PolicyDraft, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.requireRoleLocked(actor, RoleSecurityAdmin); err != nil {
		s.appendAuditLocked(actor, "draft.submit", draftID, "denied", err.Error())
		return nil, err
	}
	d, ok := s.drafts[draftID]
	if !ok || d.Tenant != actor.Tenant {
		return nil, ErrNotFound
	}
	if d.Status != StatusDraft && d.Status != StatusRejected {
		return nil, ErrInvalidState
	}
	d.Status = StatusPendingApproval
	d.UpdatedAt = time.Now().UTC()
	s.appendAuditLocked(actor, "draft.submit", draftID, "ok", "")
	cp := *d
	return &cp, nil
}

// ApproveDraft enforces 4-eyes (approver != author) and marks the draft StatusApproved.
func (s *Store) ApproveDraft(actor Actor, draftID, comment string) (*PolicyDraft, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.requireRoleLocked(actor, RoleApprover); err != nil {
		s.appendAuditLocked(actor, "draft.approve", draftID, "denied", err.Error())
		return nil, err
	}
	d, ok := s.drafts[draftID]
	if !ok || d.Tenant != actor.Tenant {
		return nil, ErrNotFound
	}
	if d.Status != StatusPendingApproval {
		return nil, ErrInvalidState
	}
	if d.Author == actor.ID {
		s.appendAuditLocked(actor, "draft.approve", draftID, "denied", ErrFourEyesViolation.Error())
		return nil, ErrFourEyesViolation
	}
	d.Status = StatusApproved
	d.Approver = actor.ID
	d.Comment = comment
	d.UpdatedAt = time.Now().UTC()
	s.appendAuditLocked(actor, "draft.approve", draftID, "ok", comment)
	cp := *d
	return &cp, nil
}

// PublishDraft signs an approved draft into an immutable monotonic SignedBundleEnvelope.
func (s *Store) PublishDraft(actor Actor, draftID, targetCell string) (*PublishedVersion, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.requireRoleLocked(actor, RoleApprover, RoleSecurityAdmin); err != nil {
		s.appendAuditLocked(actor, "draft.publish", draftID, "denied", err.Error())
		return nil, err
	}
	d, ok := s.drafts[draftID]
	if !ok || d.Tenant != actor.Tenant {
		return nil, ErrNotFound
	}
	if d.Status != StatusApproved {
		return nil, ErrInvalidState
	}
	if s.Validator != nil {
		if err := s.Validator(d.Payload); err != nil {
			return nil, err
		}
	}

	cells := []string{targetCell}
	pv, err := s.signAndRecordVersionLocked(actor, d.Tenant, d.ID, 0, d.Payload, cells)
	if err != nil {
		return nil, err
	}
	d.Status = StatusPublished
	d.UpdatedAt = time.Now().UTC()
	s.appendAuditLocked(actor, "draft.publish", fmt.Sprintf("v%d", pv.Version), "ok", targetCell)
	return pv, nil
}

// RollbackToVersion re-issues a previously published payload under a new monotonic version for a single cell/global.
func (s *Store) RollbackToVersion(actor Actor, targetVersion uint64, targetCell string) (*PublishedVersion, error) {
	return s.RollbackCellsToVersion(actor, targetVersion, []string{targetCell})
}

// RollbackCellsToVersion mints a single monotonic rollback version and atomically assigns it to all given cells.
func (s *Store) RollbackCellsToVersion(actor Actor, targetVersion uint64, cells []string) (*PublishedVersion, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.requireRoleLocked(actor, RoleOperator, RoleSecurityAdmin, RoleApprover); err != nil {
		s.appendAuditLocked(actor, "policy.rollback", fmt.Sprintf("v%d", targetVersion), "denied", err.Error())
		return nil, err
	}
	prev, ok := s.versions[targetVersion]
	if !ok || prev.Tenant != actor.Tenant {
		return nil, ErrNotFound
	}
	payload, err := bundle.VerifyEnvelope(0, s.schemaVersion, prev.Envelope, s.pubKeyHex)
	if err != nil {
		return nil, err
	}
	pv, err := s.signAndRecordVersionLocked(actor, prev.Tenant, prev.DraftID, targetVersion, payload, cells)
	if err != nil {
		return nil, err
	}
	s.appendAuditLocked(
		actor,
		"policy.rollback",
		fmt.Sprintf("v%d->v%d", targetVersion, pv.Version),
		"ok",
		strings.Join(cells, ","),
	)
	return pv, nil
}

// HasVersionForTenant verifies whether a published version exists under the specified tenant.
func (s *Store) HasVersionForTenant(tenant string, version uint64) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	pv, ok := s.versions[version]
	return ok && pv.Tenant == tenant
}

// SetCellVersion updates the active bundle version served to a specific cell within a tenant.
func (s *Store) SetCellVersion(tenant, cell string, version uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if tenant == "" {
		tenant = "default"
	}
	pv, ok := s.versions[version]
	if !ok || pv.Tenant != tenant {
		return ErrNotFound
	}
	if cell == "" || cell == "global" {
		s.globalActiveVer[tenant] = version
	} else {
		if s.cellActiveVer[tenant] == nil {
			s.cellActiveVer[tenant] = make(map[string]uint64)
		}
		s.cellActiveVer[tenant][cell] = version
	}
	return nil
}

// LatestBundleForCell returns the active SignedBundleEnvelope for a tenant's cell (or global fallback).
func (s *Store) LatestBundleForCell(tenant, cell string) (*PublishedVersion, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if tenant == "" {
		tenant = "default"
	}
	ver := s.globalActiveVer[tenant]
	if cell != "" {
		if cells := s.cellActiveVer[tenant]; cells != nil {
			if cv, ok := cells[cell]; ok && cv > 0 {
				ver = cv
			}
		}
	}
	if ver == 0 {
		return nil, ErrNotFound
	}
	pv, ok := s.versions[ver]
	if !ok || pv.Tenant != tenant {
		return nil, ErrNotFound
	}
	cp := *pv
	return &cp, nil
}

// AddEmergencyBan adds a bounded-TTL dynamic block CIDR after enforcing Never-Drop infrastructure protection.
func (s *Store) AddEmergencyBan(actor Actor, cidr string, ttlSeconds uint64, reason string) (EmergencyList, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.requireRoleLocked(actor, RoleOperator, RoleSecurityAdmin); err != nil {
		s.appendAuditLocked(actor, "emergency.ban", cidr, "denied", err.Error())
		return EmergencyList{}, err
	}
	if ttlSeconds == 0 || ttlSeconds > MaxEmergencyTTLSeconds {
		return EmergencyList{}, ErrInvalidTTL
	}
	prefix, err := parsePrefixOrAddr(cidr)
	if err != nil {
		return EmergencyList{}, fmt.Errorf("%w: %v", ErrInvalidCIDR, err)
	}
	for _, nd := range s.neverDrop {
		if nd.Overlaps(prefix) {
			s.appendAuditLocked(actor, "emergency.ban", cidr, "denied", ErrNeverDropProtected.Error())
			return EmergencyList{}, ErrNeverDropProtected
		}
	}

	exp := time.Now().Add(time.Duration(ttlSeconds) * time.Second).UnixMilli()
	norm := prefix.String()
	entry := EmergencyEntry{
		CIDR:        norm,
		Action:      "block",
		ExpiresAtMs: &exp,
		Reason:      reason,
	}
	te := s.ensureEmergencyLocked(actor.Tenant)
	te.entries[norm] = entry
	te.ver++
	s.appendDeltaLocked(te, deltaRecord{version: te.ver, upsert: &entry})
	s.appendAuditLocked(actor, "emergency.ban", norm, "ok", reason)
	return s.currentEmergencyListLocked(actor.Tenant), nil
}

// RemoveEmergencyBan removes an entry from the tenant's dynamic emergency list.
func (s *Store) RemoveEmergencyBan(actor Actor, cidr string) (EmergencyList, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.requireRoleLocked(actor, RoleOperator, RoleSecurityAdmin); err != nil {
		s.appendAuditLocked(actor, "emergency.unban", cidr, "denied", err.Error())
		return EmergencyList{}, err
	}
	prefix, err := parsePrefixOrAddr(cidr)
	if err != nil {
		return EmergencyList{}, fmt.Errorf("%w: %v", ErrInvalidCIDR, err)
	}
	norm := prefix.String()
	te := s.ensureEmergencyLocked(actor.Tenant)
	delete(te.entries, norm)
	te.ver++
	s.appendDeltaLocked(te, deltaRecord{version: te.ver, delCIDR: norm})
	s.appendAuditLocked(actor, "emergency.unban", norm, "ok", "")
	return s.currentEmergencyListLocked(actor.Tenant), nil
}

// EmergencyDeltaSince returns compact incremental updates since sinceVer, or a full snapshot if needed.
func (s *Store) EmergencyDeltaSince(tenant string, sinceVer uint64) EmergencyDelta {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if tenant == "" {
		tenant = "default"
	}
	nowMs := uint64(time.Now().UnixMilli())
	te := s.emergencyByTen[tenant]
	if te == nil {
		return EmergencyDelta{
			Version:          0,
			BaseVersion:      sinceVer,
			UpdatedAtMs:      nowMs,
			SnapshotRequired: false,
			Upserts:          []EmergencyEntry{},
			Deletes:          []string{},
		}
	}
	if sinceVer == te.ver {
		return EmergencyDelta{
			Version:          te.ver,
			BaseVersion:      sinceVer,
			UpdatedAtMs:      nowMs,
			SnapshotRequired: false,
			Upserts:          []EmergencyEntry{},
			Deletes:          []string{},
		}
	}
	if sinceVer > 0 && sinceVer >= te.minHistoryVer && sinceVer < te.ver {
		upserts := make(map[string]EmergencyEntry)
		deletes := make(map[string]bool)
		for _, rec := range te.history {
			if rec.version <= sinceVer {
				continue
			}
			if rec.upsert != nil {
				delete(deletes, rec.upsert.CIDR)
				upserts[rec.upsert.CIDR] = *rec.upsert
			} else if rec.delCIDR != "" {
				delete(upserts, rec.delCIDR)
				deletes[rec.delCIDR] = true
			}
		}
		upsSlice := make([]EmergencyEntry, 0, len(upserts))
		for _, e := range upserts {
			if e.ExpiresAtMs != nil && *e.ExpiresAtMs <= int64(nowMs) {
				continue
			}
			upsSlice = append(upsSlice, e)
		}
		sort.Slice(upsSlice, func(i, j int) bool {
			return upsSlice[i].CIDR < upsSlice[j].CIDR
		})
		delSlice := make([]string, 0, len(deletes))
		for c := range deletes {
			delSlice = append(delSlice, c)
		}
		sort.Strings(delSlice)
		return EmergencyDelta{
			Version:          te.ver,
			BaseVersion:      sinceVer,
			UpdatedAtMs:      nowMs,
			SnapshotRequired: false,
			Upserts:          upsSlice,
			Deletes:          delSlice,
		}
	}

	snap := s.currentEmergencyListLocked(tenant)
	return EmergencyDelta{
		Version:          te.ver,
		BaseVersion:      sinceVer,
		UpdatedAtMs:      nowMs,
		SnapshotRequired: true,
		Upserts:          []EmergencyEntry{},
		Deletes:          []string{},
		Snapshot:         &snap,
	}
}

// CurrentEmergencyList returns the active tenant emergency list pruned of expired entries.
func (s *Store) CurrentEmergencyList(tenant string) EmergencyList {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if tenant == "" {
		tenant = "default"
	}
	return s.currentEmergencyListLocked(tenant)
}

// ListAuditEventsForActor returns audit events for actor's tenant after RBAC validation.
func (s *Store) ListAuditEventsForActor(actor Actor) ([]AuditEvent, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.requireRoleLocked(actor, RoleViewer, RoleOperator, RoleSecurityAdmin, RoleApprover); err != nil {
		return nil, err
	}
	out := make([]AuditEvent, 0, len(s.auditLog))
	for _, ev := range s.auditLog {
		if ev.Tenant == actor.Tenant {
			out = append(out, ev)
		}
	}
	return out, nil
}

// ListVersionsForActor returns all published versions for actor's tenant after RBAC validation.
func (s *Store) ListVersionsForActor(actor Actor) ([]PublishedVersion, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.requireRoleLocked(actor, RoleViewer, RoleOperator, RoleSecurityAdmin, RoleApprover); err != nil {
		return nil, err
	}
	var out []PublishedVersion
	for v := uint64(1); v <= s.latestVersion; v++ {
		if pv, ok := s.versions[v]; ok && pv.Tenant == actor.Tenant {
			out = append(out, *pv)
		}
	}
	return out, nil
}

func (s *Store) ensureEmergencyLocked(tenant string) *tenantEmergency {
	te, ok := s.emergencyByTen[tenant]
	if !ok {
		te = &tenantEmergency{
			minHistoryVer: 1,
			entries:       make(map[string]EmergencyEntry),
		}
		s.emergencyByTen[tenant] = te
	}
	return te
}

func (s *Store) appendDeltaLocked(te *tenantEmergency, rec deltaRecord) {
	te.history = append(te.history, rec)
	if len(te.history) > maxEmergencyDeltaHistory {
		drop := len(te.history) - maxEmergencyDeltaHistory
		te.history = append([]deltaRecord(nil), te.history[drop:]...)
		te.minHistoryVer = te.history[0].version
	}
}

func (s *Store) signAndRecordVersionLocked(
	actor Actor,
	tenant, draftID string,
	rollbackFrom uint64,
	payload []byte,
	cells []string,
) (*PublishedVersion, error) {
	nextVer := s.latestVersion + 1
	env, err := bundle.SignEnvelope(nextVer, s.schemaVersion, s.minDataplane, payload, s.privSeedHex)
	if err != nil {
		return nil, err
	}
	s.latestVersion = nextVer
	pv := &PublishedVersion{
		Version:             nextVer,
		Tenant:              tenant,
		DraftID:             draftID,
		RollbackFromVersion: rollbackFrom,
		Envelope:            env,
		PublishedBy:         actor.ID,
		PublishedAt:         time.Now().UTC(),
	}
	s.versions[nextVer] = pv
	for _, cell := range cells {
		if cell == "" || cell == "global" {
			s.globalActiveVer[tenant] = nextVer
		} else {
			if s.cellActiveVer[tenant] == nil {
				s.cellActiveVer[tenant] = make(map[string]uint64)
			}
			s.cellActiveVer[tenant][cell] = nextVer
		}
	}
	cp := *pv
	return &cp, nil
}

func (s *Store) currentEmergencyListLocked(tenant string) EmergencyList {
	nowMs := time.Now().UnixMilli()
	te := s.emergencyByTen[tenant]
	if te == nil {
		return EmergencyList{
			Version:     0,
			UpdatedAtMs: uint64(nowMs),
			Entries:     []EmergencyEntry{},
		}
	}
	entries := make([]EmergencyEntry, 0, len(te.entries))
	for _, e := range te.entries {
		if e.ExpiresAtMs != nil && *e.ExpiresAtMs <= nowMs {
			continue
		}
		entries = append(entries, e)
	}
	return EmergencyList{
		Version:     te.ver,
		UpdatedAtMs: uint64(nowMs),
		Entries:     entries,
	}
}

func (s *Store) requireRoleLocked(actor Actor, allowed ...Role) error {
	if actor.ID == "" || actor.Tenant == "" || !s.tenants[actor.Tenant] {
		return ErrUnauthorized
	}
	for _, r := range allowed {
		if actor.Role == r {
			return nil
		}
	}
	return ErrUnauthorized
}

func (s *Store) appendAuditLocked(actor Actor, action, resource, outcome, detail string) {
	s.auditSeq++
	s.auditLog = append(s.auditLog, AuditEvent{
		Seq:       s.auditSeq,
		Timestamp: time.Now().UTC(),
		Tenant:    actor.Tenant,
		Actor:     actor.ID,
		Role:      actor.Role,
		Action:    action,
		Resource:  resource,
		Outcome:   outcome,
		Detail:    detail,
	})
}

func parsePrefixOrAddr(raw string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(raw); err == nil {
		return p.Masked(), nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}
