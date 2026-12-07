package counter

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"hxwaf/control-plane/internal/cp"
)

const (
	maxRulesPerTenant = 256
	maxBatchEvents    = 8192
	maxEventKeyLen    = 256
)

var (
	ErrInvalidRule  = errors.New("invalid counter rule")
	ErrInvalidBatch = errors.New("invalid counter report batch")
)

// CounterRule configures global asynchronous aggregation (Scheme C) over a sliding/fixed window.
type CounterRule struct {
	ID                string `json:"id"`
	Tenant            string `json:"tenant"`
	Dimension         string `json:"dimension"`
	WindowSeconds     uint64 `json:"window_seconds"`
	GlobalThreshold   uint64 `json:"global_threshold"`
	AutoBanTTLSeconds uint64 `json:"auto_ban_ttl_seconds"`
	Reason            string `json:"reason"`
}

// CountEvent is a single edge-node counter increment reported asynchronously.
type CountEvent struct {
	Dimension string `json:"dimension"`
	Key       string `json:"key"`
	Count     uint64 `json:"count"`
}

// ReportResult summarizes the outcome of a batch counter ingestion.
type ReportResult struct {
	Accepted         int      `json:"accepted"`
	TriggeredBans    []string `json:"triggered_bans"`
	NeverDropSkipped int      `json:"never_drop_skipped"`
}

type bucketKey struct {
	tenant string
	ruleID string
	key    string
}

type bucketState struct {
	count       uint64
	windowStart time.Time
	windowEnd   time.Time
	lastSeen    time.Time
}

// Aggregator implements v0.5 Global Semantic Scheme C: nodes report bounded async counts,
// and keys crossing GlobalThreshold are automatically pushed as TTL bans into cp.Store.
type Aggregator struct {
	mu      sync.Mutex
	store   *cp.Store
	maxKeys int
	rules   map[string]map[string]CounterRule
	buckets map[bucketKey]*bucketState
}

// NewAggregator initializes a bounded centralized async counter aggregator.
func NewAggregator(store *cp.Store, maxKeys int) *Aggregator {
	if maxKeys < 64 {
		maxKeys = 64
	}
	return &Aggregator{
		store:   store,
		maxKeys: maxKeys,
		rules:   make(map[string]map[string]CounterRule),
		buckets: make(map[bucketKey]*bucketState),
	}
}

// AddRule registers or updates a global aggregation rule for actor's tenant.
func (a *Aggregator) AddRule(actor cp.Actor, rule CounterRule) (CounterRule, error) {
	if actor.ID == "" || actor.Tenant == "" || actor.Role != cp.RoleSecurityAdmin {
		return CounterRule{}, cp.ErrUnauthorized
	}
	rule.ID = strings.TrimSpace(rule.ID)
	rule.Dimension = strings.ToLower(strings.TrimSpace(rule.Dimension))
	rule.Reason = strings.TrimSpace(rule.Reason)
	if rule.ID == "" || len(rule.ID) > 128 ||
		rule.Dimension != "client_ip" ||
		rule.WindowSeconds == 0 || rule.WindowSeconds > 3600 ||
		rule.GlobalThreshold == 0 ||
		rule.AutoBanTTLSeconds == 0 || rule.AutoBanTTLSeconds > 86400 ||
		len(rule.Reason) > 256 {
		return CounterRule{}, ErrInvalidRule
	}
	rule.Tenant = actor.Tenant
	if rule.Reason == "" {
		rule.Reason = fmt.Sprintf("global-counter:%s", rule.ID)
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.rules[actor.Tenant] == nil {
		a.rules[actor.Tenant] = make(map[string]CounterRule)
	}
	if _, exists := a.rules[actor.Tenant][rule.ID]; !exists && len(a.rules[actor.Tenant]) >= maxRulesPerTenant {
		return CounterRule{}, ErrInvalidRule
	}
	a.rules[actor.Tenant][rule.ID] = rule
	return rule, nil
}

// ListRulesForActor returns counter rules scoped to actor's tenant.
func (a *Aggregator) ListRulesForActor(actor cp.Actor) ([]CounterRule, error) {
	if actor.ID == "" || actor.Tenant == "" ||
		(actor.Role != cp.RoleViewer && actor.Role != cp.RoleOperator &&
			actor.Role != cp.RoleSecurityAdmin && actor.Role != cp.RoleApprover) {
		return nil, cp.ErrUnauthorized
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	tenantRules := a.rules[actor.Tenant]
	out := make([]CounterRule, 0, len(tenantRules))
	for _, r := range tenantRules {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// TrackedKeys returns the number of active bounded window buckets currently in memory.
func (a *Aggregator) TrackedKeys() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.buckets)
}

// IngestBatch aggregates edge node counts and emits dynamic emergency bans when thresholds breach.
func (a *Aggregator) IngestBatch(actor cp.Actor, nodeID string, events []CountEvent) (ReportResult, error) {
	if actor.ID == "" || actor.Tenant == "" ||
		(actor.Role != cp.RoleOperator && actor.Role != cp.RoleSecurityAdmin) {
		return ReportResult{}, cp.ErrUnauthorized
	}
	if strings.TrimSpace(nodeID) == "" {
		return ReportResult{}, fmt.Errorf("%w: node_id required", ErrInvalidBatch)
	}
	if len(events) > maxBatchEvents {
		return ReportResult{}, fmt.Errorf("%w: batch size exceeds %d", ErrInvalidBatch, maxBatchEvents)
	}

	type pendingBan struct {
		rule CounterRule
		key  string
	}

	now := time.Now().UTC()
	var res ReportResult
	var bans []pendingBan

	a.mu.Lock()
	tenantRules := a.rules[actor.Tenant]
	for _, ev := range events {
		key := strings.TrimSpace(ev.Key)
		if key == "" || len(key) > maxEventKeyLen || len(ev.Dimension) > 64 || ev.Count == 0 {
			continue
		}
		res.Accepted++
		for _, rule := range tenantRules {
			if !strings.EqualFold(rule.Dimension, ev.Dimension) {
				continue
			}
			bk := bucketKey{tenant: actor.Tenant, ruleID: rule.ID, key: key}
			winDur := time.Duration(rule.WindowSeconds) * time.Second
			st, exists := a.buckets[bk]
			if !exists {
				if len(a.buckets) >= a.maxKeys {
					a.evictOneLocked(now)
				}
				st = &bucketState{windowStart: now, windowEnd: now.Add(winDur), lastSeen: now}
				a.buckets[bk] = st
			} else if !now.Before(st.windowEnd) {
				st.count = 0
				st.windowStart = now
				st.windowEnd = now.Add(winDur)
			}
			st.lastSeen = now
			if ev.Count > math.MaxUint64-st.count {
				st.count = math.MaxUint64
			} else {
				st.count += ev.Count
			}
			if st.count >= rule.GlobalThreshold {
				st.count = 0
				st.windowStart = now
				st.windowEnd = now.Add(winDur)
				bans = append(bans, pendingBan{rule: rule, key: key})
			}
		}
	}
	a.mu.Unlock()

	systemActor := cp.Actor{
		ID:     fmt.Sprintf("counter-aggregator:%s", nodeID),
		Tenant: actor.Tenant,
		Role:   cp.RoleSecurityAdmin,
	}
	for _, pb := range bans {
		if strings.EqualFold(pb.rule.Dimension, "client_ip") {
			_, err := a.store.AddEmergencyBan(systemActor, pb.key, pb.rule.AutoBanTTLSeconds, pb.rule.Reason)
			if errors.Is(err, cp.ErrNeverDropProtected) {
				res.NeverDropSkipped++
				continue
			}
			if err == nil {
				res.TriggeredBans = append(res.TriggeredBans, pb.key)
			}
		}
	}

	return res, nil
}

func (a *Aggregator) evictOneLocked(now time.Time) {
	var oldestKey bucketKey
	var oldestTime time.Time
	first := true
	for k, v := range a.buckets {
		if !now.Before(v.windowEnd) {
			delete(a.buckets, k)
			return
		}
		if first || v.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = v.lastSeen
			first = false
		}
	}
	if !first {
		delete(a.buckets, oldestKey)
	}
}
