package rollout

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"hxwaf/control-plane/internal/cp"
)

var (
	ErrRolloutActive   = errors.New("a rollout is already in progress")
	ErrNoActiveRollout = errors.New("no active rollout")
	ErrInvalidRollout  = errors.New("invalid rollout configuration")
)

// RolloutState represents the lifecycle of a cell-based wave rollout.
type RolloutState string

const (
	StateIdle       RolloutState = "idle"
	StateInProgress RolloutState = "in_progress"
	StateCompleted  RolloutState = "completed"
	StateRolledBack RolloutState = "rolled_back"
)

// ACAThresholds defines Automatic Canary Analysis guardrails.
type ACAThresholds struct {
	MaxError5xxRate   float64 `json:"max_error_5xx_rate"`
	MaxP99LatencyMs   float64 `json:"max_p99_latency_ms"`
	MaxBlockRateDelta float64 `json:"max_block_rate_delta"`
}

// CellMetrics is a telemetry snapshot for a single cell during ACA evaluation.
type CellMetrics struct {
	Cell           string  `json:"cell"`
	Error5xxRate   float64 `json:"error_5xx_rate"`
	P99LatencyMs   float64 `json:"p99_latency_ms"`
	BlockRateDelta float64 `json:"block_rate_delta"`
}

// Rollout tracks an active or completed wave deployment across cells.
type Rollout struct {
	ID              string        `json:"id"`
	Tenant          string        `json:"tenant"`
	BaselineVersion uint64        `json:"baseline_version"`
	TargetVersion   uint64        `json:"target_version"`
	RollbackVersion uint64        `json:"rollback_version,omitempty"`
	Waves           [][]string    `json:"waves"`
	CurrentWave     int           `json:"current_wave"`
	Thresholds      ACAThresholds `json:"thresholds"`
	State           RolloutState  `json:"state"`
	FailureReason   string        `json:"failure_reason,omitempty"`
	UpdatedAt       time.Time     `json:"updated_at"`
}

// Controller orchestrates wave rollouts and ACA auto-rollback on top of cp.Store.
type Controller struct {
	mu      sync.RWMutex
	store   *cp.Store
	seq     uint64
	current *Rollout
}

// NewController creates a Rollout Controller backed by the given policy store.
func NewController(store *cp.Store) *Controller {
	return &Controller{store: store}
}

// StartRollout initiates a wave rollout from baselineVersion to targetVersion.
func (c *Controller) StartRollout(
	actor cp.Actor,
	baselineVersion, targetVersion uint64,
	waves [][]string,
	thresholds ACAThresholds,
) (*Rollout, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if actor.Role != cp.RoleOperator && actor.Role != cp.RoleSecurityAdmin && actor.Role != cp.RoleApprover {
		return nil, cp.ErrUnauthorized
	}
	if c.current != nil && c.current.State == StateInProgress {
		return nil, ErrRolloutActive
	}
	if len(waves) == 0 || len(waves[0]) == 0 || baselineVersion == 0 || targetVersion == 0 {
		return nil, ErrInvalidRollout
	}
	if !c.store.HasVersionForTenant(actor.Tenant, baselineVersion) ||
		!c.store.HasVersionForTenant(actor.Tenant, targetVersion) {
		return nil, cp.ErrNotFound
	}

	for _, cell := range waves[0] {
		if err := c.store.SetCellVersion(actor.Tenant, cell, targetVersion); err != nil {
			return nil, err
		}
	}

	c.seq++
	r := &Rollout{
		ID:              fmt.Sprintf("rollout-%d", c.seq),
		Tenant:          actor.Tenant,
		BaselineVersion: baselineVersion,
		TargetVersion:   targetVersion,
		Waves:           waves,
		CurrentWave:     0,
		Thresholds:      thresholds,
		State:           StateInProgress,
		UpdatedAt:       time.Now().UTC(),
	}
	c.current = r
	cpR := *r
	return &cpR, nil
}

// EvaluateACA checks current-wave cell metrics against ACA thresholds.
// On pass, it promotes to the next wave (or completes); on breach, it auto-rolls back
// all promoted cells in a single atomic monotonic version.
func (c *Controller) EvaluateACA(actor cp.Actor, metrics []CellMetrics) (*Rollout, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if actor.Role != cp.RoleOperator && actor.Role != cp.RoleSecurityAdmin && actor.Role != cp.RoleApprover {
		return nil, cp.ErrUnauthorized
	}
	if c.current == nil || c.current.State != StateInProgress {
		return nil, ErrNoActiveRollout
	}
	if actor.Tenant != c.current.Tenant {
		return nil, cp.ErrUnauthorized
	}

	byCell := make(map[string]CellMetrics, len(metrics))
	for _, m := range metrics {
		byCell[m.Cell] = m
	}

	waveCells := c.current.Waves[c.current.CurrentWave]
	for _, cell := range waveCells {
		m, ok := byCell[cell]
		if !ok {
			return nil, fmt.Errorf("%w: missing metrics for cell %s", ErrInvalidRollout, cell)
		}
		if reason := checkBreach(m, c.current.Thresholds); reason != "" {
			seen := make(map[string]bool)
			var allCells []string
			for w := 0; w <= c.current.CurrentWave; w++ {
				for _, wc := range c.current.Waves[w] {
					if !seen[wc] {
						seen[wc] = true
						allCells = append(allCells, wc)
					}
				}
			}
			pv, err := c.store.RollbackCellsToVersion(actor, c.current.BaselineVersion, allCells)
			if err != nil {
				return nil, err
			}
			c.current.State = StateRolledBack
			c.current.RollbackVersion = pv.Version
			c.current.FailureReason = reason
			c.current.UpdatedAt = time.Now().UTC()
			cpR := *c.current
			return &cpR, nil
		}
	}

	if c.current.CurrentWave+1 < len(c.current.Waves) {
		c.current.CurrentWave++
		for _, cell := range c.current.Waves[c.current.CurrentWave] {
			if err := c.store.SetCellVersion(c.current.Tenant, cell, c.current.TargetVersion); err != nil {
				return nil, err
			}
		}
	} else {
		if err := c.store.SetCellVersion(c.current.Tenant, "global", c.current.TargetVersion); err != nil {
			return nil, err
		}
		c.current.State = StateCompleted
	}
	c.current.UpdatedAt = time.Now().UTC()
	cpR := *c.current
	return &cpR, nil
}

// CurrentForActor returns the latest rollout snapshot for the actor's tenant after RBAC check.
func (c *Controller) CurrentForActor(actor cp.Actor) (*Rollout, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if actor.ID == "" || actor.Tenant == "" ||
		(actor.Role != cp.RoleViewer && actor.Role != cp.RoleOperator &&
			actor.Role != cp.RoleSecurityAdmin && actor.Role != cp.RoleApprover) {
		return nil, cp.ErrUnauthorized
	}
	if c.current == nil || c.current.Tenant != actor.Tenant {
		return nil, nil
	}
	cpR := *c.current
	return &cpR, nil
}

func checkBreach(m CellMetrics, t ACAThresholds) string {
	if t.MaxError5xxRate > 0 && m.Error5xxRate > t.MaxError5xxRate {
		return fmt.Sprintf("cell %s 5xx_rate=%.4f > %.4f", m.Cell, m.Error5xxRate, t.MaxError5xxRate)
	}
	if t.MaxP99LatencyMs > 0 && m.P99LatencyMs > t.MaxP99LatencyMs {
		return fmt.Sprintf("cell %s p99_ms=%.2f > %.2f", m.Cell, m.P99LatencyMs, t.MaxP99LatencyMs)
	}
	if t.MaxBlockRateDelta > 0 && m.BlockRateDelta > t.MaxBlockRateDelta {
		return fmt.Sprintf("cell %s block_delta=%.4f > %.4f", m.Cell, m.BlockRateDelta, t.MaxBlockRateDelta)
	}
	return ""
}
