package option

import "github.com/sagernet/sing/common/json/badoption"

type SelectorOutboundOptions struct {
	Outbounds                 []string `json:"outbounds" reference:"outbound"`
	Default                   string   `json:"default,omitempty" reference:"outbound"`
	InterruptExistConnections bool     `json:"interrupt_exist_connections,omitempty"`
}

type URLTestOutboundOptions struct {
	Outbounds                 []string           `json:"outbounds" reference:"outbound"`
	URL                       string             `json:"url,omitempty"`
	URLs                      []string           `json:"urls,omitempty"`              // LX: any successful endpoint proves node health (max 3)
	TolerancePercent          uint8              `json:"tolerance_percent,omitempty"` // LX: 0=legacy absolute tolerance, 1..100=adaptive relative threshold
	JitterWeight              uint8              `json:"jitter_weight,omitempty"`     // xv: opt-in URLTest latency variation penalty, 0..100
	MinHold                   badoption.Duration `json:"min_hold,omitempty"`          // LX: least_test minimum hold for healthy nodes; outages bypass
	Interval                  badoption.Duration `json:"interval,omitempty"`
	Tolerance                 *URLTestTolerance  `json:"tolerance,omitempty"` // lx: SPEC 168 — a number of milliseconds or false (urltest_tolerance_lx.go)
	IdleTimeout               badoption.Duration `json:"idle_timeout,omitempty"`
	InterruptExistConnections bool               `json:"interrupt_exist_connections,omitempty"`
	// lx: SPEC 019 v2 — load-balancing.
	Mode     string                  `json:"mode,omitempty"` // fastest (default) | balancer | failover; least_test and round_robin are the former names
	Balancer *URLTestBalancerOptions `json:"balancer,omitempty"`
	// LX: Prefer the listed group tags whenever they have successful URL-test history.
	// This enables ordered base -> whitelist fallback with automatic recovery.
	// Valid only in least_test mode; tags must also be present in outbounds.
	PriorityOutbounds []string `json:"priority_outbounds,omitempty" reference:"outbound"`
	// Optional middle tier: used after all primary members fail, before other outbounds.
	SecondaryPriorityOutbounds []string `json:"secondary_priority_outbounds,omitempty" reference:"outbound"`
	// LX: opt-in passive stall diagnostics, short node quarantine and suspect dial pacing.
	// Disabled by default; only least_test/failover (not round_robin).
	PassiveGuard bool `json:"passive_guard,omitempty"`
	// xv: SPEC 126 opt-in; only fastest with tolerance:false.
	DegradationDetection bool `json:"degradation_detection,omitempty"`
}

// URLTestBalancerOptions configures round_robin: a fixed-size pool of live nodes, lazily
// health-checked, with optional per-flow stickiness. lx: SPEC 019 v2. Required only for
// round_robin (defaults {pool:3, pool_tolerance:0} apply when omitted); set with any other
// mode is an error.
type URLTestBalancerOptions struct {
	Pool          int    `json:"pool,omitempty"`           // rotation pool size; 0 or omitted = default 3, negative is an error
	PoolTolerance uint16 `json:"pool_tolerance,omitempty"` // ms; 0 = first-live-fill, > 0 = top-N-by-delay with eviction threshold
	// StickyHash elements: process, domain, base_domain, source_ip, dest_ip, dest_port, or a
	// chain of them through "|" that gives the first non-empty value. Omitted → default
	// ["process|source_ip","base_domain|process|dest_ip"]. To DISABLE stickiness use ["none"] — a bare [] is
	// NOT honoured because the config decoder (badjson.UnmarshallExcludedContext) re-marshals
	// the struct and collapses an empty array to nil, indistinguishable from "omitted".
	StickyHash []string `json:"sticky_hash,omitempty"`
}
