package group

// lx:begin urltest hooks: the lx side of the injection points of the upstream urltest.go
//
// The upstream file keeps the lx state as one embedded field per struct and a
// one-line call (or a three-line "if handled") at each injection point; the
// logic behind those calls lives here and in the files of the specs:
// SPEC 019/138 round_robin (urltest_pool_lx.go, urltest_balance_lx.go, urltest_rr_*_lx.go),
// SPEC 020 probe gating, 050 cancellation, SPEC 168 penalties and the second
// attempt (urltest_penalty_lx.go), the urgent switch (urltest_urgent_lx.go), SPEC 073 chain, SPEC 116 hold (urltest_hold_lx.go),
// SPEC 125 tick (urltest_tick_lx.go), SPEC 139 guarded selection (urltest_selected_lx.go).

import (
	"context"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/lxtrace"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// lxURLTest is the lx state of URLTest, embedded by value: a zero URLTest (tests)
// is a least_test group with no nil checks needed.
type lxURLTest struct {
	degradationDetection       bool      // xv: optional SPEC 126 for hold only
	balancer                   *balancer // SPEC 019 — nil outside the balancer mode
	hold                       bool      // SPEC 116 — the fastest node is held until it fails (tolerance: false)
	ordered                    bool      // SPEC 168 — failover: the first live member in the order of the list
	links                      []string
	tolerancePercent           uint8
	jitterWeight               uint8
	minHold                    time.Duration
	passiveGuard               *lxPassiveGuard
	priorityOutbounds          map[string]bool
	secondaryPriorityOutbounds map[string]bool
	// networkSignals counts the network change signals, those before the start of
	// the group too: the counts of all groups of the core agree (N1).
	networkSignals atomic.Uint64
}

// lxURLTestGroup is the lx state of URLTestGroup, embedded by value for the same reason.
type lxURLTestGroup struct {
	degradationDetection       bool // xv: optional SPEC 126 for hold only
	hold                       bool // fastest with tolerance:false; also used by policy test fixtures
	links                      []string
	tolerancePercent           uint8
	jitterWeight               uint8
	minHold                    time.Duration
	lastSwitchTCP              atomic.Int64
	lastSwitchUDP              atomic.Int64
	manualHold                 atomic.Pointer[lxManualHold]
	cycleRefreshRunning        atomic.Bool
	cycleVisited               map[string]bool // manual logical cycle, protected by updateAccess
	selectionWriter            sync.Mutex      // all writes; readers keep upstream atomic loads
	lastSwitchReasonYC         common.TypedValue[string]
	passiveGuard               *lxPassiveGuard
	priorityOutbounds          map[string]bool
	secondaryPriorityOutbounds map[string]bool
	cancel                     context.CancelFunc        // 050 — Close cancels an in-flight run
	lastSelected               common.TypedValue[string] // SPEC 019 — Now() in balanced modes
	balancer                   *balancer                 // SPEC 019 — round_robin pool; nil for least_test
	groupTag                   string                    // SPEC 020 — set by URLTest.Start (probe gating)
	policy                     modePolicy                // SPEC 168 — the mode of the group, set by URLTest.Start; nil is fastest
	lastTickRunEnd             atomic.Int64              // SPEC 125 — end of the last non-forced probe run, a monotonic rrClock reading
	complaints                 complaintLimits           // SPEC 168 — the last probe of a member by a complaint
	runs                       runGate                   // SPEC 168 — the run in flight and the last forced one
	reachability               adapter.ReachabilityReporter
	// SPEC 054 — penalty failover (least_test): tag → счётчик отказов «путь
	// мёртв»; сброс только доказательством жизни (успешный дайл / ответ на пробу).
	// forcedRetestRunning + lastForcedRetest — уровень-триггер аварийного
	// force-прогона с дельта-лимитом от КОНЦА прошлого прогона.
	penalties           ycPenaltyBook
	forcedRetestRunning atomic.Bool
	lastForcedRetest    common.TypedValue[time.Time]
	rechecks            recheckBook // SPEC 019, K2 - the series of the members that were not ready
}

// --- URLTest ---------------------------------------------------------------------

// initLx reads the mode of the group from the options (NewURLTest, SPEC 168):
// the balancer of SPEC 019, the hold of SPEC 116 (fastest with tolerance: false)
// and the ordered failover.
func (s *URLTest) initLx(logger log.ContextLogger, options option.URLTestOutboundOptions) error {
	mode, former, err := urltestMode(options.Mode)
	if err != nil {
		return err
	}
	if former {
		logger.Warn("urltest: mode ", options.Mode, " is the former name of ", mode, "; write mode: ", mode)
	}
	balancer, err := newBalancer(options)
	if err != nil {
		return err
	}
	if warnLegacyTolerance(balancer, options) {
		logger.Warn("urltest: tolerance is not used in balancer mode; use balancer.pool_tolerance")
	}
	if balancer == nil && options.Balancer != nil {
		return E.New("urltest: balancer is only valid with mode: balancer")
	}
	if mode == C.URLTestModeFailover && options.Tolerance != nil {
		logger.Warn("urltest: tolerance is not used in failover mode")
	}
	if mode == C.URLTestModeBalancer && options.Tolerance.Hold() {
		logger.Warn("urltest: tolerance: false is not used in balancer mode")
	}
	if options.DegradationDetection && (mode != C.URLTestModeFastest || !options.Tolerance.Hold()) {
		return E.New("urltest: degradation_detection requires fastest with tolerance: false")
	}
	if options.PassiveGuard && (balancer != nil || mode == C.URLTestModeFailover) {
		return E.New("urltest: passive_guard requires fastest mode")
	}
	if options.JitterWeight > 100 || options.JitterWeight != 0 && (mode != C.URLTestModeFastest || options.Tolerance.Hold()) {
		return E.New("urltest: jitter_weight must be 0..100 and requires fastest with numeric tolerance")
	}
	if options.TolerancePercent > 100 {
		return E.New("urltest: tolerance_percent must be 0..100")
	}
	if options.MinHold < 0 || time.Duration(options.MinHold) > 10*time.Minute {
		return E.New("urltest: min_hold must be between 0 and 10m")
	}
	if (mode != C.URLTestModeFastest || options.Tolerance.Hold()) && (options.TolerancePercent != 0 || options.MinHold != 0) {
		return E.New("urltest: adaptive threshold and min_hold apply only to fastest with numeric tolerance")
	}
	if len(options.URLs) > 3 {
		return E.New("urltest: urls supports at most 3 endpoints")
	}
	if len(options.URLs) > 0 && options.URL != "" {
		return E.New("urltest: specify either url or urls, not both")
	}
	for i, endpoint := range options.URLs {
		parsed, parseErr := url.Parse(endpoint)
		if parseErr != nil || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") || strings.TrimSpace(endpoint) != endpoint {
			return E.New("urltest: invalid URLTest endpoint: ", endpoint)
		}
		if slices.Contains(options.URLs[:i], endpoint) {
			return E.New("urltest: duplicate URLTest endpoint: ", endpoint)
		}
	}
	if (len(options.PriorityOutbounds) > 0 || len(options.SecondaryPriorityOutbounds) > 0) && (mode != C.URLTestModeFastest || options.Tolerance.Hold()) {
		return E.New("urltest: priority_outbounds is only valid with fastest and numeric tolerance")
	}
	primary := make(map[string]bool, len(options.PriorityOutbounds))
	for _, preferred := range options.PriorityOutbounds {
		if !slices.Contains(options.Outbounds, preferred) {
			return E.New("urltest: priority outbound not in outbounds: ", preferred)
		}
		if primary[preferred] {
			return E.New("urltest: duplicate priority outbound: ", preferred)
		}
		primary[preferred] = true
	}
	secondary := make(map[string]bool, len(options.SecondaryPriorityOutbounds))
	if len(options.SecondaryPriorityOutbounds) > 0 && len(primary) == 0 {
		return E.New("urltest: secondary_priority_outbounds requires priority_outbounds")
	}
	for _, member := range options.SecondaryPriorityOutbounds {
		if !slices.Contains(options.Outbounds, member) || primary[member] || secondary[member] {
			return E.New("urltest: invalid or overlapping secondary priority outbound: ", member)
		}
		secondary[member] = true
	}
	s.balancer = balancer
	s.hold = mode == C.URLTestModeFastest && options.Tolerance.Hold()
	s.degradationDetection = options.DegradationDetection
	s.ordered = mode == C.URLTestModeFailover
	s.links = append([]string(nil), options.URLs...)
	s.tolerancePercent = options.TolerancePercent
	s.jitterWeight = options.JitterWeight
	s.minHold = time.Duration(options.MinHold)
	s.priorityOutbounds, s.secondaryPriorityOutbounds = primary, secondary
	if options.PassiveGuard {
		s.passiveGuard = newLXPassiveGuard()
	}
	return nil
}

// startLx wires the lx state of a group being started (URLTest.Start, the only
// caller of NewURLTestGroup).
func (s *URLTest) startLx(group *URLTestGroup) {
	// 050 — own the group's context so Close can cancel a run that is already in
	// flight. Without it a test blocked on a half-alive node kept its goroutine
	// and the whole outbound slice alive across box shutdown, piling up one
	// generation of zombies per restart.
	group.ctx, group.cancel = context.WithCancel(group.ctx)
	group.reachability = service.FromContext[adapter.ReachabilityReporter](group.ctx) // SPEC 020 — probe gating
	group.balancer = s.balancer                                                       // SPEC 019 — the health-check drives the pool through it
	group.groupTag = s.Tag()                                                          // SPEC 020 — probe gating needs the group's own tag
	group.hold = s.hold
	group.degradationDetection = s.degradationDetection
	group.links = append([]string(nil), s.links...)
	group.tolerancePercent, group.minHold = s.tolerancePercent, s.minHold
	group.jitterWeight = s.jitterWeight
	group.passiveGuard = s.passiveGuard
	group.priorityOutbounds, group.secondaryPriorityOutbounds = s.priorityOutbounds, s.secondaryPriorityOutbounds
	group.policy = s.newModePolicy(group)        // SPEC 168 — the mode of the group
	group.runs.signals = s.networkSignals.Load() // SPEC 168, N1 — the signals before the start
	s.rrStart(group)                             // SPEC 019, SPEC 138 — the pool and its self-heal
	s.warnOrderedUDP(group)                      // SPEC 168 — a failover member that cannot open UDP
}

// selectedNowLx is the node Selected reports before the upstream Select fallback:
// in round_robin the last pick (SPEC 019 — no single selected node), otherwise
// the cached selection read under its guard (SPEC 139).
func (s *URLTest) selectedNowLx(network string) adapter.Outbound {
	return s.pol().selectedNow(network)
}

// pickLx is the pick of a dial or a listen: round_robin picks per connection and
// hands the dial its key (SPEC 019, SPEC 138); least_test and failover take the
// penalty-aware pick (SPEC 054: the emergency mode bypasses the cached selection,
// the normal one is upstream's cache, else Select), traced as the group stage
// (SPEC 139). network is passed as the caller got it.
func (s *URLTest) pickLx(ctx context.Context, network string, destination M.Socksaddr) (adapter.Outbound, rrPick) {
	return s.pol().pick(ctx, network, destination)
}

// dialStartLx resolves the pick through the chain hook (SPEC 165: the
// carrier record and a picked direct under a chain hop) and
// returns the context of the open: a round_robin open in flight is tracked and the
// dead verdict cancels it (SPEC 138). Only the open gets that context.
//
// SPEC 168, U2 — a UDP open through a member that does not declare UDP is refused
// here, before the node is asked: nothing is probed and nothing is erased. A
// routed flow does not get this far — the router checks the network of the node
// the group points at and refuses with its own error.
func (s *URLTest) dialStartLx(ctx context.Context, network string, outbound adapter.Outbound, picked *rrPick) (adapter.Outbound, context.Context, error) {
	if N.NetworkName(network) == N.NetworkUDP && !supportsNetwork(outbound, N.NetworkUDP) {
		s.logger.InfoContext(ctx, "urltest: ", outbound.Tag(), " does not support UDP")
		return nil, nil, E.New("UDP is not supported by outbound: ", outbound.Tag())
	}
	leafCtx, leaf, err := adapter.ResolveChainLeaf(ctx, outbound)
	if err != nil {
		return nil, nil, err
	}
	return leaf, s.rrDialStart(leafCtx, leaf, picked), nil
}

// dialedLx takes a dial that opened: in least_test it is the proof of life of the
// node (SPEC 054, a probe excepted — SPEC 139); round_robin watches for the first
// byte (SPEC 138).
func (s *URLTest) dialedLx(ctx context.Context, network string, destination M.Socksaddr, outbound adapter.Outbound, conn net.Conn, picked rrPick) net.Conn {
	conn = s.pol().dialed(ctx, network, outbound, conn, picked)
	if s.passiveGuard != nil && N.NetworkName(network) == N.NetworkTCP && !lxtrace.IsProbe(ctx) {
		conn = s.group.guardedConn(RealTag(outbound, N.NetworkTCP), destination.String(), conn)
	}
	return s.rrWatchConn(ctx, network, outbound, conn, picked)
}

// dialFailedLx takes a dial that failed, after the history step
// (deleteHistoryOnDialError); ok returns the connection of a second attempt.
//
// least_test (SPEC 054): «путь мёртв» → штраф + один fallback-дайл; успех переносит
// выбор группы на fallback (без Interrupt).
//
// round_robin (SPEC 019 v2 / SPEC 138): a dial error by itself does not touch the
// pool or the history: the cause is unknown (dead node vs. dead destination vs.
// local network drop). It is retried once through the next live slot and starts a
// background check of the node; only the check's verdict and the health-check
// change history and pool membership.
func (s *URLTest) dialFailedLx(ctx context.Context, network string, destination M.Socksaddr, outbound adapter.Outbound, err error, picked rrPick) (net.Conn, bool) {
	return s.pol().dialFailed(ctx, network, destination, outbound, err, picked)
}

// listenFailedLx takes a UDP open that failed: round_robin retries it once through
// the next live slot that takes UDP and starts a background check of the node
// (SPEC 138 §3.8); least_test has nothing more to do (penalties count TCP only).
func (s *URLTest) listenFailedLx(ctx context.Context, destination M.Socksaddr, outbound adapter.Outbound, err error, picked rrPick) (net.PacketConn, bool) {
	return s.pol().listenFailed(ctx, destination, outbound, err, picked)
}

// --- URLTestGroup ----------------------------------------------------------------

// closeLx runs under g.access at Close: the group's context is cancelled before
// the ticker early-return (050): a run started by PostStart can be in flight with
// no ticker armed, and that is exactly the run that used to survive shutdown. A
// dial racing Close cannot restart the ticker: upstream's closed flag, read by
// Touch under the lock, covers it since 37fffa325.
func (g *URLTestGroup) closeLx() {
	if g.cancel != nil {
		g.cancel()
	}
}

// probeGatedLx (SPEC 020): while the group itself is unreachable from the active
// routing tree (a selector switched away), probing would only wake idle-suspended
// members for nothing: the tick skips the cycle. idle_timeout still retires the
// ticker, and the next Touch (traffic returned) or the group becoming reachable
// again resumes probing.
func (g *URLTestGroup) probeGatedLx() bool {
	return g.reachability != nil && g.groupTag != "" && !g.reachability.OutboundReachable(g.groupTag)
}

// urlTestLx is the lx run of urlTest where it differs from upstream; handled is
// false for the upstream full run (testNodes + afterTestLx).
//
// A manual test (force) always tests everything (upstream force semantics since
// e4a4e8c79); for round_robin that also rebuilds the pool from the fresh results.
// The scheduled run:
//   - SPEC 125 — a quiet pause after a long tick run;
//   - SPEC 019 v2 — round_robin uses a lazy, pool-bounded health-check that tests no
//     more nodes than needed;
//   - SPEC 116 — the hold probes only the held nodes; a failure escalates to a full run;
//   - SPEC 168 — failover probes the selected member and those above it.
func (g *URLTestGroup) urlTestLx(ctx context.Context, force bool) (map[string]uint16, bool) {
	if force {
		return g.pol().forcedRun(ctx)
	}
	if g.tickTooSoon() {
		return make(map[string]uint16), true
	}
	return g.pol().scheduledRun(ctx)
}

// afterTestLx follows the full run of urlTest: round_robin rebuilds the pool from
// the fresh results when a probe of the run answered; the other modes update the selection, a forced run
// re-selecting in failover (SPEC 116).
func (g *URLTestGroup) afterTestLx(force bool) {
	g.pol().afterFullRun(force)
}

// testNodes runs the URL test over the given outbounds (skipping fresh history unless
// force), stores/deletes history when the batch ends, and returns tag->delay for the live ones: upstream's
// nested-group-aware batch with the probe hook (SPEC 054: an answer is proof of life
// and resets the node's penalties; SPEC 019: a node that answers fills a dead slot
// during the run). Shared by least_test and the round_robin pool paths. A round_robin
// batch with no answer erases no history, except in the manual test (SPEC 019,
// urltest_rr_run_lx.go).
func (g *URLTestGroup) testNodes(ctx context.Context, outbounds []adapter.Outbound, force bool) map[string]uint16 {
	if g.passiveGuard != nil && !force {
		eligible := make([]adapter.Outbound, 0, len(outbounds))
		for _, node := range outbounds {
			// A quarantined leaf must not suppress probing the entire nested
			// failover candidate: the child can still discover a healthy reserve.
			nested, isNested := node.(*URLTest)
			logicalChild := len(g.priorityOutbounds) > 0 && isNested && nested.group != nil && nested.group.hold
			if logicalChild || g.guardAllows(RealTag(node, N.NetworkTCP)) {
				eligible = append(eligible, node)
			}
		}
		outbounds = eligible
	}
	if len(g.priorityOutbounds) > 0 {
		ctx = withSmartChildProbeLx(ctx)
	}
	// B105: scope early-switch evidence to this batch, not a nested run.
	urgent := g.newYCUrgentBatch(outbounds)
	ctx = withYCUrgentBatch(ctx, urgent)
	batch := g.rrBatchBegin(ctx, outbounds)
	defer g.rrBatchEnd(batch)
	ctx = withProbeAlive(ctx, g.probeHook(batch))
	ctx = withProbeFailed(ctx, g.probeFailedHook(batch))
	ctx = withRecheckGroupLx(ctx, g) // SPEC 019, K1 - a refused probe reaches the series of its member
	if !force {                      // SPEC 125 - freshness from the previous tick run, not a fixed interval
		return g.testNodesTick(ctx, outbounds)
	}
	return urlTestOutboundsLinksLx(ctx, g.outbound, g.history, g.logger, outbounds, g.probeLinks(), g.interval, force)
}

// --- the probe hook of the batch -------------------------------------------------

type probeAliveKey struct{}

// withProbeAlive attaches the hook the URL test batch calls for every leaf that
// answered its probe, as soon as it answers; the batch writes the history only
// when it ends (upstream 37fffa325). It rides the context so the
// upstream URLTestOutbounds keeps its signature; a nested URLTest group's own run
// attaches its own hook.
func withProbeAlive(ctx context.Context, onAlive func(tag string)) context.Context {
	return context.WithValue(ctx, probeAliveKey{}, onAlive)
}

// probeAliveLx calls the hook of ctx, if any (SPEC 054, SPEC 019).
func probeAliveLx(ctx context.Context, tag string) {
	if onAlive, _ := ctx.Value(probeAliveKey{}).(func(tag string)); onAlive != nil {
		onAlive(tag)
	}
}

// lx:end urltest hooks
