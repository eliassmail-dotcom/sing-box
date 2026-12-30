package group

import (
	"context"
	"io"
	"maps"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/lxtrace"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/batch"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

func RegisterURLTest(registry *outbound.Registry) {
	outbound.Register[option.URLTestOutboundOptions](registry, C.TypeURLTest, NewURLTest)
}

var (
	_ adapter.OutboundGroup           = (*URLTest)(nil)
	_ adapter.InterfaceUpdateListener = (*URLTest)(nil)
	_ adapter.Referrer                = (*URLTest)(nil)
)

type URLTest struct {
	outbound.Adapter
	ctx                          context.Context
	outbound                     adapter.OutboundManager
	logger                       log.ContextLogger
	tags                         []string
	link                         string
	interval                     time.Duration
	tolerance                    uint16
	idleTimeout                  time.Duration
	group                        *URLTestGroup
	checkAccess                  sync.Mutex
	interruptExternalConnections bool
	lxURLTest                    // lx: SPEC 019, SPEC 116 — round_robin and failover state (urltest_hooks_lx.go)
}

func NewURLTest(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.URLTestOutboundOptions) (adapter.Outbound, error) {
	outbound := &URLTest{
		Adapter:                      outbound.NewAdapter(C.TypeURLTest, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.Outbounds),
		ctx:                          ctx,
		outbound:                     service.FromContext[adapter.OutboundManager](ctx),
		logger:                       logger,
		tags:                         options.Outbounds,
		link:                         options.URL,
		interval:                     time.Duration(options.Interval),
		tolerance:                    options.Tolerance.Milliseconds(), // lx: SPEC 168 — a number or false
		idleTimeout:                  time.Duration(options.IdleTimeout),
		interruptExternalConnections: options.InterruptExistConnections,
	}
	if err := outbound.initLx(logger, options); err != nil { // lx: SPEC 019, SPEC 116 — the mode of the group
		return nil, err
	}
	if len(outbound.tags) == 0 {
		return nil, E.New("missing tags")
	}
	tagSet := make(map[string]struct{}, len(outbound.tags))
	for _, tag := range outbound.tags {
		_, loaded := tagSet[tag]
		if loaded {
			return nil, E.New("duplicate tag: ", tag)
		}
		tagSet[tag] = struct{}{}
	}
	return outbound, nil
}

func (s *URLTest) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateStart:
		outbounds := make([]adapter.Outbound, 0, len(s.tags))
		for i, tag := range s.tags {
			detour, loaded := s.outbound.Outbound(tag)
			if !loaded {
				return E.New("outbound ", i, " not found: ", tag)
			}
			outbounds = append(outbounds, detour)
		}
		group, err := NewURLTestGroup(s.ctx, s.outbound, s.logger, outbounds, s.link, s.interval, s.tolerance, s.idleTimeout, s.interruptExternalConnections)
		if err != nil {
			return err
		}
		s.startLx(group) // lx: SPEC 019, SPEC 020, 050, SPEC 116, SPEC 138 — the lx state of the group
		s.group = group
	case adapter.StartStateStarted:
		s.group.PostStart()
		scope.Add(s.group.Close)
	}
	return nil
}

func (s *URLTest) All() []string {
	return s.tags
}

func (s *URLTest) Selected(network string) adapter.Outbound {
	// A parent priority pool must observe the same failover variant that
	// a new dial would use, not a stale cached leaf with deleted history.
	if s.group != nil && s.group.hold {
		selected, _ := s.group.holdSelect(network, false)
		return selected
	}
	var outbound adapter.Outbound
	if network == N.NetworkUDP {
		outbound = s.selectedNowLx(network) // lx: SPEC 019 — the last pick in round_robin
	} else {
		outbound = s.selectedNowLx(network) // lx: SPEC 019 — the last pick in round_robin
	}
	if outbound == nil {
		outbound, _ = s.group.Select(network)
	}
	return outbound
}

func (s *URLTest) AttachConnection(closer io.Closer) func() {
	s.group.Touch()
	return s.group.interruptGroup.Add(closer, true)
}

func (s *URLTest) References() ([]string, []string) {
	group := s.group
	if group == nil {
		return nil, nil
	}
	var references []string
	selectedOutboundTCP := group.selectedOutboundTCP.Load()
	selectedOutboundUDP := group.selectedOutboundUDP.Load()
	if selectedOutboundTCP != nil {
		references = append(references, selectedOutboundTCP.Tag())
	}
	if selectedOutboundUDP != nil && selectedOutboundUDP != selectedOutboundTCP {
		references = append(references, selectedOutboundUDP.Tag())
	}
	references = append(references, s.poolReferences()...) // lx: SPEC 109
	return references, nil
}

func (s *URLTest) URLTest(ctx context.Context) (map[string]uint16, error) {
	return s.group.URLTest(ctx)
}

func (s *URLTest) CheckOutbounds() {
	s.group.CheckOutbounds(withManualRunLx(s.ctx), true) // lx: SPEC 019 — the manual test (daemon RPC) erases history as upstream
}

func (s *URLTest) PerformUpdateCheck() {
	if !s.group.pol().singleSelection() { // lx: SPEC 019 — round_robin keeps no single selection (afterTestLx); the router calls this on every failed open
		return
	}
	if s.group.performUpdateCheck() {
		s.group.history.NotifyUpdated()
	}
}

// networkChangedLx is the part of a network change that does not depend on the
// run: the self-heal of the balancer freezes (SPEC 138), the penalties of the
// group are reset, also when the run is skipped (SPEC 168, N3), and the forced
// runs started before the signal answer no request any more (N1); the recheck
// series of the previous network are dropped (SPEC 019, K6).
func (s *URLTest) networkChangedLx() {
	s.rrNetworkChanged()
	signals := s.networkSignals.Add(1)
	if group := s.group; group != nil {
		group.penaltyResetAllYC()
		group.runs.noteSignals(signals)
		group.rechecks.clear(signals)
	}
}

func (s *URLTest) InterfaceUpdated(ctx context.Context) {
	s.networkChangedLx()
	group := s.group
	if group == nil {
		return
	}
	if group.pause.IsDevicePaused() || group.pause.IsNetworkPaused() {
		return
	}
	if group.probeGatedLx() { // lx: SPEC 168, N2 — a group out of the active routing tree skips the run of the network change, as it skips its ticks
		return
	}
	go func() {
		s.checkAccess.Lock()
		defer s.checkAccess.Unlock()
		if ctx.Err() != nil {
			return
		}
		s.rrNetworkRun() // lx: SPEC 138 — the check in flight yields to the run
		group.CheckOutbounds(ctx, true)
	}()
}

func (s *URLTest) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	s.group.Touch()
	var outbound adapter.Outbound
	var picked rrPick // lx: SPEC 138 — the round_robin pick: key, shift, start of the connection
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		outbound, picked = s.pickLx(ctx, network, destination) // lx: SPEC 019, SPEC 054, SPEC 139 — per-connection / penalty-aware pick
	case N.NetworkUDP:
		outbound, picked = s.pickLx(ctx, network, destination) // lx: SPEC 019, SPEC 054, SPEC 139 — per-connection / penalty-aware pick
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
	if outbound == nil {
		outbound, _ = s.group.Select(network)
	}
	if outbound == nil {
		return nil, E.New("missing supported outbound")
	}
	outbound, dialCtx, err := s.dialStartLx(ctx, network, outbound, &picked) // lx: SPEC 073 — the chain leaf; SPEC 138 — a round_robin dial in flight is tracked; SPEC 168 — a member that cannot open UDP
	if err != nil {
		return nil, err
	}
	var conn net.Conn
	if s.passiveGuard != nil && N.NetworkName(network) == N.NetworkTCP && !lxtrace.IsProbe(ctx) {
		conn, err = s.group.guardDial(dialCtx, RealTag(outbound, N.NetworkTCP), destination.String(), penaltySiteOnOpen(ctx, s.outbound, outbound), func() (net.Conn, error) {
			return outbound.DialContext(dialCtx, network, destination)
		})
	} else {
		conn, err = outbound.DialContext(dialCtx, network, destination)
	}
	if err == nil {
		conn = s.dialedLx(ctx, network, destination, outbound, conn, picked) // lx: SPEC 054 — proof of life; SPEC 138 — round_robin watches for the first byte
		return s.group.interruptGroup.NewConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil
	}
	s.logger.ErrorContext(ctx, err)
	if !E.IsClosedOrCanceled(err) {
		if s.group.deleteHistoryOnDialError(ctx, N.NetworkName(network), RealTag(outbound, N.NetworkName(network))) && !s.group.pathDead(outbound, err) { // lx: SPEC 019, SPEC 139 — round_robin and a probe keep the history; SPEC 054 — a dead path moves the selection itself, without Interrupt
			s.PerformUpdateCheck()
		}
	}
	if retryConn, ok := s.dialFailedLx(ctx, network, destination, outbound, err, picked); ok { // lx: SPEC 054, SPEC 138 — one second attempt
		return s.group.interruptGroup.NewConn(retryConn, interrupt.IsExternalConnectionFromContext(ctx)), nil
	}
	return nil, err
}

func (s *URLTest) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	s.group.Touch()
	outbound, picked := s.pickLx(ctx, N.NetworkUDP, destination) // lx: SPEC 019, SPEC 054, SPEC 138, SPEC 139 — per-connection / penalty-aware pick
	if outbound == nil {
		outbound, _ = s.group.Select(N.NetworkUDP)
	}
	if outbound == nil {
		return nil, E.New("missing supported outbound")
	}
	outbound, dialCtx, err := s.dialStartLx(ctx, N.NetworkUDP, outbound, &picked) // lx: SPEC 073 — the chain leaf; SPEC 138 — a round_robin open in flight is tracked; SPEC 168 — a member that cannot open UDP
	if err != nil {
		return nil, err
	}
	conn, err := outbound.ListenPacket(dialCtx, destination) // lx: SPEC 138 — dialCtx
	if err == nil {
		conn = s.rrWatchPacket(ctx, outbound, conn, picked) // lx: SPEC 138 — round_robin watches for the first packet
		return s.group.interruptGroup.NewPacketConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil
	}
	s.logger.ErrorContext(ctx, err)
	if !E.IsClosedOrCanceled(err) {
		if s.group.deleteHistoryOnDialError(ctx, N.NetworkUDP, RealTag(outbound, N.NetworkUDP)) { // lx: SPEC 019, SPEC 139 — round_robin and a probe keep the history; SPEC 168 — an error of a UDP open is a complaint
			s.PerformUpdateCheck()
		}
	}
	if retryConn, ok := s.listenFailedLx(ctx, destination, outbound, err, picked); ok { // lx: SPEC 138 — one second attempt
		return s.group.interruptGroup.NewPacketConn(retryConn, interrupt.IsExternalConnectionFromContext(ctx)), nil
	}
	return nil, err
}

type URLTestGroup struct {
	ctx                          context.Context
	outbound                     adapter.OutboundManager
	pause                        pause.Manager
	pauseCallback                *list.Element[pause.Callback]
	logger                       log.Logger
	outbounds                    []adapter.Outbound
	link                         string
	interval                     time.Duration
	tolerance                    uint16
	idleTimeout                  time.Duration
	history                      *urltest.HistoryStorage
	checking                     atomic.Bool
	selectedOutboundTCP          common.TypedValue[adapter.Outbound]
	selectedOutboundUDP          common.TypedValue[adapter.Outbound]
	interruptGroup               *interrupt.Group
	interruptExternalConnections bool
	access                       sync.Mutex
	updateAccess                 sync.Mutex
	ticker                       *time.Ticker
	close                        chan struct{}
	started                      atomic.Bool
	closed                       atomic.Bool
	lastActive                   common.TypedValue[time.Time]
	lxURLTestGroup               // lx: SPEC 019, SPEC 020, 050, SPEC 054, SPEC 116, SPEC 125, SPEC 126 — lx state (urltest_hooks_lx.go)
}

func NewURLTestGroup(ctx context.Context, outboundManager adapter.OutboundManager, logger log.Logger, outbounds []adapter.Outbound, link string, interval time.Duration, tolerance uint16, idleTimeout time.Duration, interruptExternalConnections bool) (*URLTestGroup, error) {
	if interval == 0 {
		interval = C.DefaultURLTestInterval
	}
	if tolerance == 0 {
		tolerance = 50
	}
	if idleTimeout == 0 {
		idleTimeout = C.DefaultURLTestIdleTimeout
	}
	if interval > idleTimeout {
		return nil, E.New("interval must be less or equal than idle_timeout")
	}
	history := service.PtrFromContext[urltest.HistoryStorage](ctx)
	if history == nil {
		return nil, E.New("missing URL test history storage")
	}
	return &URLTestGroup{
		ctx:                          ctx,
		outbound:                     outboundManager,
		logger:                       logger,
		outbounds:                    outbounds,
		link:                         link,
		interval:                     interval,
		tolerance:                    tolerance,
		idleTimeout:                  idleTimeout,
		history:                      history,
		close:                        make(chan struct{}),
		pause:                        service.FromContext[pause.Manager](ctx),
		interruptGroup:               interrupt.NewGroup(),
		interruptExternalConnections: interruptExternalConnections,
	}, nil
}

func (g *URLTestGroup) PostStart() {
	g.access.Lock()
	defer g.access.Unlock()
	g.started.Store(true)
	g.lastActive.Store(time.Now())
	g.seedPool() // lx: SPEC 019 — round_robin routes from the first connection, before the first health-check
	finish := urltest.BeginIPWarmupStartupProbe(g.ctx)
	go func() {
		defer finish()
		g.CheckOutbounds(g.ctx, false)
	}()
}

func (g *URLTestGroup) Touch() {
	if !g.started.Load() {
		return
	}
	g.access.Lock()
	defer g.access.Unlock()
	if g.closed.Load() {
		return
	}
	if g.ticker != nil {
		g.lastActive.Store(time.Now())
		return
	}
	ticker := time.NewTicker(g.interval)
	g.ticker = ticker
	g.pauseCallback = pause.RegisterTicker(g.pause, ticker, g.interval, nil)
	go g.loopCheck(ticker, g.close)
}

func (g *URLTestGroup) Close() error {
	g.access.Lock()
	defer g.access.Unlock()
	g.closeLx() // lx: 050 — cancel an in-flight run
	if g.closed.Swap(true) {
		return nil
	}
	if g.ticker != nil {
		g.ticker.Stop()
		g.ticker = nil
		g.pause.UnregisterCallback(g.pauseCallback)
		g.pauseCallback = nil
	}
	close(g.close)
	return nil
}

func (g *URLTestGroup) Select(network string) (adapter.Outbound, bool) {
	if len(g.priorityOutbounds) > 0 {
		return g.selectPriority(network)
	}
	var minDelay uint16
	var minOutbound adapter.Outbound
	selectedTCP, selectedUDP := g.selectedLx() // lx: SPEC 139
	switch network {
	case N.NetworkTCP:
		if selectedTCP != nil && g.guardAllows(RealTag(selectedTCP, network)) {
			if history := g.history.LoadURLTestHistory(RealTag(selectedTCP, N.NetworkTCP)); history != nil {
				minOutbound = selectedTCP
				minDelay = g.history.LatencyScoreYC(RealTag(selectedTCP, N.NetworkTCP), history, g.jitterWeight)
			}
		}
	case N.NetworkUDP:
		if selectedUDP != nil && g.guardAllows(RealTag(selectedUDP, network)) {
			if history := g.history.LoadURLTestHistory(RealTag(selectedUDP, N.NetworkUDP)); history != nil {
				minOutbound = selectedUDP
				minDelay = g.history.LatencyScoreYC(RealTag(selectedUDP, N.NetworkUDP), history, g.jitterWeight)
			}
		}
	}
	if minOutbound != nil && g.holdSelected(network, minOutbound) {
		return minOutbound, true
	}
	for _, detour := range g.outbounds {
		if !common.Contains(detour.Network(), network) || !g.guardAllows(RealTag(detour, network)) {
			continue
		}
		history := g.history.LoadURLTestHistory(RealTag(detour, network))
		if history == nil {
			continue
		}
		delay := g.history.LatencyScoreYC(RealTag(detour, network), history, g.jitterWeight)
		if minOutbound == nil || g.fasterEnough(minDelay, delay) {
			minDelay = delay
			minOutbound = detour
		}
	}
	if minOutbound == nil {
		for _, detour := range g.outbounds {
			if !common.Contains(detour.Network(), network) || !g.guardAllows(RealTag(detour, network)) {
				continue
			}
			return detour, false
		}
		return nil, false
	}
	return minOutbound, true
}

// priorityTier returns 0 for Base, 1 for Russia chains, 2 for White/other.
func (g *URLTestGroup) priorityTier(tag string) int {
	if g.priorityOutbounds[tag] {
		return 0
	}
	if g.secondaryPriorityOutbounds[tag] {
		return 1
	}
	return 2
}

// selectPriority implements an ordered URLTest. Availability and tier are
// evaluated first: a responsive preferred outbound always beats every fallback.
// Within the winning tier, recent dial penalties rank candidates before RTT;
// tolerance and hold then prevent unnecessary switches between equally healthy
// candidates. A penalty never promotes White while any Base candidate responds.
func (g *URLTestGroup) selectPriority(network string) (adapter.Outbound, bool) {
	tcp, udp := g.selectedLx()
	current := tcp
	if network == N.NetworkUDP {
		current = udp
	}
	penaltyAware := g.penaltyEmergency(network)
	choose := func(preferred int) (adapter.Outbound, bool) {
		var best adapter.Outbound
		var bestDelay uint16
		var bestPenalty int64
		for _, detour := range g.outbounds {
			if g.priorityTier(detour.Tag()) != preferred || !supportsNetwork(detour, network) {
				continue
			}
			realTag := RealTag(detour, network)
			if realTag == "" || !g.guardAllows(realTag) {
				continue
			}
			history := g.history.LoadURLTestHistory(realTag)
			if history == nil {
				continue
			}
			penalty := int64(0)
			if penaltyAware {
				penalty = g.penaltyOf(realTag)
			}
			delay := g.history.LatencyScoreYC(realTag, history, g.jitterWeight)
			if best == nil || penalty < bestPenalty ||
				(penalty == bestPenalty && g.fasterEnough(bestDelay, delay)) {
				best, bestDelay, bestPenalty = detour, delay, penalty
			}
		}
		if best == nil {
			return nil, false
		}
		// Hold only when the current node is at the best penalty level. A
		// penalized current node must not pin the group to a worse candidate.
		if current != nil && g.priorityTier(current.Tag()) == preferred &&
			supportsNetwork(current, network) && g.guardAllows(RealTag(current, network)) {
			realTag := RealTag(current, network)
			currentPenalty := int64(0)
			if penaltyAware {
				currentPenalty = g.penaltyOf(realTag)
			}
			if history := g.history.LoadURLTestHistory(realTag); history != nil &&
				currentPenalty == bestPenalty {
				if g.holdSelected(network, current) {
					return current, true
				}
				if best != current && !g.fasterEnough(g.history.LatencyScoreYC(realTag, history, g.jitterWeight), bestDelay) {
					return current, true
				}
			}
		}
		return best, true
	}
	for _, tier := range []int{0, 1, 2} {
		if best, ok := choose(tier); ok {
			return best, true
		}
	}
	// Cold start: retain the documented tier order until a probe supplies
	// health evidence; quarantine is still respected.
	for _, preferred := range []int{0, 1, 2} {
		for _, detour := range g.outbounds {
			if g.priorityTier(detour.Tag()) == preferred &&
				supportsNetwork(detour, network) && g.guardAllows(RealTag(detour, network)) {
				return detour, false
			}
		}
	}
	return nil, false
}

func (g *URLTestGroup) loopCheck(ticker *time.Ticker, closeChan <-chan struct{}) {
	if time.Since(g.lastActive.Load()) > g.interval {
		g.lastActive.Store(time.Now())
		g.CheckOutbounds(g.ctx, false)
	}
	for {
		select {
		case <-closeChan:
			return
		case <-ticker.C:
		}
		if time.Since(g.lastActive.Load()) > g.idleTimeout {
			g.access.Lock()
			if g.ticker == ticker {
				g.ticker.Stop()
				g.ticker = nil
				g.pause.UnregisterCallback(g.pauseCallback)
				g.pauseCallback = nil
			}
			g.access.Unlock()
			return
		}
		if g.probeGatedLx() { // lx: SPEC 020 — the group is out of the active routing tree
			continue
		}
		g.CheckOutbounds(g.ctx, false)
	}
}

func (g *URLTestGroup) CheckOutbounds(ctx context.Context, force bool) {
	_, _ = g.runLx(ctx, force) // lx: SPEC 168 — the runs of a group join (urltest_runs_lx.go)
}

func (g *URLTestGroup) URLTest(ctx context.Context) (map[string]uint16, error) {
	return g.runLx(withManualRunLx(ctx), true) // lx: SPEC 019 — the manual test erases history as upstream; SPEC 168 — the runs of a group join
}

func (g *URLTestGroup) urlTest(ctx context.Context, force bool) (map[string]uint16, error) {
	if g.checking.Swap(true) {
		return make(map[string]uint16), nil
	}
	defer g.checking.Store(false)
	if result, handled := g.urlTestLx(ctx, force); handled { // lx: SPEC 019, SPEC 116, SPEC 125 — the scheduled run of round_robin / failover, the tick pause
		return result, nil
	}
	result := g.testNodes(ctx, g.outbounds, force) // lx: SPEC 019, SPEC 054, SPEC 125 — the probe hook, the tick freshness
	g.afterTestLx(force)                           // lx: SPEC 019 — round_robin rebuilds the pool; SPEC 116 — a forced run re-selects in failover
	g.history.NotifyUpdated()
	g.access.Lock()
	if g.ticker != nil && !g.pause.IsPaused() {
		g.ticker.Reset(g.interval)
	}
	g.access.Unlock()
	return result, nil
}

type urlTestResult struct {
	delay uint16
	err   error
}

type urlTestBatch struct {
	ctx         context.Context
	outbound    adapter.OutboundManager
	history     *urltest.HistoryStorage
	logger      log.Logger
	batch       *batch.Batch[any]
	checked     map[string]bool
	groups      []adapter.OutboundGroup
	access      sync.Mutex
	result      map[string]uint16
	stored      map[string]*adapter.URLTestHistory
	deleted     []string
	firstProbes map[string]*ycFirstProbe
}

func URLTestOutbounds(ctx context.Context, outboundManager adapter.OutboundManager, history *urltest.HistoryStorage, logger log.Logger, outbounds []adapter.Outbound, link string, interval time.Duration, force bool) map[string]uint16 {
	result := urlTestOutbounds(ctx, outboundManager, history, logger, outbounds, link, interval, force)
	history.NotifyUpdated()
	return result
}

func urlTestOutbounds(ctx context.Context, outboundManager adapter.OutboundManager, history *urltest.HistoryStorage, logger log.Logger, outbounds []adapter.Outbound, link string, interval time.Duration, force bool) map[string]uint16 {
	return urlTestOutboundsBatchLx(ctx, outboundManager, history, logger, outbounds, []string{link}, interval, force)
}

// Internal group probe entrypoint; nested URLTest groups retain their own settings.
func urlTestOutboundsLinksLx(ctx context.Context, outboundManager adapter.OutboundManager, history *urltest.HistoryStorage, logger log.Logger, outbounds []adapter.Outbound, links []string, interval time.Duration, force bool) map[string]uint16 {
	result := urlTestOutboundsBatchLx(ctx, outboundManager, history, logger, outbounds, links, interval, force)
	history.NotifyUpdated()
	return result
}

func urlTestOutboundsBatchLx(ctx context.Context, outboundManager adapter.OutboundManager, history *urltest.HistoryStorage, logger log.Logger, outbounds []adapter.Outbound, links []string, interval time.Duration, force bool) map[string]uint16 {
	finishPlan := urltest.PlanIPWarmupURLTests(ctx, outboundManager, outbounds)
	defer finishPlan()
	b, ctx := batch.New(ctx, batch.WithConcurrencyNum[any](10)) // lx: 050 — the probes run on the batch context, which descends from the caller's
	// lx: SPEC 019 — when each probe of the batch failed
	ctx = withFailedTimesLx(ctx)
	testBatch := &urlTestBatch{
		ctx:      ctx,
		outbound: outboundManager,
		history:  history,
		logger:   logger,
		batch:    b,
		checked:  make(map[string]bool),
		result:   make(map[string]uint16),
		stored:   make(map[string]*adapter.URLTestHistory),
	}
	if urgent := ycUrgentFrom(ctx); urgent != nil {
		first, rest := urgent.partition(outbounds)
		testBatch.firstProbes = make(map[string]*ycFirstProbe, len(first))
		for _, member := range first {
			testBatch.firstProbes[member.Tag()] = &ycFirstProbe{started: make(chan struct{})}
		}
		testBatch.test(first, links, interval, force)
		for _, member := range first {
			select {
			case <-testBatch.firstProbes[member.Tag()].started:
			case <-ctx.Done():
			}
		}
		testBatch.test(rest, links, interval, force)
	} else {
		testBatch.test(outbounds, links, interval, force)
	}
	b.Wait()
	updateHistoryLx(ctx, history, testBatch.stored, testBatch.deleted) // lx: SPEC 019 — upstream's UpdateURLTestHistory; a record made after the probe failed stays
	for _, outboundGroup := range testBatch.groups {
		groupHistory := history.LoadURLTestHistory(RealTag(outboundGroup, N.NetworkTCP))
		if groupHistory != nil {
			testBatch.result[outboundGroup.Tag()] = groupHistory.Delay
		}
	}
	return testBatch.result
}

func (b *urlTestBatch) test(outbounds []adapter.Outbound, links []string, interval time.Duration, force bool) {
	for _, detour := range outbounds {
		tag := detour.Tag()
		if b.checked[tag] {
			b.markYCProbeStarted(tag)
			continue
		}
		if b.testGroupMemberLx(detour, links, interval, force) { // lx: SPEC 168 — a member that is a group: one request through it, or the forced run of a urltest member; the two group cases below are not reached
			continue
		}
		switch nested := detour.(type) {
		case *URLTest:
			b.checked[tag] = true
			b.groups = append(b.groups, nested)
			b.launchYCProbe(tag, func() (any, error) {
				nestedResult, _ := nested.group.urlTest(b.ctx, force)
				b.access.Lock()
				maps.Copy(b.result, nestedResult)
				b.access.Unlock()
				return nil, nil
			})
		case adapter.OutboundGroup:
			b.checked[tag] = true
			b.groups = append(b.groups, nested)
			b.test(common.FilterNotNil(common.Map(nested.All(), func(it string) adapter.Outbound {
				member, _ := b.outbound.Outbound(it)
				return member
			})), links, interval, force)
		default:
			history := b.history.LoadURLTestHistory(tag)
			if !force && history != nil && time.Since(history.Time) < interval {
				b.markYCProbeStarted(tag)
				continue
			}
			b.checked[tag] = true
			b.launchYCProbe(tag, func() (any, error) {
				testCtx, cancel := context.WithTimeout(b.ctx, C.TCPTimeout)
				defer cancel()
				testChan := make(chan urlTestResult, 1)
				go func() {
					delay, testErr := probeAnyURL(testCtx, links, detour)
					testChan <- urlTestResult{delay, testErr}
				}()
				var testResult urlTestResult
				select {
				case testResult = <-testChan:
				case <-testCtx.Done():
					testResult.err = testCtx.Err()
				}
				if testResult.err != nil {
					if b.ctx.Err() != nil {
						return nil, nil
					}
					b.logger.Debug("outbound ", tag, " unavailable: ", testResult.err)
					b.recordYCUrgent(tag, 0, false)
					probeFailedLx(b.ctx, tag, testResult.err) // lx: SPEC 019 - a round_robin batch keeps what its own probe erases; a member that was not ready is rechecked
					b.access.Lock()
					b.deleted = append(b.deleted, tag)
					b.access.Unlock()
				} else {
					b.logger.Debug("outbound ", tag, " available: ", testResult.delay, "ms")
					b.access.Lock()
					b.stored[tag] = &adapter.URLTestHistory{
						Time:  time.Now(),
						Delay: testResult.delay,
					}
					b.result[tag] = testResult.delay
					b.access.Unlock()
					b.recordYCUrgent(tag, testResult.delay, true)
					probeAliveLx(b.ctx, tag) // lx: SPEC 054 — an answer is proof of life; SPEC 019 — a node that answers fills a dead slot
				}
				return nil, nil
			})
		}
	}
}

func (g *URLTestGroup) performUpdateCheck() bool {
	return g.performSelectionUpdate(false) // lx: SPEC 116
} // lx: SPEC 116

func (g *URLTestGroup) performSelectionUpdate(reselect bool) bool {
	return g.performSelectionUpdateWith(reselect, g.selectForUpdate)
}

func (g *URLTestGroup) performSelectionUpdateWith(reselect bool, selectFor func(string, bool) (adapter.Outbound, bool)) bool {
	g.updateAccess.Lock()
	defer g.updateAccess.Unlock()
	var updated, changed bool
	for _, network := range []string{N.NetworkTCP, N.NetworkUDP} {
		expected := g.selectedForNetworkLx(network)
		outbound, exists := selectFor(network, reselect)
		if outbound == nil {
			continue
		}
		previous, applied := g.updateSelectedLx(network, expected, outbound, exists)
		if applied {
			changed = true
			updated = updated || previous != nil
		}
	}
	if updated {
		g.interruptGroup.Interrupt(g.interruptExternalConnections)
	}
	if changed {
		invalidateReachability(g.ctx)
	}
	return changed
}
