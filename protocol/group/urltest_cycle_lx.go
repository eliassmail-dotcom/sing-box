package group

// LX explicit "next node" command. It changes the selected route within the
// active URLTest policy without replacing the Strategy selector or modifying
// subscribed configuration. In a priority group we recurse only into the
// currently chosen (base or white) tier: tapping Smart never promotes white
// while base is alive.
//
// Existing connections are deliberately left intact (selector_interrupt=false).
// The new node is held for a short period unless health probes/dials fail.

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	N "github.com/sagernet/sing/common/network"
)

const (
	// LXNextNodeTag is reserved for SelectOutbound RPC when groupTag names an
	// LX URLTest (the RPC's existing protobuf fields remain unchanged).
	LXNextNodeTag    = "__lx_next_node__"
	lxManualNodeHold = 30 * time.Second
	lxCycleMaxDepth  = 12
)

var (
	ErrLXNoAlternative = errors.New("no other healthy node in the selected mode")
	ErrLXRoundRobin    = errors.New("round_robin assigns nodes per connection; manual node change is unavailable")
	ErrLXNotRunning    = errors.New("URLTest group is not running")
)

type lxManualHold struct {
	tag   string
	until time.Time
}

type lxCycleCandidate struct {
	node    adapter.Outbound
	realTag string
	delay   uint16
	penalty int64
}

// CycleNode selects a different healthy leaf within this URLTest group. A
// nested base/white URLTest retains the higher-level priority selector.
func (s *URLTest) CycleNode() (string, error) {
	if s.group == nil {
		return "", ErrLXNotRunning
	}
	return s.group.cycleNodeWithRefresh(probeAnyURL)
}

func (g *URLTestGroup) cycleNode(depth int) (string, error) {
	return g.cycleNodeFrom(depth, nil)
}

// Ordered failover children (and legacy hold children) represent one
// logical candidate. Numeric-tolerance nested pools represent tiers.
func lxCycleLogicalChild(node adapter.Outbound) (*URLTest, bool) {
	child, ok := node.(*URLTest)
	return child, ok && child.group != nil && (child.ordered || child.group.hold)
}

func (g *URLTestGroup) cycleNodeFrom(depth int, refresh *lxCycleRefreshScope) (string, error) {
	return g.cycleNodeFromMode(depth, refresh, false)
}

func (g *URLTestGroup) cycleNodeFromMode(depth int, refresh *lxCycleRefreshScope, allowWithin bool) (string, error) {
	if depth >= lxCycleMaxDepth {
		return "", errors.New("URLTest nesting exceeds safety limit")
	}
	g.updateAccess.Lock()
	defer g.updateAccess.Unlock()

	if g.balancer != nil {
		return "", ErrLXRoundRobin
	}
	if g.history == nil {
		return "", ErrLXNotRunning
	}

	// Prefer the true live route, not a stale cached pointer to the previous
	// tier. This is important for Smart base -> white -> base recovery.
	tcp, _ := g.selectedLx()
	current := tcp
	if len(g.priorityOutbounds) > 0 {
		current, _ = g.selectPriority(N.NetworkTCP)
	} else if current == nil {
		current, _ = g.Select(N.NetworkTCP)
	}

	// Legacy nested tier pools rotate their leaves. In a flat priority
	// pool a failover child is one logical node: rotate to a different
	// candidate in the same tier, not to the child's backup variant.
	if nested, ok := current.(*URLTest); ok {
		if nested.group == nil {
			return "", ErrLXNotRunning
		}
		if _, logical := lxCycleLogicalChild(nested); !logical {
			return nested.group.cycleNodeFromMode(depth+1, refresh, allowWithin)
		}
	}

	if refresh != nil {
		if refresh.group != g || tcp != refresh.cached || (current != nil && g.priorityTier(current.Tag()) != refresh.tier) {
			return "", ErrLXNoAlternative
		}
		// Fresh evidence may make the alternative rank first without changing
		// the cached selection. Rotate relative to the pre-probe route, not
		// the newly ranked alternative (which would rotate back).
		current = refresh.node
	}

	var currentRealTag string
	if current != nil {
		currentRealTag = RealTag(current, N.NetworkTCP)
	}
	allowedTier := 2
	if len(g.priorityOutbounds) > 0 && current != nil {
		allowedTier = g.priorityTier(current.Tag())
	}
	candidates := make([]lxCycleCandidate, 0, len(g.outbounds))
	seen := make(map[string]bool, len(g.outbounds))
	for _, node := range g.outbounds {
		if !supportsNetwork(node, N.NetworkTCP) {
			continue
		}
		if len(g.priorityOutbounds) > 0 && g.priorityTier(node.Tag()) != allowedTier {
			continue
		}
		realTag := RealTag(node, N.NetworkTCP)
		if realTag == "" || !g.guardAllows(realTag) || seen[realTag] {
			continue
		}
		history := g.history.LoadURLTestHistory(realTag)
		if history == nil {
			continue
		}
		seen[realTag] = true
		candidates = append(candidates, lxCycleCandidate{
			node: node, realTag: realTag, delay: history.Delay,
			penalty: g.penaltyOf(realTag),
		})
	}
	if len(candidates) < 1 {
		return "", ErrLXNoAlternative
	}

	// Stable, deterministic cycle through reachable nodes: lowest penalties,
	// then ascending RTT, then the tag. Repeated taps walk beyond #2.
	sort.SliceStable(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if a.penalty != b.penalty {
			return a.penalty < b.penalty
		}
		if a.delay != b.delay {
			return a.delay < b.delay
		}
		return a.realTag < b.realTag
	})
	// Track successful manual selections by the parent's actual outbound tag,
	// not by the effective leaf or a mutable latency ranking. A provider
	// fallback can change its leaf without consuming another logical choice.
	currentKey := ""
	if current != nil {
		currentKey = current.Tag()
	}
	eligible := make(map[string]bool, len(candidates))
	for _, candidate := range candidates {
		eligible[candidate.node.Tag()] = true
	}
	for key := range g.cycleVisited {
		if !eligible[key] {
			delete(g.cycleVisited, key)
		}
	}
	if g.cycleVisited == nil {
		g.cycleVisited = make(map[string]bool)
	}
	if currentKey != "" {
		g.cycleVisited[currentKey] = true
	}
	currentIndex := -1
	for i, candidate := range candidates {
		if candidate.node.Tag() == currentKey {
			currentIndex = i
			break
		}
	}
	choose := func() (lxCycleCandidate, bool) {
		for offset := 1; offset <= len(candidates); offset++ {
			item := candidates[(currentIndex+offset)%len(candidates)]
			if item.node.Tag() != currentKey && item.realTag != currentRealTag && !g.cycleVisited[item.node.Tag()] {
				return item, true
			}
		}
		return lxCycleCandidate{}, false
	}
	next, ok := choose()
	if !ok {
		g.cycleVisited = make(map[string]bool)
		if currentKey != "" {
			g.cycleVisited[currentKey] = true
		}
		next, ok = choose()
	}
	if !ok {
		// Only after the outer group's bounded refresh has run (or had
		// nothing to probe), try a cached healthy sibling inside this group.
		// Never traverse a tier or promote an unrelated white/chain mode.
		if child, logical := lxCycleLogicalChild(current); allowWithin && logical &&
			refresh != nil && RealTag(current, N.NetworkTCP) == refresh.current {
			return child.group.cycleNodeFromMode(depth+1, nil, false)
		}
		return "", ErrLXNoAlternative
	}

	if refresh != nil {
		previous, applied := g.updateSelectedLx(N.NetworkTCP, refresh.cached, next.node, true)
		if !applied && previous != next.node {
			return "", ErrLXNoAlternative
		}
	} else {
		g.setSelectedTCPLx(next.node)
	}
	g.cycleVisited[next.node.Tag()] = true
	g.noteSelectionChange(N.NetworkTCP)
	// Keep UDP aligned when the new node supports it. Do not discard a working
	// UDP route in a mixed TCP-only/UDP-capable group.
	if supportsNetwork(next.node, N.NetworkUDP) {
		g.setSelectedUDPLx(next.node)
		g.noteSelectionChange(N.NetworkUDP)
	}
	g.manualHold.Store(&lxManualHold{tag: next.node.Tag(), until: time.Now().Add(lxManualNodeHold)})
	g.logger.Info("lx manual next node: ", currentRealTag, " -> ", next.realTag)
	// Refresh the reachability graph and UI. Do not interrupt live streams.
	invalidateReachability(g.ctx)
	g.history.NotifyUpdated()
	return next.realTag, nil
}

// A manual rotation must not fail solely because alternatives have no cached
// sample. Probe only missing, non-quarantined leaves of the active tier.
// No forced group run (which can delete the live node's history or reselect
// the strategy), no network I/O under updateAccess, no quarantine reset.
const lxCycleRefreshTimeout = 8 * time.Second
const lxCycleRefreshConcurrency = 6

type lxCycleProbe func(context.Context, []string, adapter.Outbound) (uint16, error)

type lxCycleRefreshScope struct {
	group   *URLTestGroup
	current string
	node    adapter.Outbound
	cached  adapter.Outbound
	tier    int
	links   []string
	nodes   []adapter.Outbound
}

func (g *URLTestGroup) cycleRefreshScope(depth int) lxCycleRefreshScope {
	if depth >= lxCycleMaxDepth {
		return lxCycleRefreshScope{}
	}
	g.updateAccess.Lock()
	if g.balancer != nil || g.history == nil || g.closed.Load() {
		g.updateAccess.Unlock()
		return lxCycleRefreshScope{}
	}
	cached, _ := g.selectedLx()
	current := cached
	if len(g.priorityOutbounds) > 0 {
		current, _ = g.selectPriority(N.NetworkTCP)
	} else if current == nil {
		current, _ = g.Select(N.NetworkTCP)
	}
	if nested, ok := current.(*URLTest); ok && nested.group != nil &&
		!(nested.ordered || nested.group.hold) {
		g.updateAccess.Unlock()
		return nested.group.cycleRefreshScope(depth + 1)
	}
	defer g.updateAccess.Unlock()
	scope := lxCycleRefreshScope{group: g, cached: cached, node: current, links: append([]string(nil), g.probeLinks()...)}
	tier := 2
	if current != nil {
		scope.current = RealTag(current, N.NetworkTCP)
		tier = g.priorityTier(current.Tag())
	}
	scope.tier = tier
	seen := map[string]bool{}
	for _, node := range g.outbounds {
		if !supportsNetwork(node, N.NetworkTCP) || (len(g.priorityOutbounds) > 0 && g.priorityTier(node.Tag()) != tier) {
			continue
		}
		tag := RealTag(node, N.NetworkTCP)
		if tag == "" || tag == scope.current || seen[tag] || !g.guardAllows(tag) || g.history.LoadURLTestHistory(tag) != nil {
			continue
		}
		// Probe a resolved leaf, not a group which can rotate its own route.
		leaf := node
		if _, grouped := node.(adapter.OutboundGroup); grouped || node.Tag() != tag {
			if g.outbound == nil {
				continue
			}
			var ok bool
			leaf, ok = g.outbound.Outbound(tag)
			if !ok || leaf == nil {
				continue
			}
		}
		if _, grouped := leaf.(adapter.OutboundGroup); grouped || !supportsNetwork(leaf, N.NetworkTCP) {
			continue
		}
		seen[tag] = true
		scope.nodes = append(scope.nodes, leaf)
	}
	return scope
}

func (g *URLTestGroup) cycleNodeWithRefresh(probe lxCycleProbe) (string, error) {
	// Preserve the fast path and all existing priority/hold rules.
	if !g.cycleRefreshRunning.CompareAndSwap(false, true) {
		return "", ErrLXNoAlternative
	}
	defer g.cycleRefreshRunning.Store(false)
	tag, err := g.cycleNode(0)
	if !errors.Is(err, ErrLXNoAlternative) {
		return tag, err
	}
	scope := g.cycleRefreshScope(0)
	if scope.group == nil || scope.group.ctx == nil || g.ctx == nil {
		return "", err
	}
	if len(scope.nodes) == 0 {
		return g.cycleNodeFromMode(0, &scope, true)
	}
	// Join no destructive manual run: these are positive-evidence-only probes.
	// An independent scheduled check still owns its normal history semantics.
	ctx, cancel := context.WithTimeout(scope.group.ctx, lxCycleRefreshTimeout)
	defer cancel()
	// Also stop if the parent is torn down while probing a child.
	stop := context.AfterFunc(g.ctx, cancel)
	defer stop()
	type result struct {
		tag   string
		delay uint16
	}
	results := make(chan result, len(scope.nodes))
	semaphore := make(chan struct{}, lxCycleRefreshConcurrency)
	var workers sync.WaitGroup
	for _, node := range scope.nodes {
		workers.Add(1)
		go func(node adapter.Outbound) {
			defer workers.Done()
			select {
			case semaphore <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-semaphore }()
			if ctx.Err() != nil || !scope.group.guardAllows(node.Tag()) {
				return
			}
			delay, probeErr := probe(ctx, scope.links, node)
			if probeErr == nil && ctx.Err() == nil {
				results <- result{tag: node.Tag(), delay: delay}
			}
		}(node)
	}
	go func() { workers.Wait(); close(results) }()
	// Do not wait on a misbehaving dial after the overall deadline.
collect:
	for {
		select {
		case sample, ok := <-results:
			if !ok {
				break collect
			}
			if ctx.Err() != nil {
				break collect
			}
			if scope.group.guardAllows(sample.tag) && scope.group.history.LoadURLTestHistory(sample.tag) == nil {
				scope.group.history.StoreURLTestHistory(sample.tag, &adapter.URLTestHistory{Time: time.Now(), Delay: sample.delay})
			}
		case <-ctx.Done():
			break collect
		}
	}
	if g.ctx.Err() != nil || scope.group.ctx.Err() != nil || g.closed.Load() || scope.group.closed.Load() {
		return "", ErrLXNotRunning
	}
	// Recheck the cached selection and tier under the selection lock.
	// Never overwrite a concurrent automatic failover.
	return g.cycleNodeFromMode(0, &scope, true)
}
