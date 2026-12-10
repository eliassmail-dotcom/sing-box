package group

import (
	"context"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	N "github.com/sagernet/sing/common/network"
)

// B105 / SPEC168 S1, S9: selected members obtain batch slots first. An early
// switch requires a failed health probe and a fresh successful alternative,
// not merely a dial error. Preserve priority tiers, quarantine, and the
// selection compare-and-swap used by manual rotation. Never promote a lower
// tier while a higher tier still has usable history.
type ycUrgentKey struct{}
type ycUrgentBatch struct {
	g       *URLTestGroup
	start   time.Time
	members []adapter.Outbound
	mu      sync.Mutex
	failed  map[string]bool
	alive   map[string]*adapter.URLTestHistory
}
type ycFirstProbe struct {
	once    sync.Once
	started chan struct{}
}

func (g *URLTestGroup) newYCUrgentBatch(members []adapter.Outbound) *ycUrgentBatch {
	if g.balancer != nil || g.pol().mode() != C.URLTestModeFastest || len(members) == 0 {
		return nil
	}
	return &ycUrgentBatch{g: g, start: time.Now(), members: members,
		failed: make(map[string]bool), alive: make(map[string]*adapter.URLTestHistory)}
}

func withYCUrgentBatch(ctx context.Context, b *ycUrgentBatch) context.Context {
	return context.WithValue(ctx, ycUrgentKey{}, b)
}

func ycUrgentFrom(ctx context.Context) *ycUrgentBatch {
	b, _ := ctx.Value(ycUrgentKey{}).(*ycUrgentBatch)
	return b
}

func (b *ycUrgentBatch) partition(members []adapter.Outbound) (first, rest []adapter.Outbound) {
	tcp, udp := b.g.selectedLx()
	for _, selected := range []adapter.Outbound{tcp, udp} {
		if selected == nil || (len(first) > 0 && first[0] == selected) {
			continue
		}
		for _, member := range members {
			if member == selected {
				first = append(first, member)
				break
			}
		}
	}
	for _, member := range members {
		if member != tcp && member != udp {
			rest = append(rest, member)
		}
	}
	return
}

func (b *urlTestBatch) markYCProbeStarted(tag string) {
	if first := b.firstProbes[tag]; first != nil {
		first.once.Do(func() { close(first.started) })
	}
}

func (b *urlTestBatch) launchYCProbe(tag string, fn func() (any, error)) {
	b.batch.Go(tag, func() (any, error) {
		b.markYCProbeStarted(tag)
		return fn()
	})
}

func (b *urlTestBatch) recordYCUrgent(leaf string, delay uint16, alive bool) {
	if urgent := ycUrgentFrom(b.ctx); urgent != nil && b.ctx.Err() == nil {
		urgent.record(leaf, delay, alive)
	}
}

func (b *ycUrgentBatch) record(leaf string, delay uint16, alive bool) {
	if leaf == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if alive {
		b.alive[leaf] = &adapter.URLTestHistory{Time: time.Now(), Delay: delay}
		delete(b.failed, leaf)
	} else {
		b.failed[leaf] = true
		delete(b.alive, leaf)
	}
	g := b.g
	if g.ctx.Err() != nil || g.closed.Load() {
		return
	}
	g.updateAccess.Lock()
	defer g.updateAccess.Unlock()
	var changed, interrupt bool
	for _, network := range []string{N.NetworkTCP, N.NetworkUDP} {
		current := g.selectedForNetworkLx(network)
		if current != nil {
			leaf := RealTag(current, N.NetworkTCP)
			record := g.history.LoadURLTestHistory(leaf)
			// A newer probe or a concurrent logical child switch is not our
			// failure to act on. Keep a healthy manual hold as well.
			if record != nil && (!b.failed[leaf] || record.Time.After(b.start)) {
				continue
			}
		}
		var best adapter.Outbound
		var bestDelay uint16
		var bestPenalty int64
		bestTier := 3
		for _, member := range b.members {
			if member == current || !supportsNetwork(member, network) {
				continue
			}
			leaf := RealTag(member, N.NetworkTCP)
			record := b.alive[leaf]
			if record == nil || !g.guardAllows(leaf) || !g.guardAllows(RealTag(member, network)) {
				continue
			}
			tier, penalty := g.priorityTier(member.Tag()), g.penaltyOf(leaf)
			if best == nil || tier < bestTier || (tier == bestTier && (penalty < bestPenalty || (penalty == bestPenalty && record.Delay < bestDelay))) {
				best, bestTier, bestPenalty, bestDelay = member, tier, penalty, record.Delay
			}
		}
		if best == nil {
			continue
		}
		// In a priority group, a still-unverified higher tier must not be
		// bypassed simply because a lower-tier answer arrived first.
		if len(g.priorityOutbounds) > 0 {
			blocked := false
			for _, member := range g.outbounds {
				if g.priorityTier(member.Tag()) >= bestTier || !supportsNetwork(member, network) {
					continue
				}
				leaf := RealTag(member, N.NetworkTCP)
				record := g.history.LoadURLTestHistory(leaf)
				if g.guardAllows(leaf) && record != nil && (!b.failed[leaf] || record.Time.After(b.start)) {
					blocked = true
					break
				}
			}
			if blocked {
				continue
			}
		}
		// Commit positive evidence before the selection becomes visible.
		leaf := RealTag(best, N.NetworkTCP)
		if record := b.alive[leaf]; record != nil {
			g.history.StoreURLTestHistoryIfNewerYC(leaf, record)
		}
		if current != nil {
			leaf := RealTag(current, N.NetworkTCP)
			if b.failed[leaf] && !g.history.DeleteURLTestHistoryNotAfterLx(leaf, b.start) {
				continue
			}
		}
		previous, applied := g.updateSelectedWithReasonYC(network, current, best, true, "urgent-probe")
		if applied {
			changed, interrupt = true, interrupt || previous != nil
			g.logger.Info("urltest: ", g.groupTag, " urgent switch (", network, ") to ", best.Tag())
		}
	}
	if changed {
		g.runs.access.Lock()
		g.runs.urgentYC = g.runs.running
		g.runs.access.Unlock()
		if interrupt && g.interruptGroup != nil {
			g.interruptGroup.Interrupt(g.interruptExternalConnections)
		}
		invalidateReachability(g.ctx)
		g.history.NotifyUpdated()
	}
}
