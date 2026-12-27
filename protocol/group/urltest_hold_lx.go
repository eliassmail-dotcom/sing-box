package group

// lx:begin SPEC 116 hold: fastest with tolerance: false
//
// The group holds the working node until it fails (ALGORITHM of SPEC 168, H1–H6):
//   - the first selection, and every selection after a failure, is the fastest
//     node with history (no tolerance; the order of the list does not matter);
//   - while the held node answers, the periodic tick probes only the held nodes
//     (TCP selection and, if different, UDP selection), so one node wakes per
//     interval instead of N;
//   - a held node that stops answering escalates the tick to a run over the
//     other nodes, and the failed network moves to the fastest live node; the
//     network whose held node still answers keeps it;
//   - a node that answers is held however slowly it answers (H4), unless
//     the explicit xv SPEC 126 degradation_detection option is enabled;
//   - a "path dead" dial failure moves the selection through the SPEC 054
//     machinery (penaltyFailoverDial → moveSelection), unchanged;
//   - a forced run (manual URLTest, SPEC 054 valve) tests all nodes and
//     re-selects the fastest.
//
// DialContext/ListenPacket are those of fastest: pickForDial reads the held
// selection from selectedOutbound*.

import (
	"context"
	"time"

	"github.com/sagernet/sing-box/adapter"
	N "github.com/sagernet/sing/common/network"
)

// holdHeld returns the held nodes (TCP selection, then UDP selection if it
// differs). Empty before the first selection.
func (g *URLTestGroup) holdHeld() []adapter.Outbound {
	held := make([]adapter.Outbound, 0, 2)
	selectedTCP, selectedUDP := g.selectedLx()
	if selectedTCP != nil {
		held = append(held, selectedTCP)
	}
	if selectedUDP != nil && selectedUDP != selectedTCP {
		held = append(held, selectedUDP)
	}
	return held
}

// holdCheck is the run of a hold group that is not forced: probe the held nodes
// only; if none is held yet or any of them failed, probe the remaining nodes
// and let the failed network move on. fresh is false for the run of a complaint,
// which probes the held nodes whatever the age of their history (C4).
func (g *URLTestGroup) holdCheck(ctx context.Context, fresh bool) map[string]uint16 {
	held := g.holdHeld()
	result := make(map[string]uint16)
	failed := make(map[string]bool, len(held))
	confirmed := make(map[string]string, len(held))
	if len(held) > 0 {
		result = g.testNodes(ctx, held, !fresh)
		if ctx.Err() != nil {
			return result
		}
		for _, node := range held {
			if g.history.LoadURLTestHistory(RealTag(node, N.NetworkTCP)) == nil {
				failed[node.Tag()] = true
			}
		}
		// Only the scheduled hold run may trigger degradation recovery.
		// Complaints retain SPEC168 failure semantics.
		if fresh && g.degradationDetection {
			for _, node := range held {
				if failed[node.Tag()] || !g.holdDegraded(node) {
					continue
				}
				for tag, delay := range g.probeNow(withSingleRequestLx(ctx), node) {
					result[tag] = delay
				}
				if ctx.Err() != nil {
					return result
				}
				leaf := RealTag(node, N.NetworkTCP)
				if g.history.LoadURLTestHistory(leaf) == nil {
					failed[node.Tag()] = true
				} else if g.holdDegraded(node) {
					confirmed[node.Tag()] = leaf
				}
			}
		}
		if len(failed) == 0 && len(confirmed) == 0 {
			return result
		}
	}
	// Escalation: the failed held node was just probed, skip it in the full run.
	others := make([]adapter.Outbound, 0, len(g.outbounds))
	for _, detour := range g.outbounds {
		if !failed[detour.Tag()] && confirmed[detour.Tag()] == "" {
			others = append(others, detour)
		}
	}
	var alternatives map[string]uint16
	if len(confirmed) > 0 {
		// SPEC 126 requires freshly measured alternatives, not cached results.
		// SPEC 168: one request through nested groups, no recursive forced run.
		alternatives = g.testNodes(withSingleRequestLx(ctx), others, true)
		g.lastTickRunEnd.Store(rrClock(time.Now()))
	} else {
		alternatives = g.testNodes(ctx, others, false)
	}
	for tag, delay := range alternatives {
		result[tag] = delay
	}
	if ctx.Err() != nil {
		return result
	}
	// Scope confirmed degradation to this selection update: no shared transient
	// flag can leak into unrelated dial, complaint or manual-selection paths.
	var changed bool
	if len(confirmed) > 0 {
		changed = g.performSelectionUpdateWith(false, func(network string, reselect bool) (adapter.Outbound, bool) {
			return g.holdSelectDegradation(network, reselect, confirmed, alternatives)
		})
	} else {
		changed = g.performSelectionUpdate(false)
	}
	if changed {
		g.history.NotifyUpdated()
	}
	return result
}

// probeNow probes the given members whatever the age of their history.
func (g *URLTestGroup) probeNow(ctx context.Context, members ...adapter.Outbound) map[string]uint16 {
	ctx = withYCUrgentBatch(withProbeFailed(withProbeAlive(ctx, g.penaltyReset), nil), nil) // lx: keep the probeFailed hook of an outer RR group out of the local batch
	ctx = withRecheckGroupLx(ctx, g)                                                        // SPEC 019, K1
	return urlTestOutboundsLinksLx(ctx, g.outbound, g.history, g.logger, members, g.probeLinks(), 0, true)
}

// holdSelect is the selection of a hold group used by performSelectionUpdate.
func (g *URLTestGroup) holdSelect(network string, reselect bool) (adapter.Outbound, bool) {
	// SPEC 054 emergency mode ranks by penalties first, as in fastest.
	if g.penaltyEmergency(network) {
		if best := g.penaltyBest(network, ""); best != nil {
			return best, true
		}
	}
	if !reselect {
		var current adapter.Outbound
		selectedTCP, selectedUDP := g.selectedLx()
		switch network {
		case N.NetworkTCP:
			current = selectedTCP
		case N.NetworkUDP:
			current = selectedUDP
		}
		if current != nil && g.guardAllows(RealTag(current, network)) && g.history.LoadURLTestHistory(RealTag(current, N.NetworkTCP)) != nil {
			return current, true
		}
	}
	if fastest := g.fastestByDelay(network); fastest != nil {
		return fastest, true
	}
	// Nothing has history yet: upstream cold start (first node supporting the network).
	return g.Select(network)
}

// selectForUpdate asks the mode for the selection of performSelectionUpdate.
func (g *URLTestGroup) selectForUpdate(network string, reselect bool) (adapter.Outbound, bool) {
	return g.pol().selectFor(network, reselect)
}

// lx:end SPEC 116
