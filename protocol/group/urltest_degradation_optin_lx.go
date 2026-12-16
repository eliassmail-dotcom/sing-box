package group

// xv: SPEC 126 restored as an explicit per-group option under SPEC 168 hold.
// No change to ordered failover, balancer or ordinary fastest.

import (
	"github.com/sagernet/sing-box/adapter"
	N "github.com/sagernet/sing/common/network"
)

const (
	failoverTriggerNum, failoverTriggerDen = 2, 1
	failoverMoveNum, failoverMoveDen       = 3, 2
)

func slowerBy(delay, than uint16, num, den int) bool {
	return int(delay)*den > int(than)*num
}

// holdDegraded uses other members' last known delays only as a suspicion.
// TCP and UDP eligibility are evaluated separately. Never compare aliases
// resolving to the same leaf, or quarantined candidates.
func (g *URLTestGroup) holdDegraded(node adapter.Outbound) bool {
	leaf := RealTag(node, N.NetworkTCP)
	history := g.history.LoadURLTestHistory(leaf)
	if history == nil {
		return false
	}
	for _, network := range []string{N.NetworkTCP, N.NetworkUDP} {
		if g.selectedForNetworkLx(network) != node {
			continue
		}
		for _, other := range g.outbounds {
			if other == node || !supportsNetwork(other, network) {
				continue
			}
			otherLeaf := RealTag(other, N.NetworkTCP)
			if otherLeaf == leaf || !g.guardAllows(RealTag(other, network)) {
				continue
			}
			if h := g.history.LoadURLTestHistory(otherLeaf); h != nil && slowerBy(history.Delay, h.Delay, failoverTriggerNum, failoverTriggerDen) {
				return true
			}
		}
	}
	return false
}

// holdSelectDegradation lets the ordinary hold/emergency policy decide first.
// Only a still-held, confirmed slow member can yield, only to a fresh successful
// alternative, only if the improvement is strictly greater than 1.5x.
func (g *URLTestGroup) holdSelectDegradation(network string, reselect bool, confirmed map[string]string, fresh map[string]uint16) (adapter.Outbound, bool) {
	normal, exists := g.holdSelect(network, reselect)
	current := g.selectedForNetworkLx(network)
	if reselect || current == nil || normal != current || g.penaltyEmergency(network) {
		return normal, exists
	}
	leaf := RealTag(current, N.NetworkTCP)
	if confirmed[current.Tag()] != leaf || leaf == "" {
		return normal, exists
	}
	history := g.history.LoadURLTestHistory(leaf)
	if history == nil {
		return normal, exists
	}
	var best adapter.Outbound
	var bestDelay uint16
	for _, candidate := range g.outbounds {
		if candidate == current || !supportsNetwork(candidate, network) || !g.guardAllows(RealTag(candidate, network)) {
			continue
		}
		candidateLeaf := RealTag(candidate, N.NetworkTCP)
		if candidateLeaf == leaf {
			continue
		}
		delay, probed := fresh[candidateLeaf]
		h := g.history.LoadURLTestHistory(candidateLeaf)
		if !probed || h == nil || h.Delay != delay || !slowerBy(history.Delay, delay, failoverMoveNum, failoverMoveDen) {
			continue
		}
		if best == nil || delay < bestDelay {
			best, bestDelay = candidate, delay
		}
	}
	if best != nil {
		return best, true
	}
	return normal, exists
}
