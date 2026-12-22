package group

import (
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	N "github.com/sagernet/sing/common/network"
)

func storeDelay(g *URLTestGroup, tag string, delay uint16, age time.Duration) {
	g.history.StoreURLTestHistory(tag, &adapter.URLTestHistory{Time: time.Now().Add(-age), Delay: delay})
}

func TestB105UrgentProbeUsesFreshEvidence(t *testing.T) {
	a, b, c := &penaltyDialNode{tag: "a"}, &penaltyDialNode{tag: "b"}, &penaltyDialNode{tag: "c"}
	g := newPenaltyTestGroup(t, []*penaltyDialNode{a, b, c}, map[string]uint16{"a": 10, "b": 20})
	g.setSelectedTCPLx(a)
	g.setSelectedUDPLx(a)
	batch := g.newYCUrgentBatch(g.outbounds)
	batch.record("a", 0, false)
	if g.selectedForNetworkLx(N.NetworkTCP) != a {
		t.Fatal("failure without fresh evidence switched")
	}
	batch.record("b", 20, true)
	if g.selectedForNetworkLx(N.NetworkTCP) != b || g.selectedForNetworkLx(N.NetworkUDP) != b {
		t.Fatal("verified alternative did not switch")
	}
	batch.record("c", 1, true)
	if g.selectedForNetworkLx(N.NetworkTCP) != b {
		t.Fatal("healthy selection moved during batch")
	}
}

func TestB105UrgentProbePreservesPriorityAndNewerHistory(t *testing.T) {
	a, b, c := &penaltyDialNode{tag: "base1"}, &penaltyDialNode{tag: "base2"}, &penaltyDialNode{tag: "white"}
	g := newPenaltyTestGroup(t, []*penaltyDialNode{a, b, c}, map[string]uint16{"base1": 10, "base2": 20})
	g.priorityOutbounds = map[string]bool{"base1": true, "base2": true}
	g.setSelectedTCPLx(a)
	g.setSelectedUDPLx(a)
	batch := g.newYCUrgentBatch(g.outbounds)
	batch.record("base1", 0, false)
	batch.record("white", 1, true)
	if g.selectedForNetworkLx(N.NetworkTCP) != a {
		t.Fatal("lower tier bypassed live Base")
	}
	g.history.StoreURLTestHistory("base1", &adapter.URLTestHistory{Time: time.Now().Add(time.Second), Delay: 5})
	batch.record("base2", 20, true)
	if g.selectedForNetworkLx(N.NetworkTCP) != a {
		t.Fatal("newer successful history overwritten")
	}
}
