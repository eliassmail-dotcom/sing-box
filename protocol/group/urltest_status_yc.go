package group

import (
	"time"

	"github.com/sagernet/sing-box/adapter"
	N "github.com/sagernet/sing/common/network"
)

// ConnectionStatusYC is a cheap snapshot; no probes and no full pool traversal.
type ConnectionStatusYC struct {
	PoolSize, Tolerance     int32
	Hold                    bool
	IntervalSeconds         int64
	Running, Forced, Urgent bool
	LastCheckTime           int64
	LastSwitchReason        string
}

func (s *URLTest) ConnectionStatusYC() ConnectionStatusYC {
	state := ConnectionStatusYC{IntervalSeconds: int64(s.interval / time.Second)}
	if s.balancer == nil && !s.ordered {
		state.Hold = s.hold
		if !s.hold {
			state.Tolerance = int32(s.tolerance)
		}
	}
	g := s.group
	if g == nil {
		return state
	}
	state.IntervalSeconds = int64(g.interval / time.Second)
	if g.balancer != nil {
		state.PoolSize = int32(g.poolSize())
	}
	g.runs.access.Lock()
	state.Running = g.runs.running
	state.Forced = g.runs.running && g.runs.forced
	state.Urgent = g.runs.running && g.runs.urgentYC
	if !g.runs.lastEndYC.IsZero() {
		state.LastCheckTime = g.runs.lastEndYC.Unix()
	}
	g.runs.access.Unlock()
	state.LastSwitchReason = g.lastSwitchReasonYC.Load()
	return state
}
func (s *URLTest) PenaltyForMemberYC(member adapter.Outbound) int32 {
	if s.group == nil || s.balancer != nil || s.ordered {
		return 0
	}
	return int32(s.group.penaltyOf(RealTag(member, N.NetworkTCP)))
}
