package urltest

import (
	"time"

	"github.com/sagernet/sing-box/adapter"
)

// This is variation of successive HTTP probe delays, not packet-level jitter.
// It uses existing history only; no new probe traffic or persisted samples.
// The map has at most one small record per live history tag.
type latencyVariationYC struct {
	at      time.Time
	delay   uint16
	ewma    uint32 // fixed point, milliseconds times 8
	samples uint8
}

// observeLatencyYC is called under the history write lock. Duplicate or older
// measurements cannot update the estimator. A stale gap starts a fresh series.
func (s *HistoryStorage) observeLatencyYC(tag string, history *adapter.URLTestHistory) {
	if history == nil || history.Time.IsZero() {
		delete(s.variationYC, tag)
		return
	}
	if s.variationYC == nil {
		s.variationYC = make(map[string]latencyVariationYC)
	}
	last := s.variationYC[tag]
	if !last.at.IsZero() && !history.Time.After(last.at) {
		return
	}
	if last.at.IsZero() || history.Time.Sub(last.at) > 10*time.Minute {
		s.variationYC[tag] = latencyVariationYC{at: history.Time, delay: history.Delay, samples: 1}
		return
	}
	delta := int32(history.Delay) - int32(last.delay)
	if delta < 0 {
		delta = -delta
	}
	if last.samples == 1 {
		last.ewma = uint32(delta) * 8
	} else {
		last.ewma = (7*last.ewma + uint32(delta)*8) / 8
	}
	if last.samples < 3 {
		last.samples++
	}
	last.at, last.delay = history.Time, history.Delay
	s.variationYC[tag] = last
}

// LatencyScoreYC adds a bounded, opt-in penalty to the latest successful
// latency. Health, tier, failover, hold and raw exported latency are unchanged.
// A restored or replaced history must match the sample timestamp and delay.
func (s *HistoryStorage) LatencyScoreYC(tag string, history *adapter.URLTestHistory, weight uint8) uint16 {
	if weight == 0 || s == nil {
		return history.Delay
	}
	s.access.RLock()
	v := s.variationYC[tag]
	s.access.RUnlock()
	if v.samples < 3 || !v.at.Equal(history.Time) || v.delay != history.Delay {
		return history.Delay
	}
	score := uint32(history.Delay) + v.ewma*uint32(weight)/800
	if score > 65535 {
		return 65535
	}
	return uint16(score)
}
