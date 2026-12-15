package urltest

import (
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

func TestLatencyScoreYCExistingSamplesOnly(t *testing.T) {
	s := NewHistoryStorage()
	now := time.Now()
	put := func(delay uint16, at time.Time) *adapter.URLTestHistory {
		h := &adapter.URLTestHistory{Time: at, Delay: delay}
		s.StoreURLTestHistory("a", h)
		return h
	}
	put(30, now)
	h := put(230, now.Add(time.Second))
	if got := s.LatencyScoreYC("a", h, 100); got != 230 {
		t.Fatalf("insufficient samples: %d", got)
	}
	h = put(30, now.Add(2*time.Second))
	if got := s.LatencyScoreYC("a", h, 100); got != 230 {
		t.Fatalf("variation penalty: %d", got)
	}
	if got := s.LatencyScoreYC("a", h, 0); got != 30 {
		t.Fatalf("disabled must return raw delay: %d", got)
	}
	if s.StoreURLTestHistoryIfNewerYC("a", &adapter.URLTestHistory{Time: now, Delay: 65535}) {
		t.Fatal("stale sample accepted")
	}
	if got := s.LatencyScoreYC("a", h, 100); got != 230 {
		t.Fatalf("stale sample changed variation: %d", got)
	}
	s.DeleteURLTestHistory("a")
	h = put(30, now.Add(3*time.Second))
	if got := s.LatencyScoreYC("a", h, 100); got != 30 {
		t.Fatalf("deleted history retained estimator: %d", got)
	}
	h = put(40, now.Add(11*time.Minute))
	if got := s.LatencyScoreYC("a", h, 100); got != 40 {
		t.Fatalf("stale series reused: %d", got)
	}
}
