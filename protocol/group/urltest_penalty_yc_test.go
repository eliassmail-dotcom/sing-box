package group

import (
	"testing"
	"time"
)

func TestB105PenaltyDecayCapAndReset(t *testing.T) {
	g := &URLTestGroup{interval: time.Minute}
	now := time.Now()
	for i := 0; i < 30; i++ {
		g.penaltyAddAtYC("a", now)
	}
	if v := g.penaltyAtYC("a", now); v != 12 {
		t.Fatalf("cap: %d", v)
	}
	if v := g.penaltyAtYC("a", now.Add(time.Minute)); v != 6 {
		t.Fatalf("one interval: %d", v)
	}
	if v := g.penaltyAtYC("a", now.Add(2*time.Minute)); v != 3 {
		t.Fatalf("two intervals: %d", v)
	}
	g.penaltyAddAtYC("a", now.Add(2*time.Minute))
	if v := g.penaltyAtYC("a", now.Add(2*time.Minute)); v != 4 {
		t.Fatalf("rebase: %d", v)
	}
	g.penaltyResetAllYC()
	if v := g.penaltyOf("a"); v != 0 {
		t.Fatalf("network reset: %d", v)
	}
}
