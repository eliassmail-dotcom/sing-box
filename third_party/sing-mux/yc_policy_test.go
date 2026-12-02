package mux

import "testing"

func TestYCSessionStreamLimit(t *testing.T) {
	for _, c := range []struct{ max, min, want int }{{0, 0, 8}, {0, 3, 3}, {4, 3, 4}} {
		if got := (&Client{maxStreams: c.max, minStreams: c.min}).sessionStreamLimit(); got != c.want {
			t.Fatalf("got %d, want %d", got, c.want)
		}
	}
}
