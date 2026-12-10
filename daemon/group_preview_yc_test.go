package daemon

import (
	"fmt"
	"testing"
)

func TestB105GroupPreviewPreservesSelections(t *testing.T) {
	all := make([]string, 1000)
	for i := range all {
		all[i] = fmt.Sprintf("node-%d", i)
	}
	got := groupPreviewYC(all, all[999], all[998])
	if len(got) != 10 || got[0] != all[999] || got[1] != all[998] || got[2] != all[0] {
		t.Fatalf("bad preview: %v", got)
	}
	if len(groupPreviewYC(nil, "a", "b")) != 0 {
		t.Fatal("empty group disappeared")
	}
}
