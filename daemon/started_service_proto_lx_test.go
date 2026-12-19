//go:build with_lx_command

package daemon

import (
	"testing"

	"google.golang.org/protobuf/proto"
)

func TestGroupLastSwitchReasonRoundTrip(t *testing.T) {
	raw, err := proto.Marshal(&Group{Tag: "g", LastSwitchReason: "selected n12", ItemsTotal: 3})
	if err != nil {
		t.Fatal(err)
	}
	var g Group
	if err := proto.Unmarshal(raw, &g); err != nil {
		t.Fatal(err)
	}
	if g.LastSwitchReason != "selected n12" || g.Tag != "g" || g.ItemsTotal != 3 {
		t.Fatalf("round trip: %+v", &g)
	}
	// descriptor knows the field by name
	fields := g.ProtoReflect().Descriptor().Fields()
	if f := fields.ByTextName("last_switch_reason"); f == nil {
		t.Fatal("descriptor lacks last_switch_reason")
	} else if f.Number() != 18 {
		t.Fatalf("field number %d", f.Number())
	}
}
