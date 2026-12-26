package libbox

import (
	"context"
	"fmt"
	"testing"

	"github.com/sagernet/sing-box/daemon"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

type b124DetailClient struct {
	daemon.StartedServiceClient
	detail *daemon.Group
	calls  int
}

func (c *b124DetailClient) GetGroup(ctx context.Context, req *daemon.GetGroupRequest, opts ...grpc.CallOption) (*daemon.Group, error) {
	c.calls++
	return c.detail, nil
}

func TestB124LibboxSnapshot(t *testing.T) {
	ctx := fullGroupsContextYC(context.Background())
	md, _ := metadata.FromOutgoingContext(ctx)
	if fmt.Sprint(md.Get("x-yc-full-groups")) != "[1]" {
		t.Fatal("wire request missing")
	}
	for _, size := range []int{40, 160} {
		full := &daemon.Group{Tag: "base", ItemsTotal: int32(size)}
		for i := range size {
			item := &daemon.GroupItem{Tag: fmt.Sprint(i)}
			if i >= 5 {
				item.UrlTestTime = 123
				item.UrlTestDelay = int32(i)
			}
			full.Items = append(full.Items, item)
		}
		c := &b124DetailClient{detail: full}
		frame := func(g *daemon.Group) *daemon.Groups { return &daemon.Groups{Group: []*daemon.Group{g}} }
		lean := &daemon.Group{Tag: "base", ItemsTotal: int32(size), Items: full.Items[:10]}
		if completeGroupsYC(ctx, c, frame(lean), md) == nil {
			t.Fatal("acknowledged truncated frame accepted")
		}
		if err := completeGroupsYC(ctx, c, frame(full), md); err != nil || c.calls != 0 {
			t.Fatalf("unexpected detail fan-out: %d %v", c.calls, err)
		}
		fallback := frame(lean)
		if err := completeGroupsYC(ctx, c, fallback, nil); err != nil || c.calls != 1 {
			t.Fatalf("legacy fallback: %d %v", c.calls, err)
		}
		group := outboundGroupIteratorFromGRPC(fallback).Next()
		items := group.GetItems()
		count, live := 0, 0
		for items.HasNext() {
			item := items.Next()
			if item.Tag != fmt.Sprint(count) {
				t.Fatal("lost member order")
			}
			if item.URLTestTime > 0 {
				live++
			}
			count++
		}
		if count != size || live != size-5 || int(group.ItemsTotal) != size {
			t.Fatalf("converted %d/%d of %d", live, count, size)
		}
		c.detail = &daemon.Group{Tag: "different"}
		if completeGroupsYC(ctx, c, frame(lean), nil) == nil {
			t.Fatal("accepted wrong group")
		}
		c.detail = lean
		if completeGroupsYC(ctx, c, frame(lean), nil) == nil {
			t.Fatal("accepted partial detail")
		}
		if err := completeGroupsYC(ctx, c, frame(&daemon.Group{Tag: "pre168", Items: full.Items}), nil); err != nil || c.calls != 3 {
			t.Fatal("unexpected pre-168 fallback")
		}
		t.Logf("Libbox %d/%d; opt-in, legacy, malformed data checked", live, size)
	}
}
