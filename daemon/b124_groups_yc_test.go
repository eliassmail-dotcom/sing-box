//go:build with_lx_command

package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

type b124Probe struct {
	listedOutbound
	addr  string
	fail  bool
	dials atomic.Int32
}

func (n *b124Probe) Network() []string { return []string{"tcp", "udp"} }

func (n *b124Probe) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	n.dials.Add(1)
	if n.fail {
		return nil, errors.New("injected dial failure")
	}
	time.Sleep(2 * time.Millisecond)
	return (&net.Dialer{}).DialContext(ctx, "tcp", n.addr)
}

func TestB124ProbeSnapshotAndCycle(t *testing.T) {
	for _, size := range []int{40, 160} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			var hits atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				w.WriteHeader(http.StatusNoContent)
			}))
			defer server.Close()
			manager := &listingOutboundManager{}
			history := urltest.NewHistoryStorage()
			ctx := service.ContextWithPtr(context.Background(), history)
			ctx = service.ContextWith[adapter.OutboundManager](ctx, manager)
			var tags []string
			var nodes []*b124Probe
			for i := range size {
				tag := fmt.Sprintf("n%03d", i)
				node := &b124Probe{listedOutbound: listedOutbound{tag: tag}, addr: server.Listener.Addr().String(), fail: i >= 2 && i < 7}
				nodes = append(nodes, node)
				manager.outbounds = append(manager.outbounds, node)
				tags = append(tags, tag)
				if node.fail {
					history.StoreURLTestHistory(tag, &adapter.URLTestHistory{Time: time.Now(), Delay: 123})
				}
			}
			out, err := group.NewURLTest(ctx, nil, log.NewNOPFactory().NewLogger("test"), "base", option.URLTestOutboundOptions{Outbounds: tags, URL: server.URL})
			if err != nil {
				t.Fatal(err)
			}
			base := out.(*group.URLTest)
			manager.outbounds = append(manager.outbounds, base)
			if err = base.Start(adapter.StartStateStart, nil); err != nil {
				t.Fatal(err)
			}
			s := &StartedService{
				serviceStatus: &ServiceStatus{Status: ServiceStatus_STARTED},
				instance:      &Instance{ctx: ctx, outboundManager: manager, urlTestHistoryStorage: history},
			}
			result, err := base.URLTest(ctx)
			if err != nil || len(result) != size-5 || int(hits.Load()) < size-5 {
				t.Fatalf("real URLTest: err=%v answers=%d HTTP=%d", err, len(result), hits.Load())
			}
			lean, err := s.GetGroups(ctx, &emptypb.Empty{})
			if err != nil {
				t.Fatal(err)
			}
			fullCtx := metadata.NewIncomingContext(ctx, metadata.Pairs("x-yc-full-groups", "1"))
			full, err := s.GetGroups(fullCtx, &emptypb.Empty{})
			if err != nil {
				t.Fatal(err)
			}
			detail, err := s.GetGroup(ctx, &GetGroupRequest{Tag: "base"})
			if err != nil {
				t.Fatal(err)
			}
			summary := groupByTag(t, lean, "base")
			graph := groupByTag(t, full, "base")
			if len(summary.Items) != 10 || int(summary.ItemsTotal) != size || len(graph.Items) != size || len(detail.Items) != size {
				t.Fatalf("preview=%d total=%d graph=%d detail=%d", len(summary.Items), summary.ItemsTotal, len(graph.Items), len(detail.Items))
			}
			positive := 0
			for _, item := range summary.Items {
				if item.UrlTestTime > 0 {
					positive++
				}
			}
			if positive != 5 || graph.CheckRunning || graph.LastCheckTime == 0 {
				t.Fatalf("preview positive=%d, running=%v last=%d", positive, graph.CheckRunning, graph.LastCheckTime)
			}
			for i, node := range nodes {
				item := graph.Items[i]
				delay, ok := result[node.tag]
				record := history.LoadURLTestHistory(node.tag)
				if node.dials.Load() < 1 || ok == node.fail || ok != (record != nil) || item.Tag != node.tag ||
					(item.UrlTestTime > 0) != ok || item.UrlTestDelay != int32(delay) ||
					item.UrlTestTime != detail.Items[i].UrlTestTime || item.UrlTestDelay != detail.Items[i].UrlTestDelay {
					t.Fatalf("incorrect probe projection at %d: %+v", i, item)
				}
			}
			before := graph.Selected
			if _, err = s.SelectOutbound(ctx, &SelectOutboundRequest{GroupTag: "base", OutboundTag: group.LXNextNodeTag}); err != nil {
				t.Fatal(err)
			}
			after := base.Selected("tcp").Tag()
			if before == "" || before == after || history.LoadURLTestHistory(after) == nil {
				t.Fatalf("bad next-node selection: %q -> %q", before, after)
			}
			if _, err = s.SelectOutbound(ctx, &SelectOutboundRequest{GroupTag: "base", OutboundTag: tags[0]}); status.Code(err) != codes.InvalidArgument {
				t.Fatalf("plain selection on urltest: %v", err)
			}
			t.Logf("HTTP 204=%d nodes=%d preview=10/%d live=%d/%d history=detail=full, cycle %s -> %s", hits.Load(), size, positive, len(result), size, before, after)
		})
	}
}
