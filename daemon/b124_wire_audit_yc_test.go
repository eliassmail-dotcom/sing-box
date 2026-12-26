//go:build with_lx_command

package daemon

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing/service"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

// Over real local gRPC. No pre-populated successful history, external
// subscription, device access or network destinations.
func TestB124WireAudit(t *testing.T) {
	legacy := os.Getenv("AUDIT_BASELINE") == "123"
	for _, size := range []int{40, 160} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))
			defer httpServer.Close()
			manager := &listingOutboundManager{}
			history := urltest.NewHistoryStorage()
			ctx = service.ContextWithPtr(ctx, history)
			ctx = service.ContextWith[adapter.OutboundManager](ctx, manager)
			var tags []string
			for i := range size {
				tag := fmt.Sprintf("n%03d", i)
				node := &b124Probe{listedOutbound: listedOutbound{tag: tag}, addr: httpServer.Listener.Addr().String(), fail: i >= 2 && i < 7}
				manager.outbounds = append(manager.outbounds, node)
				tags = append(tags, tag)
			}
			out, err := group.NewURLTest(ctx, nil, log.NewNOPFactory().NewLogger("test"), "pool", option.URLTestOutboundOptions{Outbounds: tags, URL: httpServer.URL})
			if err != nil {
				t.Fatal(err)
			}
			base := out.(*group.URLTest)
			manager.outbounds = append(manager.outbounds, base)
			if err = base.Start(adapter.StartStateStart, nil); err != nil {
				t.Fatal(err)
			}
			s := NewStartedService(ServiceOptions{Context: ctx, LogMaxLines: 16})
			defer s.Close()
			s.serviceStatus = &ServiceStatus{Status: ServiceStatus_STARTED}
			s.instance = &Instance{ctx: ctx, outboundManager: manager, urlTestHistoryStorage: history}
			history.AddUpdateHook(s.urlTestSubscriber)
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			server := grpc.NewServer()
			RegisterStartedServiceServer(server, s)
			go server.Serve(ln)
			defer server.Stop()
			conn, err := grpc.NewClient(ln.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			client := NewStartedServiceClient(conn)
			fullCtx := metadata.AppendToOutgoingContext(ctx, "x-yc-full-groups", "1")
			stream, err := client.SubscribeGroups(fullCtx, &emptypb.Empty{})
			if err != nil {
				t.Fatal(err)
			}
			md, err := stream.Header()
			if err != nil || (len(md.Get("x-yc-full-groups")) > 0) == legacy {
				t.Fatalf("stream negotiation: %v %v", md, err)
			}
			first, err := stream.Recv()
			if err != nil {
				t.Fatal(err)
			}
			wanted := size
			if legacy {
				wanted = 10
			}
			if len(groupByTag(t, first, "pool").Items) != wanted {
				t.Fatal("wrong initial stream length")
			}
			if _, err = client.URLTest(ctx, &URLTestRequest{OutboundTag: "pool"}); err != nil {
				t.Fatal(err)
			}
			positive := func(g *Group) int {
				count := 0
				for _, item := range g.Items {
					if item.UrlTestTime > 0 {
						count++
					}
				}
				return count
			}
			for {
				frame, err := stream.Recv()
				if err != nil {
					t.Fatal(err)
				}
				g := groupByTag(t, frame, "pool")
				if len(g.Items) != wanted {
					t.Fatal("short update")
				}
				if legacy && positive(g) == 5 || !legacy && !g.CheckRunning && g.LastCheckTime > 0 && positive(g) == size-5 {
					break
				}
			}
			detail, err := client.GetGroup(ctx, &GetGroupRequest{Tag: "pool"})
			if err != nil || positive(detail) != size-5 {
				t.Fatalf("detail mismatch: %v", err)
			}
			plain, err := client.GetGroups(ctx, &emptypb.Empty{})
			if err != nil || positive(groupByTag(t, plain, "pool")) != 5 {
				t.Fatalf("default list changed: %v", err)
			}
			var header metadata.MD
			pull, err := client.GetGroups(fullCtx, &emptypb.Empty{}, grpc.Header(&header))
			if err != nil || (len(header.Get("x-yc-full-groups")) > 0) == legacy || len(groupByTag(t, pull, "pool").Items) != wanted {
				t.Fatalf("pull mismatch: %v", err)
			}
			_, err = client.SelectOutbound(ctx, &SelectOutboundRequest{GroupTag: "pool", OutboundTag: group.LXNextNodeTag})
			if legacy {
				if status.Code(err) != codes.InvalidArgument {
					t.Fatalf("B123 defect not reproduced: %v", err)
				}
				t.Logf("B123 defect reproduced: stream 5/10, detail %d/%d, next-node InvalidArgument", size-5, size)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			after, err := client.GetGroup(ctx, &GetGroupRequest{Tag: "pool"})
			if err != nil || after.Selected == detail.Selected {
				t.Fatalf("next-node no effect: %v", err)
			}
			tail := tags[size-1]
			if tail == after.Selected {
				tail = tags[size-2]
			}
			history.DeleteURLTestHistory(tail)
			for {
				frame, err := stream.Recv()
				if err != nil {
					t.Fatal(err)
				}
				g := groupByTag(t, frame, "pool")
				if positive(g) == size-6 && g.Selected == after.Selected {
					break
				}
			}
			t.Logf("B124 stream/pull/detail %d/%d, lean default 5/10, next-node OK, tail deletion observed %d/%d", size-5, size, size-6, size)
		})
	}
}
