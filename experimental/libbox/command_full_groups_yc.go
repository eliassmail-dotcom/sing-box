package libbox

import (
	"context"
	"time"

	"github.com/sagernet/sing-box/daemon"
	E "github.com/sagernet/sing/common/exceptions"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/types/known/emptypb"
)

const fullGroupsKeyYC = "x-yc-full-groups"

func fullGroupsContextYC(ctx context.Context) context.Context {
	return metadata.AppendToOutgoingContext(ctx, fullGroupsKeyYC, "1")
}

// GetFullGroups is the pull equivalent of CommandClientOptions.FullGroups.
// GetGroups stays lean for existing clients.
func (c *CommandClient) GetFullGroups() (OutboundGroupIterator, error) {
	return callWithResult(c, func(ctx context.Context, client daemon.StartedServiceClient) (OutboundGroupIterator, error) {
		var header metadata.MD
		groups, err := client.GetGroups(fullGroupsContextYC(ctx), &emptypb.Empty{}, grpc.Header(&header))
		if err != nil {
			return nil, err
		}
		if err = completeGroupsYC(ctx, client, groups, header); err != nil {
			return nil, err
		}
		return outboundGroupIteratorFromGRPC(groups), nil
	})
}

// A pre-168 server has no counts and sends the complete list. Older 168
// servers ignore the request header. Pull even their small counted groups:
// the preview moves the selected node to the front, breaking manual order.
// Fail closed on a reload or malformed reply. Never join two generations
// item by item or overwrite a fresh failure with a stale preview success.
func completeGroupsYC(ctx context.Context, client daemon.StartedServiceClient, groups *daemon.Groups, header metadata.MD) error {
	ack := header.Get(fullGroupsKeyYC)
	full := len(ack) == 1 && ack[0] == "1"
	if !full {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
	}
	for i, g := range groups.Group {
		if !full && g.ItemsTotal > 0 {
			detail, err := client.GetGroup(ctx, &daemon.GetGroupRequest{Tag: g.Tag})
			if err != nil {
				return err
			}
			if detail == nil || detail.Tag != g.Tag || detail.Type != g.Type || detail.ItemsTotal != g.ItemsTotal {
				return E.New("group changed during snapshot")
			}
			groups.Group[i], g = detail, detail
		}
		if g.ItemsTotal != 0 && int(g.ItemsTotal) != len(g.Items) {
			return E.New("incomplete group")
		}
	}
	return nil
}
