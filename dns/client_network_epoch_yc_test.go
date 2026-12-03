//go:build with_lx_command

package dns

import (
	"context"
	"testing"
	"time"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/stretchr/testify/require"
)

func TestNetworkResetDetachesPendingDNS_LX(t *testing.T) {
	client, transport := freshTestClient()
	ctx := context.Background()
	query := new(mDNS.Msg).SetQuestion("epoch.example.", mDNS.TypeA)
	options := adapter.DNSQueryOptions{Timeout: time.Second}
	old, _, status, err := client.beginExchange(ctx, transport, query, options, nil, false)
	require.NoError(t, err)
	require.Equal(t, exchangeReady, status)
	defer old.release()
	_, _, status, _ = client.beginExchange(ctx, transport, query, options, nil, false)
	require.Equal(t, exchangeWait, status)
	client.resetExchangeGeneration()
	during, _, status, err := client.beginExchange(ctx, transport, query, options, nil, false)
	require.NoError(t, err)
	require.Equal(t, exchangeReady, status)
	defer during.release()
	client.resetExchangeGeneration()
	current, _, status, err := client.beginExchange(ctx, transport, query, options, nil, false)
	require.NoError(t, err)
	require.Equal(t, exchangeReady, status)
	defer current.release()
	old.release()
	during.release()
	_, _, status, _ = client.beginExchange(ctx, transport, query, options, nil, false)
	require.Equal(t, exchangeWait, status, "old generation cannot delete current pending lock")
}
