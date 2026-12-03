package lxsniffguard

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
)

func TestCanceledDialDoesNotPoisonPath_LX(t *testing.T) {
	g, clock := newTestGuard(t, nil)
	n := g.Node("cover")
	for i := 0; i < 8; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		calls := 0
		err := n.Dial(ctx, func(ctx context.Context) error {
			calls++
			require.False(t, AttemptFromContext(ctx).Decide(ProtoTLS, pathDirect, true).Protect)
			cancel()
			return fmt.Errorf("dial withdrawn: %w", context.Canceled)
		})
		require.ErrorIs(t, err, context.Canceled)
		require.Equal(t, 1, calls)
		require.Nil(t, n.pending)
	}
	decisions, err := dial(n, ProtoTLS, pathDirect, alive)
	require.NoError(t, err)
	require.Equal(t, []bool{false}, decisions)
	require.Equal(t, option.LXSniffGuardClean, stateOf(g, ProtoTLS, pathDirect))
	_, err = dial(n, ProtoTLS, pathDirect, deadSilent)
	require.Error(t, err)
	clock.Advance(time.Second)
	pair := n.pending
	require.NotNil(t, pair)
	ctx, cancel := context.WithCancel(context.Background())
	err = n.Dial(ctx, func(ctx context.Context) error {
		require.True(t, AttemptFromContext(ctx).Decide(ProtoTLS, pathDirect, true).Protect)
		cancel()
		return context.Canceled
	})
	require.ErrorIs(t, err, context.Canceled)
	require.Same(t, pair, n.pending)
	require.False(t, pair.taken)
	decisions, err = dial(n, ProtoTLS, pathDirect, alive)
	require.NoError(t, err)
	require.Equal(t, []bool{true}, decisions)
	require.Equal(t, option.LXSniffGuardSuspect, stateOf(g, ProtoTLS, pathDirect))
}
