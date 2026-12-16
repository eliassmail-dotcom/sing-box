package v2raygrpclite

import (
	"context"
	"runtime"
	"sync"

	"github.com/sagernet/sing/common/buf"
)

const iosMaxConcurrentGRPCStreams = 16

// streamLimiter bounds active HTTP/2 request bodies. The x/net HTTP/2 client
// allocates a scratch buffer per streaming request based on the peer's
// SETTINGS_MAX_FRAME_SIZE; gRPC-lite uses one request per proxied connection.
type streamLimiter struct {
	slots chan struct{}
}

func newStreamLimiter(capacity int) *streamLimiter {
	if capacity <= 0 {
		return nil
	}
	return &streamLimiter{slots: make(chan struct{}, capacity)}
}

func newPlatformStreamLimiter(goos string) *streamLimiter {
	if goos != "ios" {
		return nil
	}
	return newStreamLimiter(iosMaxConcurrentGRPCStreams)
}

var iosGRPCStreamLimiter = newPlatformStreamLimiter(runtime.GOOS)

func acquireGRPCStream(ctx context.Context) (func(), error) {
	if iosGRPCStreamLimiter == nil {
		return func() {}, nil
	}
	return iosGRPCStreamLimiter.acquire(ctx)
}

func (l *streamLimiter) acquire(ctx context.Context) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case l.slots <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-l.slots
			return nil, err
		}
		var once sync.Once
		return func() {
			once.Do(func() { <-l.slots })
		}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type limitedConn struct {
	*GunConn
}

func (c *limitedConn) Read(p []byte) (int, error) {
	n, err := c.GunConn.Read(p)
	if err != nil {
		_ = c.GunConn.Close()
	}
	return n, err
}

func (c *limitedConn) Write(p []byte) (int, error) {
	n, err := c.GunConn.Write(p)
	if err != nil {
		_ = c.GunConn.Close()
	}
	return n, err
}

func (c *limitedConn) WriteBuffer(buffer *buf.Buffer) error {
	err := c.GunConn.WriteBuffer(buffer)
	if err != nil {
		_ = c.GunConn.Close()
	}
	return err
}
