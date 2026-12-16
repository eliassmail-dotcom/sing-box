package v2raygrpclite

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
)

func TestPlatformStreamLimiterPolicy(t *testing.T) {
	if got := newPlatformStreamLimiter("ios"); got == nil || cap(got.slots) != iosMaxConcurrentGRPCStreams {
		t.Fatalf("iOS limiter = %#v, want capacity %d", got, iosMaxConcurrentGRPCStreams)
	}
	for _, goos := range []string{"darwin", "windows", "linux"} {
		if got := newPlatformStreamLimiter(goos); got != nil {
			t.Fatalf("%s limiter = %#v, want nil", goos, got)
		}
	}
}

func TestStreamLimiterAdmissionAndRelease(t *testing.T) {
	limiter := newStreamLimiter(1)
	releaseFirst, err := limiter.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	acquired := make(chan func(), 1)
	go func() {
		release, acquireErr := limiter.acquire(context.Background())
		if acquireErr != nil {
			acquired <- nil
			return
		}
		acquired <- release
	}()

	select {
	case <-acquired:
		t.Fatal("second stream passed the concurrency limit")
	case <-time.After(25 * time.Millisecond):
	}

	releaseFirst()
	var releaseSecond func()
	select {
	case releaseSecond = <-acquired:
		if releaseSecond == nil {
			t.Fatal("second stream failed to acquire after release")
		}
	case <-time.After(time.Second):
		t.Fatal("second stream did not acquire after release")
	}
	releaseSecond()
	releaseSecond()

	releaseThird, err := limiter.acquire(context.Background())
	if err != nil {
		t.Fatalf("slot leaked after repeated release: %v", err)
	}
	releaseThird()
}

func TestStreamLimiterCancellation(t *testing.T) {
	limiter := newStreamLimiter(1)
	release, err := limiter.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer release()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := limiter.acquire(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("acquire error = %v, want context.Canceled", err)
	}

	waitCtx, stop := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer stop()
	if _, err := limiter.acquire(waitCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiting acquire error = %v, want context.DeadlineExceeded", err)
	}
}

func TestLimitedConnReadEOFReleasesSlot(t *testing.T) {
	limiter := newStreamLimiter(1)
	release, err := limiter.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	left, right := net.Pipe()
	gun := newGunConn(left, left, nil)
	gun.onClose = release
	conn := &limitedConn{GunConn: gun}
	_ = right.Close()
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("Read succeeded after peer close")
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	releaseAgain, err := limiter.acquire(ctx)
	if err != nil {
		t.Fatalf("slot not released after terminal read: %v", err)
	}
	releaseAgain()
}

func TestLimitedConnWriteErrorReleasesSlot(t *testing.T) {
	limiter := newStreamLimiter(1)
	release, err := limiter.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	left, right := net.Pipe()
	gun := newGunConn(left, left, nil)
	gun.onClose = release
	conn := &limitedConn{GunConn: gun}
	_ = right.Close()
	if _, err := conn.Write([]byte("x")); err == nil {
		t.Fatal("Write succeeded after peer close")
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	releaseAgain, err := limiter.acquire(ctx)
	if err != nil {
		t.Fatalf("slot not released after terminal write: %v", err)
	}
	releaseAgain()
}

func TestLimitedConnWriteBufferErrorReleasesSlot(t *testing.T) {
	limiter := newStreamLimiter(1)
	release, err := limiter.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	left, right := net.Pipe()
	gun := newGunConn(left, left, nil)
	gun.onClose = release
	conn := &limitedConn{GunConn: gun}
	_ = right.Close()
	buffer := buf.NewSize(16)
	_, _ = buffer.Write([]byte("x"))
	if err := conn.WriteBuffer(buffer); err == nil {
		t.Fatal("WriteBuffer succeeded after peer close")
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	releaseAgain, err := limiter.acquire(ctx)
	if err != nil {
		t.Fatalf("slot not released after terminal WriteBuffer: %v", err)
	}
	releaseAgain()
}

func TestLimitedConnConcurrentCloseReleasesOnce(t *testing.T) {
	limiter := newStreamLimiter(1)
	release, err := limiter.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	left, right := net.Pipe()
	defer right.Close()
	gun := newGunConn(left, left, nil)
	gun.onClose = release
	conn := &limitedConn{GunConn: gun}

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = conn.Close()
		}()
	}
	wg.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	releaseAgain, err := limiter.acquire(ctx)
	if err != nil {
		t.Fatalf("slot not released after concurrent Close: %v", err)
	}
	releaseAgain()
}
