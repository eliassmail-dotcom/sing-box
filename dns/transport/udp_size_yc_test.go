package transport

import (
	mDNS "github.com/miekg/dns"
	"testing"
	"time"
)

// Hold the pool lock to make the CAS-before-Reset window deterministic.
// A second query with the same EDNS size must wait for the reset.
func TestYCUDPSizeUpdateWaitsForReset(t *testing.T) {
	server := lxServeUDPDNS(t, 0, 0)
	transport := lxNewUDPTransport(t, server)
	pool := transport.multiplexer.connection
	pool.access.Lock()
	locked := true
	defer func() {
		if locked {
			pool.access.Unlock()
		}
	}()
	first, second := make(chan struct{}), make(chan struct{})
	go func() {
		transport.updateUDPSize(lxQuery("example.com.", mDNS.TypeA, 4096))
		close(first)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for transport.udpSize.Load() != 4096 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if transport.udpSize.Load() != 4096 {
		t.Fatal("resize never reached pool reset")
	}
	go func() {
		transport.updateUDPSize(lxQuery("example.com.", mDNS.TypeAAAA, 4096))
		close(second)
	}()
	select {
	case <-second:
		t.Fatal("second query escaped before pool reset")
	case <-time.After(30 * time.Millisecond):
	}
	pool.access.Unlock()
	locked = false
	for _, done := range []chan struct{}{first, second} {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("resize did not finish")
		}
	}
	if a, aaaa := lxExchangePair(transport, 5*time.Second, 4096, true); a != nil || aaaa != nil {
		t.Fatalf("after resize: A=%v AAAA=%v", a, aaaa)
	}
}
