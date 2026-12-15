package openconnect

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-openconnect"
	"github.com/sagernet/sing/common/logger"
)

func TestYCOpenConnectManualActivationCancelsAuthentication(t *testing.T) {
	requested := make(chan struct{}, 8)
	cancelled := make(chan struct{}, 8)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested <- struct{}{}
		<-r.Context().Done()
		cancelled <- struct{}{}
	}))
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e := &Endpoint{loopContext: ctx, runtimeReady: true, statusUpdated: make(chan struct{})}
	e.logger = logger.NOP()
	e.state.Store(new(clientState))
	e.disabled.Store(true)
	e.clientOptions = openconnect.ClientOptions{
		Server:    server.URL,
		Logger:    logger.NOP(),
		TLSConfig: openconnect.ClientTLSOptions{Config: &tls.Config{InsecureSkipVerify: true}},
	}
	defer e.closeRuntimeYC()
	e.InterfaceUpdated(ctx)
	if err := e.SetEnabled(false); err != nil {
		t.Fatal(err)
	}
	if state := e.OpenConnectStatus().State; state != adapter.OpenConnectStateDisabled {
		t.Fatalf("expected disabled, got %s", state)
	}
	select {
	case <-requested:
		t.Fatal("network request while disabled")
	case <-time.After(100 * time.Millisecond):
	}
	if err := e.SetEnabled(true); err != nil {
		t.Fatal(err)
	}
	first := e.activeSession.Load()
	select {
	case <-requested:
	case <-time.After(5 * time.Second):
		t.Fatal("no auth request after activation")
	}
	if err := e.SetEnabled(false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-cancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("authentication request not cancelled")
	}
	e.InterfaceUpdated(ctx)
	if e.activeSession.Load() != nil || e.Enabled() {
		t.Fatal("disabled endpoint was restarted")
	}
	if err := e.SetEnabled(true); err != nil {
		t.Fatal(err)
	}
	if e.activeSession.Load() == first {
		t.Fatal("reused closed session")
	}
	select {
	case <-requested:
	case <-time.After(5 * time.Second):
		t.Fatal("fresh activation did not authenticate")
	}
	if err := e.SetEnabled(false); err != nil {
		t.Fatal(err)
	}
}
