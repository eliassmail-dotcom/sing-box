package openconnect

import (
	"context"
	"net"
	"os"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/interrupt"
	openconnecttransport "github.com/sagernet/sing-box/transport/openconnect"
	"github.com/sagernet/sing-openconnect"
	E "github.com/sagernet/sing/common/exceptions"
)

var (
	_ adapter.EndpointToggle    = (*Endpoint)(nil)
	_ adapter.IdleStateReporter = (*Endpoint)(nil)
)

// Every activation owns its own client, context and connection group. Close,
// rather than Suspend, cancels authentication that is still in flight.
type endpointSessionYC struct {
	client      *openconnect.Client
	ctx         context.Context
	cancel      context.CancelFunc
	connections *interrupt.Group
	loops       sync.WaitGroup
}

func (e *Endpoint) sessionCurrent(session *endpointSessionYC) bool {
	return session != nil && !e.disabled.Load() && e.activeSession.Load() == session
}

func (e *Endpoint) clientReadyYC() bool {
	session := e.activeSession.Load()
	return e.sessionCurrent(session) && session.client.Ready()
}

func (e *Endpoint) Enabled() bool {
	return !e.disabled.Load()
}

func (e *Endpoint) IdleState() adapter.IdleState {
	if e.disabled.Load() {
		return adapter.IdleState{State: adapter.EndpointStateDisabled}
	}
	if e.activeSession.Load() == nil {
		return adapter.IdleState{State: adapter.EndpointStateDown}
	}
	return adapter.IdleState{State: adapter.EndpointStateUp}
}

func (e *Endpoint) SetEnabled(enabled bool) error {
	e.runtimeAccess.Lock()
	defer e.runtimeAccess.Unlock()
	if e.runtimeClosed || !e.runtimeReady {
		return os.ErrClosed
	}
	if e.systemDevice {
		return E.New("openconnect: runtime switching requires a userspace endpoint")
	}
	if enabled {
		if e.activeSession.Load() != nil {
			return nil
		}
		return e.startRuntimeYC()
	}
	return e.stopRuntimeYC(true)
}

// Caller holds runtimeAccess; no device or status lock is held while closing a
// client. Configuration callbacks check their exact generation under stateAccess.
func (e *Endpoint) startRuntimeYC() error {
	ctx, cancel := context.WithCancel(e.loopContext)
	session := &endpointSessionYC{ctx: ctx, cancel: cancel, connections: interrupt.NewGroup()}
	options := e.clientOptions
	options.Context = ctx
	if options.Token != nil && options.Token.Mode == openconnect.TokenModeHOTP {
		token := *options.Token
		token.Counter = e.hotpCounter.Load()
		options.Token = &token
	}
	options.OnTunnelConfiguration = func(event openconnect.TunnelConfigurationEvent) error {
		return e.handleTunnelConfiguration(session, event)
	}
	client, err := openconnect.NewClient(options)
	if err != nil {
		cancel()
		return err
	}
	session.client = client
	e.statusAccess.Lock()
	e.terminalError = ""
	e.statusAccess.Unlock()
	e.stateAccess.Lock()
	e.updateState(func(state *clientState) {
		state.started = true
		state.tunnelConfigured = false
	})
	e.stateAccess.Unlock()
	e.activeSession.Store(session)
	e.disabled.Store(false)
	if err = client.Start(); err != nil {
		_ = e.stopRuntimeYC(!e.systemDevice)
		return err
	}
	session.loops.Go(func() { e.readLoop(session) })
	session.loops.Go(func() { e.watchAuthForms(session) })
	session.loops.Go(func() { e.watchActiveTransport(session) })
	e.notifyStatusUpdated()
	return nil
}

func (e *Endpoint) stopRuntimeYC(resetDevice bool) error {
	e.disabled.Store(true)
	session := e.activeSession.Swap(nil)
	if session == nil {
		e.notifyStatusUpdated()
		return nil
	}
	e.stateAccess.Lock()
	e.updateState(func(state *clientState) {
		state.started = false
		state.tunnelConfigured = false
		state.localAddresses = nil
		state.tunnelInfo = adapter.OpenConnectTunnelInfo{}
		// Keep learned routeSet/preferredDomains/configuration: the disabled
		// tunnel must reject previously learned destinations, not reroute them.
	})
	e.stateAccess.Unlock()
	session.cancel()
	session.connections.Interrupt(true)
	err := session.client.Close()
	session.loops.Wait()
	if resetDevice && e.deviceStarted {
		err = E.Errors(err, e.device.UpdateConfiguration(openconnecttransport.Configuration{}))
	}
	e.statusAccess.Lock()
	e.terminalError = ""
	e.notifyStatusUpdatedLocked()
	e.statusAccess.Unlock()
	return err
}

func (e *Endpoint) closeRuntimeYC() error {
	e.runtimeAccess.Lock()
	defer e.runtimeAccess.Unlock()
	e.runtimeClosed = true
	return e.stopRuntimeYC(false)
}

func (e *Endpoint) trackConnYC(session *endpointSessionYC, conn net.Conn, err error) (net.Conn, error) {
	if err != nil {
		return nil, err
	}
	conn = session.connections.NewConn(conn, true)
	if !e.sessionCurrent(session) {
		conn.Close()
		return nil, os.ErrClosed
	}
	return conn, nil
}

func (e *Endpoint) trackPacketConnYC(session *endpointSessionYC, conn net.PacketConn, err error) (net.PacketConn, error) {
	if err != nil {
		return nil, err
	}
	conn = session.connections.NewPacketConn(conn, true)
	if !e.sessionCurrent(session) {
		conn.Close()
		return nil, os.ErrClosed
	}
	return conn, nil
}
