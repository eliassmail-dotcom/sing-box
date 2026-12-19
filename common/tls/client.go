package tls

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"strings"

	"github.com/sagernet/sing-box/common/badtls"
	"github.com/sagernet/sing-box/common/tlsspoof"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
)

var (
	errMissingServerName         = E.New("missing server_name or insecure=true")
	errRealityVerificationFailed = E.New("reality verification failed")
)

func parseTLSSpoofOptions(serverName string, options option.OutboundTLSOptions) (string, tlsspoof.Method, error) {
	spoof, method, err := tlsspoof.ParseOptions(options.Spoof, options.SpoofMethod)
	if err != nil {
		return "", 0, err
	}
	if spoof == "" {
		return "", 0, nil
	}
	if options.DisableSNI || serverName == "" || M.ParseAddr(serverName).IsValid() {
		return "", 0, E.New("`spoof` requires TLS ClientHello with SNI")
	}
	if strings.EqualFold(spoof, serverName) {
		return "", 0, E.New("`spoof` must differ from `server_name`")
	}
	return spoof, method, nil
}

func applyTLSSpoof(conn net.Conn, spoof string, method tlsspoof.Method) (net.Conn, error) {
	if spoof == "" || skipSpoofLx(conn, spoof) { // lx: SPEC 165 Я1 — no spoof without a kernel socket under detour
		return conn, nil
	}
	return tlsspoof.NewConn(conn, method, spoof)
}

func NewDialerFromOptions(dialer N.Dialer, options ClientOptions) (N.Dialer, error) {
	if !options.Options.Enabled {
		return dialer, nil
	}
	config, err := NewClientWithOptions(options)
	if err != nil {
		return nil, err
	}
	return NewDialer(dialer, config), nil
}

func NewClient(ctx context.Context, logger logger.ContextLogger, serverAddress string, options option.OutboundTLSOptions) (Config, error) {
	return NewClientWithOptions(ClientOptions{
		Context:       ctx,
		Logger:        logger,
		ServerAddress: serverAddress,
		Options:       options,
	})
}

type ClientOptions struct {
	Context              context.Context
	Logger               logger.ContextLogger
	ServerAddress        string
	Options              option.OutboundTLSOptions
	AllowEmptyServerName bool
	KTLSCompatible       bool
	DomainResolver       *option.DomainResolveOptions
	DirectResolver       bool
	DialedThroughDetour  bool
}

// applyDetourFragmentDefault enables record fragmentation when the connection is
// carried by another outbound and the config asked for no fragmentation itself.
// lx: SPEC 060; an explicit `fragment`, `record_fragment` or `finalmask_fragment`
// always wins - this only fills in the case where the user asked for nothing.
func applyDetourFragmentDefault(options *ClientOptions) {
	if !options.DialedThroughDetour {
		return
	}
	if options.Options.FinalMaskFragment != nil || options.Options.Fragment || options.Options.RecordFragment != nil {
		return // user made a choice; do not second-guess it
	}
	recordFragment := true
	options.Options.RecordFragment = &recordFragment
}

func NewClientWithOptions(options ClientOptions) (Config, error) {
	if !options.Options.Enabled {
		return nil, nil
	}
	// b49: explicit FinalMask validation; fragment wrappers need the Go TLS engine.
	if options.Options.FinalMaskFragment != nil && options.Options.Engine != "" && options.Options.Engine != C.TLSEngineGo {
		return nil, E.New("finalmask_fragment requires Go TLS engine")
	}
	applyDetourFragmentDefault(&options)
	if !options.KTLSCompatible {
		if options.Options.KernelTx {
			options.Logger.Warn("enabling kTLS TX in current scenarios will definitely reduce performance, please checkout https://sing-box.sagernet.org/configuration/shared/tls/#kernel_tx")
		}
	}
	if options.Options.KernelRx {
		options.Logger.Warn("enabling kTLS RX will definitely reduce performance, please checkout https://sing-box.sagernet.org/configuration/shared/tls/#kernel_rx")
	}
	switch options.Options.Engine {
	case "", C.TLSEngineGo:
	case C.TLSEngineApple:
		return newAppleClientLx(options) // lx: SPEC 165 — the tls.engine filter hands a handshake without a kernel socket to go
	case C.TLSEngineWindows:
		return newWindowsClient(options.Context, options.Logger, options.ServerAddress, options.Options, options.AllowEmptyServerName)
	default:
		return nil, E.New("unknown tls engine: ", options.Options.Engine)
	}
	if options.Options.Reality != nil && options.Options.Reality.Enabled {
		return newRealityClient(options.Context, options.Logger, options.ServerAddress, options.Options, options.AllowEmptyServerName)
	} else if options.Options.UTLS != nil && options.Options.UTLS.Enabled {
		return newUTLSClient(options.Context, options.Logger, options.ServerAddress, options.Options, options.AllowEmptyServerName, options.DomainResolver, options.DirectResolver)
	}
	return newSTDClient(options.Context, options.Logger, options.ServerAddress, options.Options, options.AllowEmptyServerName, options.DomainResolver, options.DirectResolver)
}

func ClientHandshake(ctx context.Context, conn net.Conn, config Config) (Conn, error) {
	ctx, stage := beginHandshakeLx(ctx, config) // lx: SPEC 139
	conn = sniffGuardConnLx(ctx, conn, config)  // lx: SPEC 060
	tlsConn, err := aTLS.ClientHandshake(ctx, conn, config)
	endHandshakeLx(ctx, stage, tlsConn, err) // lx: SPEC 139
	if err != nil {
		return nil, err
	}
	readWaitConn, err := badtls.NewReadWaitConn(tlsConn)
	if err == nil {
		return readWaitConn, nil
	} else if err != os.ErrInvalid {
		return nil, err
	}
	return tlsConn, nil
}

// DialedThroughDetour reports whether the dialer options carry a detour
// (another outbound). Transports that need detour-specific TLS behavior
// pass their DialerOptions through this rather than testing `Detour != ""`
// themselves. lx: SPEC 060.
func DialedThroughDetour(options option.DialerOptions) bool {
	return options.Detour != ""
}

type Dialer interface {
	N.Dialer
	DialTLSContext(ctx context.Context, destination M.Socksaddr) (Conn, error)
}

type defaultDialer struct {
	dialer                 N.Dialer
	config                 Config
	adaptiveRecordFragment bool
}

func NewDialer(dialer N.Dialer, config Config) Dialer {
	return &defaultDialer{dialer: dialer, config: config}
}

func (d *defaultDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if N.NetworkName(network) != N.NetworkTCP {
		return nil, os.ErrInvalid
	}
	return d.DialTLSContext(ctx, destination)
}

func (d *defaultDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, os.ErrInvalid
}

func (d *defaultDialer) DialTLSContext(ctx context.Context, destination M.Socksaddr) (Conn, error) {
	tlsConn, err := d.dialContext(ctx, destination, d.config)
	if err == nil {
		return tlsConn, nil
	}
	var echErr *tls.ECHRejectionError
	if !errors.As(err, &echErr) || len(echErr.RetryConfigList) == 0 {
		return nil, err
	}
	retryConfig := d.config.Clone()
	echTarget := retryConfig
	if kTLSConfig, isKTLS := echTarget.(*KTLSClientConfig); isKTLS {
		echTarget = kTLSConfig.Config
	}
	echConfig, isECH := echTarget.(ECHCapableConfig)
	if !isECH {
		return nil, err
	}
	echConfig.SetECHConfigList(echErr.RetryConfigList)
	return d.dialContext(ctx, destination, retryConfig)
}

func (d *defaultDialer) dialContext(ctx context.Context, destination M.Socksaddr, config Config) (Conn, error) {
	// LX experimental authenticated IP race. The resolver tries each A/AAAA
	// record with a fresh TLS config and only caches the address once the
	// ENTIRE handshake succeeds, including REALITY's proof of authenticity.
	// Ordinary profiles, IP-literal endpoints and detours use the original
	// unchanged path below. DialVerifiedTCP is deliberately optional.
	if verifiedDialer, ok := d.dialer.(interface {
		IPRaceEnabled() bool
		DialVerifiedTCP(context.Context, M.Socksaddr, func(context.Context, net.Conn) (net.Conn, error)) (net.Conn, error)
	}); ok && verifiedDialer.IPRaceEnabled() && destination.IsDomain() {
		dialVerified := verifiedDialer.DialVerifiedTCP
		if d.adaptiveRecordFragment && adaptiveFragmentContextAllowedLx(ctx) {
			if adaptive, ok := d.dialer.(interface {
				DialVerifiedTCPAdaptiveFragmentLx(context.Context, M.Socksaddr, func(context.Context, net.Conn) (net.Conn, error)) (net.Conn, error)
			}); ok {
				dialVerified = adaptive.DialVerifiedTCPAdaptiveFragmentLx
			}
		}
		verifiedConn, raceErr := dialVerified(ctx, destination,
			func(attemptCtx context.Context, raw net.Conn) (net.Conn, error) {
				// REALITY/uTLS configs contain per-handshake state. Do not
				// share it between concurrent ClientHello attempts.
				raceConfig := config.Clone()
				if d.adaptiveRecordFragment {
					applyAdaptiveFragmentModeLx(attemptCtx, raceConfig)
				}
				handshakeCtx, stage := beginHandshakeLx(attemptCtx, raceConfig)
				tlsConn, err := aTLS.ClientHandshake(handshakeCtx, raw, raceConfig)
				endHandshakeLx(handshakeCtx, stage, tlsConn, err)
				if err != nil {
					return nil, err
				}
				return tlsConn, nil
			})
		if raceErr != nil {
			// ECH rejections propagate to DialTLSContext, which retries with
			// the ECH retry config (upstream lx behavior).
			return nil, raceErr
		}
		tlsConn, ok := verifiedConn.(Conn)
		if !ok {
			_ = verifiedConn.Close()
			return nil, errors.New("tcp_concurrent: verified stream does not implement TLS Conn")
		}
		return tlsConn, nil
	}
	conn, err := d.dialer.DialContext(ctx, N.NetworkTCP, destination)
	if err != nil {
		return nil, err
	}
	// lx:begin SPEC 139 — upstream calls aTLS.ClientHandshake directly; the stage
	// helpers wrap it so tls.NewDialer users (VLESS, Trojan, VMess, WS, gRPC, DoT/DoH)
	// record the `tls` stage too, not only callers of tls.ClientHandshake.
	handshakeCtx, stage := beginHandshakeLx(ctx, config)
	conn = sniffGuardConnLx(handshakeCtx, conn, config) // lx: SPEC 060
	tlsConn, err := aTLS.ClientHandshake(handshakeCtx, conn, config)
	endHandshakeLx(handshakeCtx, stage, tlsConn, err)
	// lx:end SPEC 139
	if err != nil {
		if !errors.Is(err, errRealityVerificationFailed) {
			conn.Close()
		}
		return nil, err
	}
	return tlsConn, nil
}

func (d *defaultDialer) Upstream() any {
	return d.dialer
}
