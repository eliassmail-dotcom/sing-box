package finalmask

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/sagernet/sing-box/common/finalmask/sudoku"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/crypto/blake2b"
)

const (
	udpWireLimit   = 4096
	salamanderSalt = 8
)

type UDPChain struct{ masks []udpMask }
type udpMask struct {
	password           []byte
	geckoMin, geckoMax int
	noise              *udpNoiseConfig
	header             *udpHeaderConfig
	sudoku             *sudoku.Mask
	legacy             *udpLegacyConfig
	xdns               *xdnsConfig
	xicmp              *xicmpConfig
	realm              *realmConfig
	hop                *udpHopConfig
}
type salamanderSettings struct {
	Password   string          `json:"password"`
	PacketSize json.RawMessage `json:"packetSize,omitempty"`
}

// NewUDPChain validates the supported client subset. Reject unsupported
// variants rather than silently connecting without a required server mask.
func NewUDPChain(opts []option.LXFinalMaskUDPMaskOptions) (*UDPChain, error) {
	if len(opts) == 0 {
		return nil, nil
	}
	if len(opts) > 3 {
		return nil, errors.New("finalmask_udp: at most three masks")
	}
	c := &UDPChain{}
	seen := make(map[string]bool)
	for i, o := range opts {
		if seen[o.Type] {
			return nil, fmt.Errorf("finalmask_udp[%d]: duplicate mask", i)
		}
		seen[o.Type] = true
		var m udpMask
		switch o.Type {
		case "salamander":
			var settings salamanderSettings
			if err := decodeMaskSettings(o.Settings, &settings); err != nil {
				return nil, err
			}
			if len(settings.Password) < 4 || len(settings.Password) > 1024 {
				return nil, errors.New("finalmask_udp: salamander password length must be 4-1024 bytes")
			}
			lo, hi, err := headerRange(settings.PacketSize, 0, 0, 2048)
			if err != nil || (hi > 0 && lo == 0) {
				return nil, errors.New("finalmask_udp: invalid gecko packetSize")
			}
			m.password = []byte(settings.Password)
			m.geckoMin, m.geckoMax = lo, hi
		case "udphop":
			if len(opts) != 1 {
				return nil, errors.New("UDP Hop composition not validated")
			}
			cfg, err := compileUDPHop(o.Settings)
			if err != nil {
				return nil, fmt.Errorf("finalmask_udp[%d]: %w", i, err)
			}
			m.hop = cfg
		case "realm":
			if len(opts) != 1 {
				return nil, errors.New("Realm composition not validated")
			}
			cfg, err := compileRealm(o.Settings)
			if err != nil {
				return nil, fmt.Errorf("finalmask_udp[%d]: %w", i, err)
			}
			m.realm = cfg
		case "xicmp":
			if len(opts) != 1 {
				return nil, errors.New("XICMP composition not validated")
			}
			cfg, err := compileXICMP(o.Settings)
			if err != nil {
				return nil, fmt.Errorf("finalmask_udp[%d]: %w", i, err)
			}
			m.xicmp = cfg
		case "xdns":
			if len(opts) != 1 {
				return nil, errors.New("XDNS composition not validated")
			}
			cfg, err := compileXDNS(o.Settings)
			if err != nil {
				return nil, fmt.Errorf("finalmask_udp[%d]: %w", i, err)
			}
			m.xdns = cfg
		case "mkcp-legacy":
			if len(opts) != 1 {
				return nil, errors.New("UDP mkcp-legacy composition not validated")
			}
			cfg, err := compileUDPLegacy(o.Settings)
			if err != nil {
				return nil, fmt.Errorf("finalmask_udp[%d]: %w", i, err)
			}
			m.legacy = cfg
		case "sudoku":
			if len(opts) != 1 {
				return nil, errors.New("UDP sudoku composition not validated")
			}
			var settings sudoku.Config
			if err := decodeMaskSettings(o.Settings, &settings); err != nil {
				return nil, err
			}
			mask, err := sudoku.New(&settings)
			if err != nil {
				return nil, fmt.Errorf("finalmask_udp[%d]: %w", i, err)
			}
			m.sudoku = mask
		case "header-custom":
			cfg, err := compileUDPHeader(o.Settings)
			if err != nil {
				return nil, fmt.Errorf("finalmask_udp[%d]: %w", i, err)
			}
			if cfg.standalone && len(opts) != 1 {
				return nil, errors.New("UDP header-custom standalone mask combinations not validated")
			}
			m.header = cfg
		case "noise":
			cfg, err := compileUDPNoise(o.Settings)
			if err != nil {
				return nil, fmt.Errorf("finalmask_udp[%d]: %w", i, err)
			}
			m.noise = cfg
		default:
			return nil, fmt.Errorf("finalmask_udp[%d]: unsupported mask %q", i, o.Type)
		}
		c.masks = append(c.masks, m)
	}
	return c, nil
}

// First configured entry is outermost, as in the Xray wrapper stack.
func (c *UDPChain) WrapConnected(raw net.Conn) net.Conn {
	if c == nil {
		return raw
	}
	conn := raw
	for i := len(c.masks) - 1; i >= 0; i-- {
		m := c.masks[i]
		if m.hop != nil {
			continue
		} // already wrapped by DialCarrier
		if m.realm != nil {
			continue
		} // already wrapped by DialCarrier
		if m.xicmp != nil {
			continue
		} // already wrapped by DialCarrier
		if m.xdns != nil {
			if m.xdns.network == "tcp" && len(m.xdns.alternates) == 0 {
				conn = newXDNSTCPConn(conn)
			}
			conn = newXDNSConn(conn, m.xdns)
			continue
		}
		if m.legacy != nil {
			conn = &udpLegacyConn{Conn: conn, config: m.legacy}
			continue
		}
		if m.sudoku != nil {
			conn = m.sudoku.WrapUDP(conn)
			continue
		}
		if m.noise != nil {
			conn = newUDPNoiseConn(conn, m.noise)
			continue
		}
		if m.header != nil {
			if m.header.standalone {
				conn = newUDPStandaloneConn(conn, m.header)
			} else {
				conn = &udpHeaderConn{Conn: conn, config: m.header}
			}
			continue
		}
		conn = &salamanderUDPConn{Conn: conn, password: m.password}
		if m.geckoMax > 0 {
			conn = &geckoUDPConn{Conn: conn, minPkt: m.geckoMin, maxPkt: m.geckoMax}
		}
	}
	return conn
}

type salamanderUDPConn struct {
	net.Conn
	password        []byte
	readMu, writeMu sync.Mutex
	rbuf            [udpWireLimit + 1]byte
	wbuf            [udpWireLimit]byte
}

func salamanderXOR(password, salt, src, dst []byte) {
	var input [1024 + salamanderSalt]byte
	n := copy(input[:], password)
	copy(input[n:], salt)
	key := blake2b.Sum256(input[:n+salamanderSalt])
	for i, b := range src {
		dst[i] = b ^ key[i%len(key)]
	}
}

func (c *salamanderUDPConn) Write(p []byte) (int, error) {
	if len(p) > udpWireLimit-salamanderSalt {
		return 0, errors.New("finalmask_udp: datagram too large")
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	wire := c.wbuf[:len(p)+salamanderSalt]
	if _, err := rand.Read(wire[:salamanderSalt]); err != nil {
		return 0, err
	}
	salamanderXOR(c.password, wire[:salamanderSalt], p, wire[salamanderSalt:])
	n, err := c.Conn.Write(wire)
	if err != nil {
		return 0, err
	}
	if n != len(wire) {
		return 0, io.ErrShortWrite
	}
	return len(p), nil
}

func (c *salamanderUDPConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for {
		n, err := c.Conn.Read(c.rbuf[:])
		if err != nil {
			return 0, err
		}
		if n <= salamanderSalt || n > udpWireLimit {
			continue
		}
		body := c.rbuf[salamanderSalt:n]
		salamanderXOR(c.password, c.rbuf[:salamanderSalt], body, body)
		return copy(p, body), nil
	}
}

// DialDestination replaces the carrier destination only for XDNS. The
// caller still uses its own configured dialer, preserving detours and policy.
func (c *UDPChain) DialDestination(server M.Socksaddr) M.Socksaddr {
	if c != nil && len(c.masks) == 1 && c.masks[0].xdns != nil {
		return c.masks[0].xdns.resolver
	}
	return server
}
func (c *UDPChain) ReplacesCarrier() bool {
	return c != nil && len(c.masks) == 1 && (c.masks[0].xdns != nil || c.masks[0].xicmp != nil || c.masks[0].realm != nil || c.masks[0].hop != nil)
}

// DialNetwork is the underlying carrier protocol, not the QUIC protocol.
func (c *UDPChain) DialNetwork() string {
	if c.ReplacesCarrier() {
		if c.masks[0].realm != nil || c.masks[0].hop != nil {
			return "udp"
		}
		if c.masks[0].xicmp != nil {
			return "icmp"
		}
		return c.masks[0].xdns.network
	}
	return "udp"
}

func (c *UDPChain) DialCarrier(ctx context.Context, dialer N.Dialer, server M.Socksaddr) (net.Conn, error) {
	if c.ReplacesCarrier() && c.masks[0].hop != nil {
		return dialUDPHop(ctx, dialer, server, c.masks[0].hop)
	}
	if c.ReplacesCarrier() && c.masks[0].realm != nil {
		return dialRealm(ctx, dialer, c.masks[0].realm, nil)
	}
	if c.ReplacesCarrier() && c.masks[0].xicmp != nil {
		return dialXICMP(ctx, dialer, server, c.masks[0].xicmp)
	}
	if c.ReplacesCarrier() && len(c.masks[0].xdns.alternates) > 0 {
		return newXDNSMultiConn(ctx, dialer, c.masks[0].xdns)
	}
	if c.ReplacesCarrier() && c.masks[0].xdns.network == "https" {
		return newXDNSDoHConn(ctx, dialer, c.masks[0].xdns), nil
	}
	return dialer.DialContext(ctx, c.DialNetwork(), c.DialDestination(server))
}
