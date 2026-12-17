//go:build with_lx_command

package daemon

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	boxservice "github.com/sagernet/sing-box/adapter/service"
	boxDNS "github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/dns/transport/fakeip"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// lx: SEC-002 — FakeIP HTTPS/SVCB address hints.
//
// A fakeip server answers A/AAAA only, so the HTTPS query for the same domain
// is served by another DNS server and carries the real ipv4hint/ipv6hint.
// WebKit connects to those hints and bypasses the fake-IP domain routing
// (SagerNet/sing-box#4798). For a domain whose A query is routed to fakeip the
// hints must not reach the client; other parameters and other domains stay.

// sec002DNSServer answers a legal HTTPS record with both hints and ALPN for
// every A/AAAA/HTTPS/SVCB query on a loopback UDP port.
func sec002DNSServer(t *testing.T) string {
	t.Helper()
	handler := dns.HandlerFunc(func(writer dns.ResponseWriter, request *dns.Msg) {
		response := new(dns.Msg)
		response.SetReply(request)
		question := request.Question[0]
		var text string
		switch question.Qtype {
		case dns.TypeA:
			text = question.Name + " 300 IN A 192.0.2.10"
		case dns.TypeAAAA:
			text = question.Name + " 300 IN AAAA 2001:db8::10"
		case dns.TypeHTTPS:
			text = question.Name + " 300 IN HTTPS 1 . alpn=h2,h3 ipv4hint=192.0.2.10 ipv6hint=2001:db8::10"
		case dns.TypeSVCB:
			text = question.Name + " 300 IN SVCB 1 . alpn=h2 ipv4hint=192.0.2.10"
		}
		if text == "" {
			response.Rcode = dns.RcodeNameError
		} else if record, err := dns.NewRR(text); err == nil {
			response.Answer = []dns.RR{record}
		} else {
			response.Rcode = dns.RcodeServerFailure
		}
		_ = writer.WriteMsg(response)
	})
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &dns.Server{PacketConn: packetConn, Handler: handler}
	go server.ActivateAndServe()
	t.Cleanup(func() { server.Shutdown() })
	return packetConn.LocalAddr().String()
}

// sec002Router starts a box whose fake.test address queries go to fakeip,
// corp.test address queries go to a separate ordinary server, and every other
// query (HTTPS included) goes to the final ordinary server.
func sec002Router(t *testing.T) adapter.DNSRouter {
	t.Helper()
	address := sec002DNSServer(t)
	host, port, err := net.SplitHostPort(address)
	require.NoError(t, err)
	outboundRegistry := outbound.NewRegistry()
	direct.RegisterOutbound(outboundRegistry)
	dnsRegistry := boxDNS.NewTransportRegistry()
	transport.RegisterUDP(dnsRegistry)
	fakeip.RegisterTransport(dnsRegistry)
	ctx := box.Context(context.Background(), inbound.NewRegistry(), outboundRegistry, endpoint.NewRegistry(), dnsRegistry, boxservice.NewRegistry(), certificate.NewRegistry())
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(`{
		"log": {"disabled": true},
		"dns": {
			"servers": [
				{"type": "udp", "tag": "remote", "server": "`+host+`", "server_port": `+port+`},
				{"type": "udp", "tag": "corp", "server": "`+host+`", "server_port": `+port+`},
				{"type": "fakeip", "tag": "fake", "inet4_range": "198.18.0.0/15", "inet6_range": "2001:2::/48"}
			],
			"rules": [
				{"domain": "fake.test", "query_type": ["A", "AAAA"], "server": "fake"},
				{"domain": "corp.test", "query_type": ["A", "AAAA"], "server": "corp"}
			],
			"final": "remote"
		},
		"outbounds": [{"type": "direct", "tag": "direct"}]
	}`))
	require.NoError(t, err)
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	t.Cleanup(func() { instance.Close() })
	router := service.FromContext[adapter.DNSRouter](ctx)
	require.NotNil(t, router)
	return router
}

func sec002Exchange(t *testing.T, router adapter.DNSRouter, name string, questionType uint16) *dns.Msg {
	t.Helper()
	message := new(dns.Msg)
	message.SetQuestion(name, questionType)
	ctx, cancel := context.WithTimeout(adapter.WithContext(context.Background(), &adapter.InboundContext{}), 5*time.Second)
	defer cancel()
	response, err := router.Exchange(ctx, message, adapter.DNSQueryOptions{})
	require.NoError(t, err)
	require.NotNil(t, response)
	return response
}

func sec002SVCB(t *testing.T, response *dns.Msg) *dns.SVCB {
	t.Helper()
	for _, answer := range response.Answer {
		switch record := answer.(type) {
		case *dns.HTTPS:
			return &record.SVCB
		case *dns.SVCB:
			return record
		}
	}
	t.Fatalf("no HTTPS/SVCB answer: %v", response.Answer)
	return nil
}

func sec002SVCBKey(record *dns.SVCB, key dns.SVCBKey) bool {
	for _, value := range record.Value {
		if value.Key() == key {
			return true
		}
	}
	return false
}

func TestSec002FakeIPHTTPSHints_LX(t *testing.T) {
	router := sec002Router(t)

	ipv4 := sec002Exchange(t, router, "fake.test.", dns.TypeA)
	require.Len(t, ipv4.Answer, 1)
	aRecord, isA := ipv4.Answer[0].(*dns.A)
	require.True(t, isA, ipv4.Answer[0])
	parsed4, loaded := netip.AddrFromSlice(aRecord.A)
	require.True(t, loaded)
	require.True(t, netip.MustParsePrefix("198.18.0.0/15").Contains(parsed4.Unmap()), aRecord)

	ipv6 := sec002Exchange(t, router, "fake.test.", dns.TypeAAAA)
	require.Len(t, ipv6.Answer, 1)
	aaaaRecord, isAAAA := ipv6.Answer[0].(*dns.AAAA)
	require.True(t, isAAAA, ipv6.Answer[0])
	parsed6, loaded := netip.AddrFromSlice(aaaaRecord.AAAA)
	require.True(t, loaded)
	require.True(t, netip.MustParsePrefix("2001:2::/48").Contains(parsed6.Unmap()), aaaaRecord)

	// A faked domain: the HTTPS and SVCB answers keep ALPN but lose both hints.
	https := sec002SVCB(t, sec002Exchange(t, router, "fake.test.", dns.TypeHTTPS))
	require.False(t, sec002SVCBKey(https, dns.SVCB_IPV4HINT), https)
	require.False(t, sec002SVCBKey(https, dns.SVCB_IPV6HINT), https)
	require.True(t, sec002SVCBKey(https, dns.SVCB_ALPN), https)

	repeated := sec002SVCB(t, sec002Exchange(t, router, "fake.test.", dns.TypeHTTPS))
	require.False(t, sec002SVCBKey(repeated, dns.SVCB_IPV4HINT), repeated)

	svcb := sec002SVCB(t, sec002Exchange(t, router, "fake.test.", dns.TypeSVCB))
	require.False(t, sec002SVCBKey(svcb, dns.SVCB_IPV4HINT), svcb)
	require.True(t, sec002SVCBKey(svcb, dns.SVCB_ALPN), svcb)

	// A domain served by another DNS server keeps its hints untouched.
	corp := sec002SVCB(t, sec002Exchange(t, router, "corp.test.", dns.TypeHTTPS))
	require.True(t, sec002SVCBKey(corp, dns.SVCB_IPV4HINT), corp)
	require.True(t, sec002SVCBKey(corp, dns.SVCB_IPV6HINT), corp)

	// An ordinary final-routed domain keeps its hints too.
	other := sec002SVCB(t, sec002Exchange(t, router, "other.test.", dns.TypeHTTPS))
	require.True(t, sec002SVCBKey(other, dns.SVCB_IPV4HINT), other)
	require.True(t, sec002SVCBKey(other, dns.SVCB_IPV6HINT), other)
}
