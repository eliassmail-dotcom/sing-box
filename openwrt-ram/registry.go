// Router-only experimental registry. Unknown types must fail, never become direct.
package main
import (
 "context"
 "github.com/sagernet/sing-box"
 "github.com/sagernet/sing-box/adapter/inbound"
 "github.com/sagernet/sing-box/adapter/outbound"
 "github.com/sagernet/sing-box/adapter/endpoint"
 "github.com/sagernet/sing-box/adapter/service"
 "github.com/sagernet/sing-box/adapter/certificate"
 "github.com/sagernet/sing-box/dns"
 "github.com/sagernet/sing-box/dns/transport"
 "github.com/sagernet/sing-box/dns/transport/fakeip"
 "github.com/sagernet/sing-box/dns/transport/hosts"
 "github.com/sagernet/sing-box/dns/transport/local"
 "github.com/sagernet/sing-box/dns/transport/quic"
 dnsgroup "github.com/sagernet/sing-box/dns/transport/group"
 "github.com/sagernet/sing-box/protocol/direct"
 "github.com/sagernet/sing-box/protocol/block"
 "github.com/sagernet/sing-box/protocol/redirect"
 "github.com/sagernet/sing-box/protocol/socks"
 "github.com/sagernet/sing-box/protocol/http"
 "github.com/sagernet/sing-box/protocol/mixed"
 "github.com/sagernet/sing-box/protocol/vless"
 "github.com/sagernet/sing-box/protocol/group"
 "github.com/sagernet/sing-box/protocol/chain"
 _ "github.com/sagernet/sing-box/transport/v2rayxhttp"
 _ "github.com/sagernet/sing-box/transport/v2rayquic"
 _ "github.com/sagernet/sing-box/experimental/clashapi"
)
func routerContext(ctx context.Context) context.Context {
 i:=inbound.NewRegistry()
 redirect.RegisterRedirect(i)
 redirect.RegisterTProxy(i)
 direct.RegisterInbound(i)
 socks.RegisterInbound(i)
 http.RegisterInbound(i)
 mixed.RegisterInbound(i)
 // Retain VLESS inbound for the local interoperability fixture.
 vless.RegisterInbound(i)
 o:=outbound.NewRegistry()
 direct.RegisterOutbound(o)
 block.RegisterOutbound(o)
 group.RegisterSelector(o)
 group.RegisterURLTest(o)
 chain.RegisterOutbound(o)
 socks.RegisterOutbound(o)
 http.RegisterOutbound(o)
 vless.RegisterOutbound(o)
 d:=dns.NewTransportRegistry()
 transport.RegisterTCP(d)
 transport.RegisterUDP(d)
 transport.RegisterTLS(d)
 transport.RegisterHTTPS(d)
 hosts.RegisterTransport(d)
 local.RegisterTransport(d)
 fakeip.RegisterTransport(d)
 dnsgroup.RegisterTransport(d)
 quic.RegisterTransport(d)
 quic.RegisterHTTP3Transport(d)
 return box.Context(ctx,i,o,endpoint.NewRegistry(),d,service.NewRegistry(),certificate.NewRegistry())
}
