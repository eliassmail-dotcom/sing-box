// OpenWrt XV dedicated client registry. This branch is not a general sing-box build.
package include
import (
 "context"
 "github.com/sagernet/sing-box"
 "github.com/sagernet/sing-box/adapter/certificate"
 "github.com/sagernet/sing-box/adapter/endpoint"
 "github.com/sagernet/sing-box/adapter/inbound"
 "github.com/sagernet/sing-box/adapter/outbound"
 "github.com/sagernet/sing-box/adapter/service"
 "github.com/sagernet/sing-box/dns"
 "github.com/sagernet/sing-box/dns/transport"
 "github.com/sagernet/sing-box/dns/transport/fakeip"
 "github.com/sagernet/sing-box/dns/transport/hosts"
 "github.com/sagernet/sing-box/dns/transport/local"
 "github.com/sagernet/sing-box/protocol/block"
 "github.com/sagernet/sing-box/protocol/direct"
 "github.com/sagernet/sing-box/protocol/group"
 "github.com/sagernet/sing-box/protocol/http"
 "github.com/sagernet/sing-box/protocol/mixed"
 "github.com/sagernet/sing-box/protocol/redirect"
 "github.com/sagernet/sing-box/protocol/socks"
 "github.com/sagernet/sing-box/protocol/vless"
)
func Context(ctx context.Context) context.Context {
 return box.Context(ctx,InboundRegistry(),OutboundRegistry(),EndpointRegistry(),DNSTransportRegistry(),ServiceRegistry(),CertificateProviderRegistry())
}
func InboundRegistry() *inbound.Registry {
 r:=inbound.NewRegistry()
 redirect.RegisterRedirect(r)
 redirect.RegisterTProxy(r)
 direct.RegisterInbound(r)
 socks.RegisterInbound(r)
 http.RegisterInbound(r)
 mixed.RegisterInbound(r)
 return r
}
func OutboundRegistry() *outbound.Registry {
 r:=outbound.NewRegistry()
 direct.RegisterOutbound(r)
 block.RegisterOutbound(r)
 group.RegisterSelector(r)
 group.RegisterURLTest(r)
 socks.RegisterOutbound(r)
 http.RegisterOutbound(r)
 vless.RegisterOutbound(r)
 return r
}
func EndpointRegistry() *endpoint.Registry { return endpoint.NewRegistry() }
func ServiceRegistry() *service.Registry { return service.NewRegistry() }
func CertificateProviderRegistry() *certificate.Registry { return certificate.NewRegistry() }
func DNSTransportRegistry() *dns.TransportRegistry {
 r:=dns.NewTransportRegistry()
 transport.RegisterTCP(r)
 transport.RegisterUDP(r)
 transport.RegisterTLS(r)
 transport.RegisterHTTPS(r)
 hosts.RegisterTransport(r)
 local.RegisterTransport(r)
 fakeip.RegisterTransport(r)
 registerQUICTransports(r)
 return r
}
