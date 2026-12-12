# R08 B107 narrow no-UPX build

This branch is based on the exact B107 source commit
`bf88207acf85273619c367de2d5433f6079e026f`, six fast-forward commits beyond
the previously built B105 source.

The build carries forward the accepted R05 narrow router registry and builder.
It is deliberately not the full sing-box CLI build and is not UPX-packed.

The registry scope remains unchanged from R05: SOCKS/HTTP/mixed/direct/TProxy/
redirect inbounds; VLESS/direct/block/selector/URLTest/chain/SOCKS/HTTP
outbounds; TCP/UDP/TLS/HTTPS/local/hosts/fake-IP/group/QUIC/HTTP3 DNS
transports; XHTTP, uTLS/REALITY, Clash API and LX chain support as enabled by
the existing narrow build tags.

B107 adds the LX SPEC 177 UDP DNS pool-reset recovery and regression tests, plus
the upstream 1.14.9 HTTP/2 failed-handshake upload fix and its regression tests.
The builder must fail on source/API drift; do not broaden the registry silently.

No live router is touched by this workflow. The resulting binary is a review
candidate only; it must be compared with the real production-generated JSON
and resource-gated on the device before source.lock or deployment is changed.
