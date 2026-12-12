# R08 B105 narrow no-UPX build

This directory carries forward the exact narrow router registry used by the accepted R05 production binary (SHA-256 prefix 89b47b9e; full SHA is recorded in the R05 evidence artifact).

The R08 build reuses that deliberately narrow command/registry shape against the pinned B105 source commit. It is not the full sing-box CLI build and it is not UPX-packed.

Included surface is the R05 router set: SOCKS/HTTP/mixed/direct/TProxy/redirect inbounds; VLESS/direct/block/selector/URLTest/chain/SOCKS/HTTP outbounds; TCP/UDP/TLS/HTTPS/local/hosts/fake-IP/group/QUIC/HTTP3 DNS transports; XHTTP, uTLS/REALITY, Clash API and LX chain support as enabled by the exact build tags.

The registry is copied from the R05 accepted build. Any source/API drift in B105 must fail the build; do not broaden the registry silently. The fixture runs ARM64 config checks for six transport cases and a local fixed-leaf VLESS transfer/no-fallback proof.

No live router is touched by this workflow. The resulting binary is a review candidate only; it must be compared with the real production-generated JSON and resource-gated on the device before source.lock or deployment is changed.
