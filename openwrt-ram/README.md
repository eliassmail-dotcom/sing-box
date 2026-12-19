# R08 LX56 narrow no-UPX build

This branch carries the narrow router build definitions for the LX56 core
candidate. The exact reviewed source is the green LX56 core integration
regression gate: run 50458350139, commit
1a5dd21d8863bc85b2e26faaf0c9aed02c2c813e (branch build/lx56-core-regression,
which is lx56-integration @ 7ee43f19a plus the gate workflow).

The build carries forward the accepted R05 narrow router registry and builder.
It is deliberately not the full sing-box CLI build and is not UPX-packed.

The registry scope remains unchanged from R05: SOCKS/HTTP/mixed/direct/TProxy/
redirect inbounds; VLESS/direct/block/selector/URLTest/chain/SOCKS/HTTP
outbounds; TCP/UDP/TLS/HTTPS/local/hosts/fake-IP/group/QUIC/HTTP3 DNS
transports; XHTTP, uTLS/REALITY, Clash API and LX chain support as enabled by
the existing narrow build tags.

LX56 is the v1.14.9-lx.56 upstream merge with the preserved xv feature set
(protocol/group jitter+tiers, finalmask, sniff guard) and the Windows runtime
fixes. The builder must fail on source/API drift; do not broaden the registry
silently.

No live router is touched by this workflow. The resulting binary is a review
candidate only; it must be compared with the real production-generated JSON
and resource-gated on the device before source.lock or deployment is changed.
