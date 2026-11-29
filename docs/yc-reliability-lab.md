# YC Reliability Lab

The first reliability gate runs deterministic group/policy regression tests and loopback fault injection; no production servers or credentials are used. It tests priority Base/White/third-tier failover and recovery, manual next-node hold, logical provider identity, physical probe budget, cancellation and round-robin recovery. The impair integration tests simulate latency, packet loss and outages using local TCP/UDP sockets. The existing general race suite covers routing, DNS, XHTTP, dialer and IP-race code. All gates must pass before publication. This is not a substitute for real-device tests of network transitions, corporate tunnels and Gemini service reachability.

Upstream references: Leadaxe/sing-box-lx issue 89 and SPEC 167; Leadaxe/singbox-launcher SPEC 190. The production profile must never contain an impair outbound. No runtime debug endpoint is exposed to external clients.
