package dns

// lx:begin sec002 — FakeIP HTTPS/SVCB address hints (SEC-002).
//
// A fakeip server answers A/AAAA only, so an HTTPS (65) or SVCB (64) query for
// the same domain is served by the next DNS server and carries the real
// ipv4hint / ipv6hint addresses. WebKit connects to those hints directly and
// bypasses the fake-IP domain routing (SagerNet/sing-box#4798).
//
// For a domain whose address query is routed to a fakeip server, the answer
// hints are dropped: browsers then resolve A/AAAA as usual and get a fake
// address. ALPN, ECH and every other SVCB parameter stay intact, and domains
// served by other DNS servers (corporate, direct, host) keep their answers.

import (
	"context"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	R "github.com/sagernet/sing-box/route/rule"

	mDNS "github.com/miekg/dns"
)

// fakeIPHintQuery reports whether the message asks for an SVCB-family record.
func fakeIPHintQuery(message *mDNS.Msg) bool {
	if message == nil || len(message.Question) == 0 {
		return false
	}
	switch message.Question[0].Qtype {
	case mDNS.TypeHTTPS, mDNS.TypeSVCB:
		return true
	}
	return false
}

// fakeIPAddressRouting reports whether an A query for the current domain, with
// the same query metadata, would be answered by a fakeip server.
func (r *Router) fakeIPAddressRouting(ctx context.Context, rules []adapter.DNSRule) bool {
	if r.transport.FakeIP() == nil {
		return false
	}
	metadata := adapter.ContextFrom(ctx)
	if metadata == nil {
		return false
	}
	probe := *metadata
	probe.QueryType = mDNS.TypeA
	probe.IPVersion = 4
	for _, rule := range rules {
		probe.ResetRuleCache()
		// lx: legacy rules (legacy_dns_mode) match through LegacyPreMatch.
		var matched bool
		if r.legacyDNSMode {
			matched = rule.LegacyPreMatch(&probe)
		} else {
			matched = rule.Match(&probe)
		}
		if !matched {
			continue
		}
		switch action := rule.Action().(type) {
		case *R.RuleActionDNSRoute:
			transport, loaded := r.transport.Transport(action.Server)
			if !loaded {
				return false
			}
			return transport.Type() == C.DNSTypeFakeIP
		case *R.RuleActionDNSRouteOptions:
			continue
		default:
			return false
		}
	}
	transport := r.transport.Default()
	return transport != nil && transport.Type() == C.DNSTypeFakeIP
}

// fakeIPHintSanitize reports whether the HTTPS/SVCB answer for this query needs
// the fake-IP hint treatment.
func (r *Router) fakeIPHintSanitize(ctx context.Context, rules []adapter.DNSRule, message *mDNS.Msg) bool {
	if !fakeIPHintQuery(message) {
		return false
	}
	return r.fakeIPAddressRouting(ctx, rules)
}

// stripFakeIPAddressHints removes ipv4hint/ipv6hint parameters from HTTPS and
// SVCB records of the answer. Everything else (ALPN, ECH, port, ...) is kept.
func stripFakeIPAddressHints(response *mDNS.Msg) {
	if response == nil {
		return
	}
	for _, answer := range response.Answer {
		switch value := answer.(type) {
		case *mDNS.HTTPS:
			stripSVCBAddressHints(&value.SVCB)
		case *mDNS.SVCB:
			stripSVCBAddressHints(value)
		}
	}
}

func stripSVCBAddressHints(record *mDNS.SVCB) {
	if record == nil || len(record.Value) == 0 {
		return
	}
	values := make([]mDNS.SVCBKeyValue, 0, len(record.Value))
	dropped := false
	for _, value := range record.Value {
		switch value.Key() {
		case mDNS.SVCB_IPV4HINT, mDNS.SVCB_IPV6HINT:
			dropped = true
			continue
		}
		values = append(values, value)
	}
	if !dropped {
		return
	}
	for _, value := range values {
		mandatory, isMandatory := value.(*mDNS.SVCBMandatory)
		if !isMandatory {
			continue
		}
		keys := make([]mDNS.SVCBKey, 0, len(mandatory.Code))
		for _, key := range mandatory.Code {
			if key == mDNS.SVCB_IPV4HINT || key == mDNS.SVCB_IPV6HINT {
				continue
			}
			keys = append(keys, key)
		}
		mandatory.Code = keys
	}
	record.Value = values
}

// lx:end sec002
