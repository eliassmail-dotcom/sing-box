#!/usr/bin/env python3
"""Integrate the pinned LX40 policy delta without discarding YC URLTest extensions."""
import re
import subprocess
from pathlib import Path

BASE = "fe53c24d5cfadb1441912a2ad7188656f9ce1506"
LX40 = "c42925fe59dcbbe275433e9173962fce5f48cc6a"
GROUP = Path("protocol/group")

def show(ref, path):
    return subprocess.check_output(["git", "show", f"{ref}:{path}"], text=True)

def replace(s, old, new):
    if s.count(old) != 1:
        raise ValueError(f"Expected one anchor, got {s.count(old)}: {old[:180]}")
    return s.replace(old, new)

def edit(path, transform):
    p = Path(path)
    p.write_text(transform(p.read_text()))

def section(s, start, end):
    return s[s.index(start):s.index(end, s.index(start))]

old_hooks = show(BASE, GROUP / "urltest_hooks_lx.go")
hooks = show(LX40, GROUP / "urltest_hooks_lx.go")
hooks = replace(hooks, '\t"net"\n', '\t"net"\n\t"net/url"\n\t"slices"\n\t"strings"\n')
hooks = replace(hooks, '\t"github.com/sagernet/sing-box/adapter"\n', '\t"github.com/sagernet/sing-box/adapter"\n\t"github.com/sagernet/sing-box/common/lxtrace"\n')
state = section(old_hooks, "\tlinks []string", "\n}")
hooks = replace(hooks, "\tordered  bool      // SPEC 168 — failover: the first live member in the order of the list\n", "\tordered  bool      // SPEC 168 — failover: the first live member in the order of the list\n"+state+"\n")
group_state = section(old_hooks[old_hooks.index("type lxURLTestGroup struct"):], "\tlinks []string", "\tcancel")
hooks = replace(hooks, "type lxURLTestGroup struct {\n", "type lxURLTestGroup struct {\n\thold bool // fastest with tolerance:false; also used by policy test fixtures\n"+group_state)
validation = section(old_hooks, "\tif options.PassiveGuard && balancer", "\tif warnFailoverTolerance")
validation = validation.replace("options.PassiveGuard && balancer != nil", "options.PassiveGuard && (balancer != nil || mode == C.URLTestModeFailover)").replace("passive_guard is not supported with round_robin", "passive_guard requires fastest mode")
validation = validation.replace("(failover || balancer != nil)", "(mode != C.URLTestModeFastest || options.Tolerance.Hold())").replace("only to least_test", "only to fastest with numeric tolerance").replace("only valid with least_test mode", "only valid with fastest and numeric tolerance")
assignment = section(old_hooks, "\ts.links = append", "\treturn nil\n}")
hooks = replace(hooks, "\ts.balancer = balancer\n", validation+"\ts.balancer = balancer\n")
hooks = replace(hooks, "\ts.ordered = mode == C.URLTestModeFailover\n", "\ts.ordered = mode == C.URLTestModeFailover\n"+assignment)
start = section(old_hooks, "\tgroup.links = append", "\ts.rrStart(group)")
hooks = replace(hooks, "\tgroup.policy = s.newModePolicy(group)", "\tgroup.hold = s.hold\n"+start+"\tgroup.policy = s.newModePolicy(group)")
hooks = replace(hooks, "func (s *URLTest) dialedLx(ctx context.Context, network string, outbound", "func (s *URLTest) dialedLx(ctx context.Context, network string, destination M.Socksaddr, outbound")
guard = section(old_hooks, "\tif s.passiveGuard != nil && N.NetworkName(network)", "\treturn s.rrWatchConn")
hooks = replace(hooks, "\tconn = s.pol().dialed(ctx, network, outbound, conn, picked)\n", "\tconn = s.pol().dialed(ctx, network, outbound, conn, picked)\n"+guard)
probe_guard = section(old_hooks, "\tif g.passiveGuard != nil && !force", "\tbatch := g.rrBatchBegin")
probe_guard = probe_guard.replace("nested.group.failover", "nested.group.hold")
hooks = replace(hooks, "func (g *URLTestGroup) testNodes(ctx context.Context, outbounds []adapter.Outbound, force bool) map[string]uint16 {\n", "func (g *URLTestGroup) testNodes(ctx context.Context, outbounds []adapter.Outbound, force bool) map[string]uint16 {\n"+probe_guard+"\tif len(g.priorityOutbounds)>0 {ctx=withSmartChildProbeLx(ctx)}\n")
hooks = replace(hooks, "return URLTestOutbounds(ctx, g.outbound, g.history, g.logger, outbounds, g.link, g.interval, force)", "return urlTestOutboundsLinksLx(ctx, g.outbound, g.history, g.logger, outbounds, g.probeLinks(), g.interval, force)")
(GROUP/"urltest_hooks_lx.go").write_text(hooks)
# SPEC 168 supersedes old degradation policy. Retain the existing fixture's
# deterministic RTT seeding and the YC policy tests, rather than retaining
# two runtime implementations of the same hold policy.
old_test=show(BASE,GROUP/"urltest_failover_lx_test.go")
hold_test=show(LX40,GROUP/"urltest_hold_lx_test.go")
seed=section(old_test,"\t// The initial HTTP probes run concurrently", "\ta.setErr(context.DeadlineExceeded)")
hold_test=replace(hold_test,"\tg.policy = &holdPolicy{fastestPolicy{g: g}}","\tg.hold = true")
anchor=section(hold_test,"func TestHold_moveOnDialFailure", "\ta.setErr(context.DeadlineExceeded)")
hold_test=replace(hold_test,anchor,anchor+seed)
(GROUP/"urltest_hold_lx_test.go").write_text(hold_test)
(GROUP/"urltest_failover_lx.go").unlink()
(GROUP/"urltest_failover_lx_test.go").unlink()
# Map old downstream internal hold references to the new policy. Keep the
# independently reviewed Winsock classifier, selection CAS and manual cycling.
for p in GROUP.glob("*.go"):
    s=p.read_text()
    s=s.replace(".failoverSelect(", ".holdSelect(").replace(".failoverHeld(", ".holdHeld(")
    s=re.sub(r"\.failover\b", ".hold", s)
    s=re.sub(r"\bfailover:\s*(true|false)\b", r"hold: \1", s)
    if s!=p.read_text(): p.write_text(s)
# Upstream SPEC125 tests reset policy to nil to obtain fastest mode.
# YC test fixtures also carry a hold flag for dynamic policy selection.
# Clear both fields so these tests exercise fastest, not held-node mode.
def tick_fixture(s):
    assert s.count("g.policy = nil") == 5
    return s.replace("g.policy = nil", "g.policy = nil\n\tg.hold = false\n\tif _, ok := g.pol().(*fastestPolicy); !ok { t.Fatal(\"fixture must exercise fastest policy\") }")
edit(GROUP/"urltest_tick_lx_test.go", tick_fixture)
# Upstream policy fallback for zero-value test groups must honor test fixtures
# that intentionally toggle hold when exercising Smart.
def policy(s):
    s=replace(s,"\treturn &fastestPolicy{g: g}\n", "\tif g.hold { return &holdPolicy{fastestPolicy{g:g}} }\n\treturn &fastestPolicy{g: g}\n")
    s=replace(s,'\t"github.com/sagernet/sing-box/adapter"\n','\t"github.com/sagernet/sing-box/adapter"\n\t"github.com/sagernet/sing-box/common/lxtrace"\n')
    s=replace(s,'\tif ok && p.s != nil {\n\t\tp.s.logger.InfoContext(ctx, "lx penalty: failover to ", fallback.Tag())\n\t}', '\tif ok {\n\t\tif p.s != nil {p.s.logger.InfoContext(ctx, "lx penalty: failover to ", fallback.Tag())}\n\t\tif p.g.passiveGuard != nil && !lxtrace.IsProbe(ctx) {conn=p.g.guardedConn(RealTag(fallback,N.NetworkTCP),destination.String(),conn)}\n\t}')
    return s
edit(GROUP/"urltest_policy_lx.go",policy)
def hold(s):
    s=replace(s,"return URLTestOutbounds(withProbeAlive(ctx, g.penaltyReset), g.outbound, g.history, g.logger, members, g.link, 0, true)","return urlTestOutboundsLinksLx(withProbeAlive(ctx, g.penaltyReset), g.outbound, g.history, g.logger, members, g.probeLinks(), 0, true)")
    s=replace(s,"if current != nil && g.history.LoadURLTestHistory(RealTag(current, N.NetworkTCP)) != nil {","if current != nil && g.guardAllows(RealTag(current,network)) && g.history.LoadURLTestHistory(RealTag(current, N.NetworkTCP)) != nil {")
    return s
edit(GROUP/"urltest_hold_lx.go",hold)
# A Smart logical provider pair is a logical candidate, not an arbitrary nested
# group: its own held policy must detect failed variants before its parent
# evaluates the tier. All other groups retain SPEC168 single-request semantics.
def runs(s):
    s=replace(s,'\t"github.com/sagernet/sing-box/common/urltest"\n','')
    s=replace(s,"detour adapter.Outbound, link string, interval", "detour adapter.Outbound, links []string, interval")
    s=replace(s,"isURLTest && force && nested.group != nil && !singleRequestLx(b.ctx)", "isURLTest && nested.group != nil && !singleRequestLx(b.ctx) && (force || (smartChildProbeLx(b.ctx) && nested.group.hold))")
    s=replace(s,"nested.group.runLx(b.ctx, true)","nested.group.runLx(b.ctx, force)")
    s=replace(s,"urltest.URLTest(testCtx, link, detour)", "probeAnyURL(testCtx, links, detour)")
    return s+'''
type smartChildProbeKeyLx struct{}
func withSmartChildProbeLx(ctx context.Context) context.Context {return context.WithValue(ctx,smartChildProbeKeyLx{},true)}
func smartChildProbeLx(ctx context.Context) bool {v,_:=ctx.Value(smartChildProbeKeyLx{}).(bool);return v}
'''
edit(GROUP/"urltest_runs_lx.go",runs)
def urltest(s):
    s=s.replace("b.testGroupMemberLx(detour, link, interval, force)", "b.testGroupMemberLx(detour, links, interval, force)")
    s=s.replace("s.dialedLx(ctx, network, outbound, conn, picked)", "s.dialedLx(ctx, network, destination, outbound, conn, picked)")
    assert "PlanIPWarmupURLTests" in s and "g.selectPriority" in s and "g.updateSelectedLx" in s and "guardDial" in s
    assert "testGroupMemberLx(detour, links," in s and "probeAnyURL(testCtx, links" in s
    return s
edit(GROUP/"urltest.go",urltest)
# Keep local tests exercising the extended path-dead errno classifier. The
# upstream change to this test only renamed the obsolete hold helper in a test
# superseded by our priority race test.
# Remaining downstream mode/schema tests are intentionally left intact unless
# the upstream type change requires a mechanical literal conversion.
for p in GROUP.glob("*_test.go"):
    s=p.read_text()
    s=re.sub(r"(?<!Pool)\bTolerance:\s*(\d+)(?=\s*[,}])",r"Tolerance: &option.URLTestTolerance{Value: \1}",s)
    if s!=p.read_text(): p.write_text(s)
