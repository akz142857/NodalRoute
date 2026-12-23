import test from "node:test";
import assert from "node:assert/strict";
import { measuredExit, observeExit, visibleIpScore } from "../src/serviceExit.ts";
import { containsAddress, maskNodeName } from "../src/ipPrivacy.ts";

test("route labels and guard messages mask embedded addresses without changing normal names", () => {
  for (const name of [
    "1.1.1.1", "London 1.1.1.1:443", "切换到 1.1.1.1（节点）", "2001:db8::1",
    "Exit [2001:db8::1]:443", "地址 ::ffff:1.1.1.1", "IP 1.1.1.1 and 8.8.8.8",
  ]) {
    assert.equal(maskNodeName(name, false), name);
    assert.equal(containsAddress(name), true);
    assert.doesNotMatch(maskNodeName(name, true), /1\.1\.1\.1|8\.8\.8\.8|2001:db8::1/);
  }
  assert.equal(maskNodeName("London 1.1.1.1:443", true), "London 1.1.*.*:443");
  assert.equal(maskNodeName("2001:db8::1", true), "2001:db8::****");
  assert.equal(maskNodeName("AI · Tokyo 02", true), "AI · Tokyo 02");
});

let revision = 0;
const sample = (ip, host = "claude.ai", error = null) => ({
  id: "claude", exit_ip: ip,
  exit_trace: { host, checked_at: new Date(Date.UTC(2026, 11, 17, 4, 0, revision++)).toISOString(), error },
});

test("failed and legacy samples never become the current exit", () => {
  const history = new Map();
  const first = sample("203.0.113.1");
  assert.equal(observeExit(history, first), false);
  for (const record of [
    { id: "claude", exit_ip: "203.0.113.2" },
    sample("203.0.113.2", "claude.ai", "timeout"),
    sample(null),
  ]) {
    assert.equal(measuredExit(record), null);
    assert.equal(observeExit(history, record), false);
  }
  assert.equal(observeExit(history, first), false);
  assert.equal(observeExit(history, sample("203.0.113.2")), true);
});

test("malformed service IPs never replace either address family baseline", () => {
  const history = new Map();
  for (const ip of ["1.1.1.1", "2606:4700:4700::1111"]) observeExit(history, sample(ip));
  for (const ip of ["", "n/a", "1", "300.2.3.4", "1.2.3.4:443", "abcd::0::1", "[::1]", "01.1.1.1"]) {
    const bad = sample(ip);
    assert.equal(measuredExit(bad), null);
    assert.equal(observeExit(history, bad), false);
  }
  assert.equal(history.size, 2);
  assert.equal(observeExit(history, sample("1.1.1.1")), false);
  assert.equal(observeExit(history, sample("2606:4700:4700::1111")), false);
});

test("a different host, service or IP family has its own baseline", () => {
  const history = new Map();
  for (const record of [
    sample("203.0.113.1"),
    sample("2001:db8::1"),
    sample("203.0.113.2", "api.anthropic.com"),
    { ...sample("203.0.113.3"), id: "other" },
    sample("203.0.113.1"),
  ]) assert.equal(observeExit(history, record), false);
  assert.equal(observeExit(history, sample("2001:db8::2")), true);
});

test("wrong service, invalid time and replayed samples cannot rotate a baseline", () => {
  const first = sample("1.1.1.1");
  const latest = sample("8.8.8.8");
  assert.equal(measuredExit({ ...first, id: "openai" }), null);
  assert.equal(measuredExit({ ...first, id: "gemini" }), null);
  assert.equal(measuredExit({ ...first, exit_trace: { ...first.exit_trace, checked_at: "unknown" } }), null);
  const history = new Map();
  assert.equal(observeExit(history, latest), false);
  assert.equal(observeExit(history, first), false);
  assert.equal(observeExit(history, sample("8.8.8.8")), false);
});

test("stale, incompatible and misbound evidence cannot replace a service baseline", () => {
  const history = new Map();
  const original = sample("192.0.2.1");
  assert.equal(observeExit(history, original), false);
  const next = sample("192.0.2.2");
  const target = { kind: "service_host", service_id: "claude", host: "claude.ai",
    proves_live_exit: true, address_family: "ipv4", ip: next.exit_ip };
  const evidence = { schema_version: 1, target, stale: false };
  for (const patch of [{ stale: true }, { schema_version: 2 },
    ...[{ kind: "default_probe" }, { ip: original.exit_ip }, { service_id: "openai" },
        { host: "chatgpt.com" }, { address_family: "ipv6" }, { proves_live_exit: false }]
      .map(fields => ({ target: { ...target, ...fields } }))]) {
    const bad = { ...next, exit_evidence: { ...evidence, ...patch } };
    assert.equal(measuredExit(bad), null);
    assert.equal(observeExit(history, bad), false);
  }
  assert.equal(measuredExit({ ...next, exit_trace: { ...next.exit_trace, address_family: "ipv6" } }), null);
  assert.equal(observeExit(history, { ...next, exit_evidence: evidence }), true);
});

test("a live address or a successful geo lookup cannot supply a missing reputation score", () => {
  const svc = { ...sample("192.0.2.4"), breakdown: { ip_purity_score: 100 } };
  assert.equal(visibleIpScore(svc), null);
  const reputation = { coverage: { answered_sources: 0 }, has_risk_signal: null };
  svc.exit_evidence = {
    schema_version: 1, verdict: { reputation }, coverage: { answered_sources: 3 },
    target: { kind: "service_host", service_id: svc.id, host: "claude.ai",
      ip: svc.exit_ip, address_family: "ipv4", proves_live_exit: true },
  };
  assert.equal(measuredExit(svc), svc.exit_ip);
  assert.equal(visibleIpScore(svc), null);
  reputation.coverage.answered_sources = 1;
  assert.equal(visibleIpScore(svc), null);
  reputation.has_risk_signal = false;
  assert.equal(visibleIpScore(svc), 100);
  reputation.has_risk_signal = true;
  svc.breakdown.ip_purity_score = 0;
  assert.equal(visibleIpScore(svc), 0);
  // Failed recheck after a prior confirmed hit must hide a clean IP score rather than claim 100.
  reputation.has_risk_signal = false;
  reputation.prior_risk_unconfirmed = true;
  svc.breakdown.ip_purity_score = 100;
  assert.equal(visibleIpScore(svc), null);
  reputation.has_risk_signal = true;
  svc.breakdown.ip_purity_score = 20;
  assert.equal(visibleIpScore(svc), 20);
  reputation.prior_risk_unconfirmed = false;
  svc.exit_evidence.stale = true;
  assert.equal(visibleIpScore(svc), null);

  // Confirmed hosting or proxy/Tor penalty stays visible even when deep reputation is deferred.
  const hostingSvc = {
    ...sample("192.0.2.5"),
    breakdown: { ip_purity_score: 80 },
    exit_evidence: {
      schema_version: 1,
      stale: false,
      target: {
        kind: "service_host",
        service_id: "claude",
        host: "claude.ai",
        ip: "192.0.2.5",
        address_family: "ipv4",
        proves_live_exit: true,
      },
      verdict: {
        network_type: { kind: "hosting", label: "机房 / 数据中心", conflict: false, supporting_sources: ["local_hosting_heuristic"] },
        proxy_attribute: { vpn_or_proxy: null, tor_exit: null, conflict: false, supporting_sources: [] },
        reputation: { coverage: { answered_sources: 0 }, has_risk_signal: null },
      },
    },
  };
  assert.equal(visibleIpScore(hostingSvc), 80);
  hostingSvc.exit_evidence.verdict.network_type.kind = "unknown";
  assert.equal(visibleIpScore(hostingSvc), null);
  hostingSvc.exit_evidence.verdict.proxy_attribute.vpn_or_proxy = true;
  assert.equal(visibleIpScore(hostingSvc), 80);
  // Prior unconfirmed risk still hides score until confirmed.
  hostingSvc.exit_evidence.verdict.reputation.prior_risk_unconfirmed = true;
  assert.equal(visibleIpScore(hostingSvc), null);
});
