// Run with node --experimental-strip-types --test tests/experience.test.mjs
import test from "node:test";
import assert from "node:assert/strict";
import { resolveExperience, repeatAdvisory } from "../src/experience.ts";
import { recordSample, linkQuality, linkState, linkExpiry, nextLinkTickMs, fresh } from "../src/quality.ts";
import { snapshotOrder } from "../src/snapshotOrder.ts";

const daily = resolveExperience(null);
const pro = resolveExperience("professional");
const time = i => new Date(1_800_000_000_000 + i * 60_000).toISOString();
function probe(i, latency, jitter = 5, extra = {}) {
  return {
    generated_at: time(i), via_proxy: true, avg_latency_ms: latency, jitter_ms: jitter,
    services: [{ endpoints: [{ reachable: true, latency_ms: latency }] }],
    ...extra,
  };
}
const append = (samples, report) => recordSample(samples, report, 5);

const timing = (latency_ms, variation_ms = 5, partial = false) => ({latency_ms, variation_ms, partial});

test("fallback, isolated spike, bounded adjustment, sustained variation, quick recovery", () => {
  assert.equal(daily.id, "daily");
  assert.equal(resolveExperience("unsupported"), daily);
  let history = [timing(180)];
  assert.equal(linkQuality(daily, history).grade, 5);
  const spike = timing(1065, 225);
  assert.equal(linkQuality(daily, [spike]).grade, 3);
  history.unshift(spike);
  assert.equal(linkQuality(daily, history).average, 711);
  assert.equal(linkQuality(daily, history).grade, 4);
  assert.equal(linkQuality(pro, history).grade, 2);
  assert.equal(linkQuality(pro, history).average, null);
  history.unshift(timing(900, 180));
  assert.equal(linkQuality(daily, history).grade, 2);
  history.unshift(timing(200));
  assert.equal(linkQuality(daily, history).grade, 5);
  assert.equal(linkQuality(daily, history).average, 578);
  assert.equal(linkQuality(daily, [timing(4000), ...history]).grade, 3);
});

test("professional thresholds exclude unrelated scores and reserve red for faults", () => {
  for (const [latency, jitter, score, grade] of [
    [250, 12, 95, 5], [251, 12, 95, 4], [500, 35, 85, 4], [500, 36, 85, 3],
    [900, 80, 70, 3], [901, 80, 70, 2], [1500, 150, 50, 2], [1501, 150, 50, 2],
    [180, 5, 49, 5], [180, null, 98, 4], [null, 12, 97, 0], [180, -1, 98, 0],
  ]) {
    const sample = {...timing(latency, jitter), network_score: 15, network_breakdown: { link_quality_score: score }};
    assert.equal(linkQuality(pro, [sample]).grade, grade);
  }
  for (const policy of [daily, pro]) {
    assert.equal(linkQuality(policy, [timing(100, 1, true)]).grade, 3);
    assert.equal(linkQuality(policy, []).grade, 0);
  }
});

test("history excludes stale reports, mixed measurement sources and path changes", () => {
  const samples = append([], probe(0, 230));
  assert.equal(fresh(samples[0], 5, Date.parse(time(7))), false);
  assert.equal(fresh(samples[0], 5, Date.parse(time(-1))), false);
  assert.deepEqual(append(samples, null), []);
  for (const next of [probe(7, 200), probe(1, 210, 5, { via_proxy: false }), probe(1, 300, 5, { services: [] })]) {
    assert.equal(append(samples, next).length, 1);
  }
});

test("monitor freshness, source, runtime errors and paused state take precedence", () => {
  const now = Date.parse(time(0));
  const snap = {kernel_ready:true,kernel:{status:"running",mixed_port:7890,pid:7,started_at:time(-1)},system_proxy:{status:"disabled"},
    routing_mode:"rule",tun:{status:"disabled"},instance_id:"current"};
  const source = {kind:"kernel",pid:7,started_at:time(-1)};
  const health = {mode:"rule",source,port:7890,condition:"healthy",checked_at:time(0),host:"www.gstatic.com",samples:[timing(95)]};
  const state = (s={}, h={}, dt=0, enabled=true) => linkState({...snap,...s},enabled,{...health,...h},now+dt,"current");
  assert.equal(state(), "healthy");
  assert.equal(state({}, {}, 90_000), "healthy");
  assert.equal(state({}, {}, 90_001), "expired");
  assert.equal(state({}, {}, -5001), "expired");
  assert.equal(state({}, {condition:"checking"}, 20_001), "expired");
  assert.equal(state({}, {condition:"checking"}), "checking");
  assert.equal(state({}, {condition:"failed"}, 0, false), "disabled");
  assert.equal(state({kernel_ready:false,kernel:{status:"stopped"}}), "standby");
  assert.equal(state({kernel_ready:false,kernel:{status:"error"}}), "core_error");
  assert.equal(state({system_proxy:{status:"conflict"}}), "takeover_error");
  assert.equal(state({tun_issue:"interface"}, {}, 0, false), "tun_error");
  assert.equal(state({instance_id:"old"}), "unknown");
  for (const h of [{mode:"direct"}, {port:7891}, {samples:[]}, {samples:[timing(-1)]}, {source:null},
    {source:{...source,pid:8}}, {source:{...source,started_at:time(-2)}}])
    assert.equal(state({}, h), "unknown");
  const tunnel = {kind:"tun",pid:24,interface_name:"utun3"};
  const tun = {tun:{status:"active",mixed_port:7890,pid:24,interface_name:"utun3"},kernel_ready:false,tun_proxy_ready:true};
  assert.equal(state(tun,{source:tunnel}), "healthy");
  assert.equal(state(tun), "unknown");
  assert.equal(state(tun,{source:{...tunnel,interface_name:"utun5"}}), "unknown");
  assert.equal(state(tun,{source:{...tunnel,pid:25}}), "unknown");
  assert.equal(state({...tun,tun_proxy_ready:false},{source:tunnel}), "unknown");
  for (const condition of ["failed","port_unavailable","direct_only","unverified","unknown"])
    assert.equal(state({}, {condition}), condition);
});

test("only identical advisories are quieted, never actions or worsening conditions", () => {
  const event = { kind: "alert", worst_service: "openai", worst_score: 57, timestamp: time(0) };
  const next = { ...event, timestamp: time(1) };
  assert.equal(repeatAdvisory(daily, null, next), false);
  assert.equal(repeatAdvisory(daily, event, next), true);
  assert.equal(repeatAdvisory(pro, event, next), false);
  for (const change of [{ worst_score: 55 }, { from_node: "B" }, { timestamp: time(15) },
    { kind: "paused" }, { kind: "auto_switched" }, { kind: "rolled_back" }]) {
    assert.equal(repeatAdvisory(daily, event, { ...next, ...change }), false);
  }
});

test("I41 snapshotOrder rejects malformed messages atomically without retiring live instance", () => {
  const accepts = snapshotOrder();
  assert.equal(accepts({ instance_id: "A", revision: 10 }), true);
  // Missing revision on a different instance must be rejected without retiring A.
  assert.equal(accepts({ instance_id: "B" }), false);
  assert.equal(accepts({ instance_id: "A", revision: 11 }), true);
  // NaN, negative, or non-integer revisions must never poison revision monotonicity.
  assert.equal(accepts({ instance_id: "A", revision: Number.NaN }), false);
  assert.equal(accepts({ instance_id: "A", revision: -1 }), false);
  assert.equal(accepts({ instance_id: "A", revision: 11.5 }), false);
  assert.equal(accepts({ instance_id: "A", revision: 5 }), false);
  assert.equal(accepts({ instance_id: "A", revision: 12 }), true);
  // Real restart retires A and resets revision cleanly.
  assert.equal(accepts({ instance_id: "B", revision: 0 }), true);
  assert.equal(accepts({ instance_id: "A", revision: 99 }), false);
  assert.equal(accepts({ instance_id: "B", revision: 0 }), false);
  assert.equal(accepts({ instance_id: "B", revision: 1 }), true);
});

test("I42 shrinking eval interval prunes stale tail samples from history chain", () => {
  let history = recordSample([], probe(0, 1000), 30);
  history = recordSample(history, probe(20, 200), 30);
  assert.equal(history.length, 2);
  // Shrinking interval to 5 min makes the 20-minute gap stale immediately.
  const pruned = recordSample(history, probe(20, 200), 5);
  assert.equal(pruned.length, 1);
  assert.equal(pruned[0].latency, 200);
});

test("nextLinkTickMs schedules only meaningful relative-time and expiry boundaries", () => {
  const t0 = Date.parse(time(0));
  const healthy = { condition: "healthy", checked_at: time(0), mode: "rule", port: 7890,
    source: { kind: "kernel", pid: 1, started_at: time(-1) }, host: "www.gstatic.com", samples: [timing(80)] };
  const exp = linkExpiry(healthy);
  // Healthy at t=0: wakes at 15s boundary (not 10s while text stays "刚刚更新").
  assert.equal(nextLinkTickMs(healthy, "healthy", t0, exp), 15_050);
  // Healthy at t=20s: wakes every 10s until 60s boundary.
  assert.equal(nextLinkTickMs(healthy, "healthy", t0 + 20_000, exp), 10_000);
  // Healthy at t=55s: wakes at 60s boundary ("1 分钟前").
  assert.equal(nextLinkTickMs(healthy, "healthy", t0 + 55_000, exp), 5_050);
  // Healthy at t=61s: wakes once at expiry (90s + 1ms), skipping intermediate ticks.
  assert.equal(nextLinkTickMs(healthy, "healthy", t0 + 61_000, exp), 29_001);
  // Non-healthy states don't display relative time; they wake once at expiry.
  const checking = { ...healthy, condition: "checking" };
  const checkExp = linkExpiry(checking);
  assert.equal(nextLinkTickMs(checking, "checking", t0, checkExp), 20_001);
  assert.equal(nextLinkTickMs(healthy, "failed", t0, exp), 90_001);
  // Already expired -> no timer.
  assert.equal(nextLinkTickMs(healthy, "healthy", exp + 5, exp), 0);
});
