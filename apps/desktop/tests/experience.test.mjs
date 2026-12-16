// Run with node --experimental-strip-types --test tests/experience.test.mjs
import test from "node:test";
import assert from "node:assert/strict";
import { resolveExperience, repeatAdvisory } from "../src/experience.ts";
import { recordSample, linkQuality, fresh } from "../src/quality.ts";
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

test("fallback, isolated spike, bounded adjustment, sustained jitter, quick recovery", () => {
  assert.equal(daily.id, "daily");
  assert.equal(resolveExperience("unsupported"), daily);
  let history = append([], probe(0, 180));
  assert.equal(linkQuality(daily, history).grade, 5);
  const spike = probe(1, 1065, 225);
  assert.equal(linkQuality(daily, append([], spike)).grade, 3);
  history = append(history, spike);
  assert.equal(append(history, spike), history);
  assert.equal(linkQuality(daily, history).average, 711);
  assert.equal(linkQuality(daily, history).grade, 4);
  assert.equal(linkQuality(pro, history).grade, 1);
  assert.equal(linkQuality(pro, history).average, null);
  assert.equal(spike.avg_latency_ms, 1065);
  history = append(history, probe(2, 900, 180));
  assert.equal(linkQuality(daily, history).grade, 2);
  history = append(history, probe(3, 200));
  assert.equal(linkQuality(daily, history).grade, 5);
  assert.equal(linkQuality(daily, history).average, 578);
  assert.equal(linkQuality(daily, append(history, probe(4, 4000))).grade, 3);
});

test("professional thresholds include boundary values and exclude unrelated scores", () => {
  for (const [latency, jitter, score, grade] of [
    [250, 12, 95, 5], [251, 12, 95, 4], [500, 35, 85, 4], [500, 36, 85, 3],
    [900, 80, 70, 3], [901, 80, 70, 2], [1500, 150, 50, 2], [1501, 150, 50, 1],
    [180, 5, 49, 1], [180, null, 98, 4], [null, 12, 97, 0], [180, -1, 98, 0],
  ]) {
    const report = probe(0, latency, jitter, { network_score: 15, network_breakdown: { link_quality_score: score } });
    assert.equal(linkQuality(pro, append([], report)).grade, grade);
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

test("confirmed monitor failures override pending and healthy reports in either mode", () => {
  const good = append([], probe(0, 120));
  for (const mode of [daily, pro]) {
    for (const failure of ["port_unavailable", "proxy_failed", "both_failed"]) {
      assert.equal(linkQuality(mode, [], failure).grade, 1);
      assert.equal(linkQuality(mode, good, failure).grade, 1);
    }
    assert.equal(linkQuality(mode, good, "direct_failed").grade, 5);
    assert.equal(linkQuality(mode, []).grade, 0);
  }
  const failed = append(good, probe(1, null, null, { services: [{ endpoints: [{ reachable: false }] }] }));
  assert.equal(linkQuality(daily, failed).grade, 2);
  assert.equal(linkQuality(pro, failed).grade, 1);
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
