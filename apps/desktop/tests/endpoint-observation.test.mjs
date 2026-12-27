import assert from "node:assert/strict";
import test from "node:test";
import {
  challengeRatePct,
  endpointResponseLabelKey,
  endpointToneClass,
  matchServiceTrend,
} from "../src/endpointObservation.ts";
import { english } from "../src/en.ts";

function ep(overrides = {}) {
  return {
    name: "Anthropic API",
    host: "api.anthropic.com",
    reachable: true,
    status_code: 405,
    latency_ms: 210,
    timing: null,
    cf_mitigated: null,
    geo_blocked: false,
    error: null,
    ...overrides,
  };
}

test("I104: matchServiceTrend rejects running, stale, or mismatched endpoint arrays", () => {
  const svc = {
    id: "claude",
    name: "Claude",
    score: 80,
    score_label: "",
    ip_type: "",
    cf_challenged: false,
    dnsbl_hits: 0,
    dnsbl_total: 0,
    tor_exit: false,
    evidence_items: [],
    score_reasons: [],
    region_note: "",
    status: "ok",
    endpoints: [ep({ host: "claude.ai" }), ep()],
  };
  const advice = {
    id: "a1",
    group: null,
    current: null,
    service: null,
    candidate: null,
    candidate_samples: 0,
    candidate_score: null,
    armed: false,
    reason: "stable",
    samples: [],
    trends: [
      {
        service: "claude",
        samples: 4,
        endpoints: [
          { responses: 4, challenges: 4, p50_ms: 200, p95_ms: 250 },
          { responses: 4, challenges: 0, p50_ms: 180, p95_ms: 220 },
        ],
        comparison: null,
      },
    ],
  };

  assert.equal(matchServiceTrend(svc, advice, true, true), undefined);
  assert.equal(matchServiceTrend(svc, advice, false, false), undefined);
  assert.equal(matchServiceTrend(svc, advice, false, true)?.samples, 4);

  // Mismatched endpoint length must never align trend[i] to the wrong endpoint.
  const mismatched = {
    ...advice,
    trends: [{ ...advice.trends[0], endpoints: advice.trends[0].endpoints.slice(0, 1) }],
  };
  assert.equal(matchServiceTrend(svc, mismatched, false, true), undefined);
});

test("endpointResponseLabelKey, endpointToneClass, and challengeRatePct handle boundaries and i18n", () => {
  assert.equal(endpointToneClass(ep({ status_code: 405, latency_ms: 200 })), "text-[var(--ds-green)]");
  assert.equal(endpointToneClass(ep({ status_code: 401, latency_ms: 200 })), "text-[var(--ds-green)]");
  assert.equal(endpointToneClass(ep({ status_code: 405, latency_ms: 950 })), "text-[var(--ds-amber)]");
  assert.equal(endpointToneClass(ep({ status_code: 403, cf_mitigated: "challenge" })), "text-[var(--ds-amber)]");
  assert.equal(endpointToneClass(ep({ status_code: 503 })), "text-[var(--ds-amber)]");
  assert.equal(endpointToneClass(ep({ reachable: false, status_code: null })), "text-[var(--ds-red)]");

  for (const [sample, expected] of [
    [ep({ status_code: 503 }), "服务异常"],
    [ep({ status_code: 403 }), "请求受限"],
    [ep({ status_code: 429 }), "请求受限"],
    [ep({ status_code: 405 }), "方法不支持"],
    [ep({ status_code: 401 }), "需要认证"],
    [ep({ status_code: 200 }), "有响应"],
    [ep({ status_code: 403, cf_mitigated: "challenge" }), "WAF 挑战"],
    [ep({ status_code: 403, geo_blocked: true }), "拒访"],
    [ep({ reachable: false, status_code: null, error: "Redirect" }), "跳转失败"],
    [ep({ reachable: false, status_code: null, error: "Timeout" }), "无响应"],
  ]) {
    const key = endpointResponseLabelKey(sample);
    assert.equal(key, expected);
    assert.ok(english[key], `missing English translation for ${key}`);
  }

  assert.equal(challengeRatePct(0, 0), null);
  assert.equal(challengeRatePct(5, 4), 100);
  assert.equal(challengeRatePct(-1, 4), 0);
  assert.equal(challengeRatePct(1, 3), 33);
  assert.ok(english["{0} 跳转后未完成响应"]);
});
