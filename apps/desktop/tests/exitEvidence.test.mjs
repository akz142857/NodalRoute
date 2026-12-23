import test from "node:test";
import assert from "node:assert/strict";
import {
  geoHostingLabelKey, classifyIpTypeCategory, ipTypeTone, isHostingOrRiskType,
  proxyDetectionState,
} from "../src/ipClassification.ts";
import {
  addressFamilyLabel,
  dualStackNoteKey,
  extractCoverageParts,
  hasEvidenceConflict,
  normalizeRpkiState,
  priorRiskUnconfirmedSources,
  registrationDiffInfo,
  rpkiLabelKey,
  rpkiTone,
  sourceOutcomeLabelKey,
  targetKindLabelKey,
} from "../src/exitEvidence.ts";
import { measuredExit } from "../src/serviceExit.ts";

test("absent and negative hosting evidence never produces a residential badge", () => {
  for (const geo of [undefined, null, {}, { is_hosting: null }, { is_hosting: false }]) {
    const label = geoHostingLabelKey(geo);
    assert.equal(label, geo?.is_hosting === false ? "未标为机房（类型待确认）" : "类型未知");
    assert.equal(ipTypeTone(label), "neutral");
    assert.equal(isHostingOrRiskType(label), false);
    assert.equal(proxyDetectionState(label), "unknown");
  }
  assert.equal(classifyIpTypeCategory(geoHostingLabelKey({ is_hosting: true })), "hosting");
});

test("old and conflicting type labels cannot become green by substring", () => {
  for (const label of ["待确认（未证实住宅）", "类型冲突（机房 / 住宅）", "ISP（住宅属性未确认）"]) {
    assert.notEqual(ipTypeTone(label), "green");
    assert.equal(proxyDetectionState(label), "unknown");
  }
  assert.equal(classifyIpTypeCategory("类型冲突（机房 / 住宅）"), "conflict");
  assert.equal(proxyDetectionState("VPN / 公开代理"), "detected");
  assert.equal(ipTypeTone("Tor 退出节点"), "red");
});

test("RPKI distinguishes valid, invalid, not_found, missing_prefix, request_failed and legacy unknown", () => {
  const cases = [
    ["valid", undefined, "valid", "RPKI 有效", "green"],
    ["invalid_asn", undefined, "invalid", "RPKI 无效", "red"],
    ["not-found", undefined, "not_found", "RPKI 未找到 ROA", "neutral"],
    ["not_found", undefined, "not_found", "RPKI 未找到 ROA", "neutral"],
    ["missing_prefix", undefined, "missing_prefix", "缺少前缀（无法校验 RPKI）", "neutral"],
    ["request_failed", undefined, "request_failed", "RPKI 查询失败", "amber"],
    ["unknown", undefined, "unknown", "RPKI 状态未知", "neutral"],
  ];
  for (const [raw, state, expectedState, expectedLabel, expectedTone] of cases) {
    const normalized = normalizeRpkiState(raw, state);
    assert.equal(normalized, expectedState);
    assert.equal(rpkiLabelKey(normalized), expectedLabel);
    assert.equal(rpkiTone(normalized), expectedTone);
  }
});

test("E04/E05/E10 helpers preserve target isolation, single-stack neutrality, registration separation, and legacy compatibility", () => {
  assert.equal(targetKindLabelKey("manual_query"), "手动查询（不证明实时出口）");
  assert.equal(targetKindLabelKey("service_host"), "服务实测");
  assert.equal(sourceOutcomeLabelKey("timeout"), "超时");
  assert.equal(sourceOutcomeLabelKey("unsupported"), "不支持");
  assert.equal(addressFamilyLabel("ipv6"), "IPv6");
  assert.equal(addressFamilyLabel("unknown"), null);

  // Single-stack missing family never claims a leak
  assert.equal(dualStackNoteKey("ipv6_unavailable"), "IPv6 未响应（不推断泄露）");
  assert.equal(dualStackNoteKey(null), null);

  // Registration country differs from observed location without treating it as drift
  const diff = registrationDiffInfo({
    schema_version: 1,
    target: { kind: "service_host", address_family: "ipv4", probe_method: "test", proves_live_exit: true },
    sources: [],
    coverage: {
      total_sources: 3, answered_sources: 2, positive_sources: 1, negative_sources: 1,
      failed_sources: 1, timeout_sources: 1, disabled_sources: 0, unsupported_sources: 0,
    },
    verdict: {
      network_type: { kind: "hosting", label: "机房 / 数据中心", conflict: false, supporting_sources: [], coverage: { total_sources: 1, answered_sources: 1, positive_sources: 1, negative_sources: 0, failed_sources: 0, timeout_sources: 0, disabled_sources: 0, unsupported_sources: 0 } },
      proxy_attribute: { conflict: false, supporting_sources: [], coverage: { total_sources: 0, answered_sources: 0, positive_sources: 0, negative_sources: 0, failed_sources: 0, timeout_sources: 0, disabled_sources: 0, unsupported_sources: 0 } },
      location: { observed_country_code: "SG", registered_country_code: "US", registration_differs: true, observed_location_conflict: false, supporting_sources: [], coverage: { total_sources: 2, answered_sources: 2, positive_sources: 2, negative_sources: 0, failed_sources: 0, timeout_sources: 0, disabled_sources: 0, unsupported_sources: 0 } },
      reputation: { conflict: false, supporting_sources: [], coverage: { total_sources: 0, answered_sources: 0, positive_sources: 0, negative_sources: 0, failed_sources: 0, timeout_sources: 0, disabled_sources: 0, unsupported_sources: 0 } },
    },
    stale: false,
  });
  assert.deepEqual(diff, { observed: "SG", registered: "US" });

  // Legacy reports without exit_evidence return null cleanly
  assert.equal(extractCoverageParts(undefined), null);
  assert.equal(registrationDiffInfo(null), null);
  assert.equal(priorRiskUnconfirmedSources(null), null);
  assert.equal(hasEvidenceConflict(null), false);
  assert.equal(measuredExit({ id: "gemini", exit_ip: "1.1.1.1", exit_trace: null }), null);

  // E08 prior risk unconfirmed and cross-source conflict helpers
  const baseEv = {
    schema_version: 1,
    target: { kind: "service_host", address_family: "ipv4", probe_method: "test", proves_live_exit: true },
    sources: [],
    coverage: {
      total_sources: 2, answered_sources: 0, positive_sources: 0, negative_sources: 0,
      failed_sources: 1, timeout_sources: 1, disabled_sources: 1, unsupported_sources: 0,
    },
    verdict: {
      network_type: { kind: "unknown", label: "类型未知", conflict: false, supporting_sources: [], coverage: { total_sources: 0, answered_sources: 0, positive_sources: 0, negative_sources: 0, failed_sources: 0, timeout_sources: 0, disabled_sources: 0, unsupported_sources: 0 } },
      proxy_attribute: { conflict: false, supporting_sources: [], coverage: { total_sources: 0, answered_sources: 0, positive_sources: 0, negative_sources: 0, failed_sources: 0, timeout_sources: 0, disabled_sources: 0, unsupported_sources: 0 } },
      location: { observed_location_conflict: true, supporting_sources: [], coverage: { total_sources: 0, answered_sources: 0, positive_sources: 0, negative_sources: 0, failed_sources: 0, timeout_sources: 0, disabled_sources: 0, unsupported_sources: 0 } },
      reputation: { has_risk_signal: null, conflict: false, prior_risk_unconfirmed: true, prior_risk_sources: ["dnsbl"], supporting_sources: [], coverage: { total_sources: 1, answered_sources: 0, positive_sources: 0, negative_sources: 0, failed_sources: 1, timeout_sources: 1, disabled_sources: 0, unsupported_sources: 0 } },
    },
    stale: false,
  };
  assert.deepEqual(priorRiskUnconfirmedSources(baseEv), ["dnsbl"]);
  assert.equal(hasEvidenceConflict(baseEv), true);
  // Current confirmed hit supersedes prior_risk_unconfirmed
  assert.equal(
    priorRiskUnconfirmedSources({
      ...baseEv,
      verdict: { ...baseEv.verdict, reputation: { ...baseEv.verdict.reputation, has_risk_signal: true } },
    }),
    null,
  );
  // Stale evidence never surfaces active unconfirmed or conflict badges
  assert.equal(priorRiskUnconfirmedSources({ ...baseEv, stale: true }), null);
  assert.equal(hasEvidenceConflict({ ...baseEv, stale: true }), false);
});
