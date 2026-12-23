import test from "node:test";
import assert from "node:assert/strict";
import {
  geoHostingLabelKey, classifyIpTypeCategory, ipTypeTone, isHostingOrRiskType,
  proxyDetectionState,
} from "../src/ipClassification.ts";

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
