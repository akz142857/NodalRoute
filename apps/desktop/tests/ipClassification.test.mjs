import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  classifyIpTypeCategory,
  geoHostingLabelKey,
  ipTypeTone,
  isHostingOrRiskType,
  proxyDetectionState,
} from "../src/ipClassification.ts";
import { english } from "../src/en.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const desktopRoot = path.resolve(__dirname, "..");

test("geoHostingLabelKey never renders unknown is_hosting as non-hosting or residential", () => {
  assert.equal(geoHostingLabelKey(null), "类型未知");
  assert.equal(geoHostingLabelKey(undefined), "类型未知");
  assert.equal(geoHostingLabelKey({}), "类型未知");
  assert.equal(geoHostingLabelKey({ is_hosting: null }), "类型未知");
  assert.equal(geoHostingLabelKey({ is_hosting: false }), "未标为机房（类型待确认）");
  assert.equal(geoHostingLabelKey({ is_hosting: true }), "机房 / 数据中心");

  for (const input of [null, undefined, {}, { is_hosting: null }, { is_hosting: false }]) {
    const label = geoHostingLabelKey(input);
    assert.notEqual(label, "非机房");
    assert.ok(!label.includes("住宅"));
  }
});

test("classifyIpTypeCategory separates unknown, unconfirmed, conflict, hosting, residential, proxy, and Tor", () => {
  const cases = [
    [null, "unknown", false, "neutral", "unknown"],
    ["", "unknown", false, "neutral", "unknown"],
    ["-", "unknown", false, "neutral", "unknown"],
    ["类型未知", "unknown", false, "neutral", "unknown"],
    ["未知类型", "unknown", false, "neutral", "unknown"],
    ["未标为机房（类型待确认）", "unconfirmed", false, "neutral", "unknown"],
    ["待确认（未证实住宅）", "unconfirmed", false, "neutral", "unknown"],
    ["ISP（住宅属性未确认）", "unconfirmed", false, "neutral", "unknown"],
    ["类型冲突（机房 / 住宅）", "conflict", true, "amber", "unknown"],
    ["类型冲突（机房 / ISP）", "conflict", true, "amber", "unknown"],
    ["机房 / 数据中心", "hosting", true, "amber", "unknown"],
    ["住宅 / 宽带 ISP", "residential", false, "green", "unknown"],
    ["VPN / 公开代理", "proxy", true, "red", "detected"],
    ["公开代理 / VPN", "proxy", true, "red", "detected"],
    ["Tor 退出节点", "tor", true, "red", "unknown"],
  ];

  for (const [label, category, risky, tone, proxyState] of cases) {
    assert.equal(classifyIpTypeCategory(label), category, `category for ${String(label)}`);
    assert.equal(isHostingOrRiskType(label), risky, `risky for ${String(label)}`);
    assert.equal(ipTypeTone(label), tone, `tone for ${String(label)}`);
    assert.equal(proxyDetectionState(label), proxyState, `proxyState for ${String(label)}`);
  }
});

test("English catalog includes all PR1 classification, isolation, and settings keys", () => {
  const requiredKeys = [
    "机房 / 数据中心",
    "住宅 / 宽带 ISP",
    "类型未知",
    "未标为机房（类型待确认）",
    "类型冲突（机房 / 住宅）",
    "高风险 · 建议切换节点并复核出口",
    "出口情报标记为公开代理/VPN",
    "本次实测未见 WAF 挑战或额外风险信号，全端点可达（未采集项不参与判定）",
    "出口 IP 属性为{0}",
    "出口 IP 类型存在多源分歧（{0}）",
    "网络加固与链式代理",
    "已跳过直连对照",
    "已跳过直连对照（受保护或已关闭）",
    "外部 IP 情报查询",
    "开启后向第三方 HTTPS 地理、信誉、PTR、DNSBL 与 RDAP 服务查询出口属性；关闭后不发出第三方情报请求。隐藏 IP 仅影响界面显示。",
    "已关闭外部 IP 情报查询，未发送第三方请求。可在设置中开启。",
    "服务路由存在未完成的恢复记录，已暂停旁路直连与外部探测。",
    "服务固定出口或阻止策略已暂停该域名的直连对比测试。",
    "服务固定出口或阻止策略处于离线或未核实状态，已暂停旁路探测，原有阻断保持有效。",
    "保护或虚拟网卡状态未确认，已暂停直连对比测试。",
    "保护或虚拟网卡状态未确认，已暂停直连探测。",
    "当前保护状态不允许直连泄漏检测。",
  ];

  for (const key of requiredKeys) {
    assert.equal(typeof english[key], "string", `missing English translation for: ${key}`);
    assert.ok(english[key].trim().length > 0, `empty English translation for: ${key}`);
  }
});

test("UI components remove misleading account-preservation and non-hosting copy", () => {
  const evalPanel = fs.readFileSync(
    path.join(desktopRoot, "src/components/EvalEngineV3Panel.tsx"),
    "utf8",
  );
  assert.ok(!evalPanel.includes("保号推荐"));
  assert.ok(!evalPanel.includes("住宅 IP 纯净度"));

  const probePanel = fs.readFileSync(
    path.join(desktopRoot, "src/components/NetworkProbePanel.tsx"),
    "utf8",
  );
  assert.ok(!probePanel.includes('"非机房"'));
  assert.ok(!probePanel.includes("链式住宅落地"));
});
