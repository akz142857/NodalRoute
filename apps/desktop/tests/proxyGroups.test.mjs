import test from "node:test";
import assert from "node:assert/strict";
import { proxyGroups, isSelector, isInventory, isProxyNode, previewGroups } from "../src/proxyGroups.ts";
import { scrubIpAddresses } from "../src/ipPrivacy.ts";

const selector = (name, ...all) => ({ name, type: "Selector", now: all[0], all });
const groups = [
  selector("AI", "A"),
  { name: "GLOBAL", type: "Fallback", now: "AI", all: ["AI", "A", "B", "C", "D", "Manual", "direct"] },
  { name: "Auto", type: "URLTest", now: "B", all: ["A", "B"] },
  selector("Manual", "A", "B"),
  selector("_Hidden", "D"),
];
const nodes = Object.fromEntries(["A", "B", "C", "D", "direct"].map(name => [
  name, { name, type: name === "direct" ? "Direct" : "Trojan" },
]));
const snapshot = { groups, nodes, global_outbound: "Manual" };

test("the applied route wins over the synthetic default, even if its selector is hidden", () => {
  const result = proxyGroups(snapshot, "global", false);
  assert.equal(result.primary, groups[3]);
  assert.deepEqual(result.visibleGroups.map(g => g.name), ["Manual", "AI", "Auto", "GLOBAL"]);
  assert.equal(result.policyCount, 3);
  assert.equal(result.hiddenGroupCount, 1);
  assert.equal(result.manualGroups.get("A"), "Manual");
  assert.equal(result.manualGroups.has("C"), false);
  assert.equal(result.hiddenMembers.has("D"), true);
  assert.equal(proxyGroups({ ...snapshot, global_outbound: "_Hidden" }, "global", false).visibleGroups[0], groups[4]);
  assert.equal(proxyGroups({ ...snapshot, global_outbound: null }, "global", false).primary, undefined);
  for (const mode of ["rule", "direct"]) {
    assert.equal(proxyGroups(snapshot, mode, true).primary, undefined);
  }
});

test("the inventory contains only individual proxy nodes and never acts as a selector", () => {
  for (const showHidden of [false, true]) {
    const { visibleGroups } = proxyGroups(snapshot, "rule", showHidden);
    const inventory = visibleGroups.at(-1);
    assert.equal(isInventory(inventory), true);
    assert.equal(isSelector(inventory), false);
    assert.equal(inventory.now, null);
    assert.deepEqual(inventory.all, ["A", "B", "C", "D"]);
    assert.equal(groups[1].now, "AI");
    assert.equal(isSelector(groups[2]), false);
  }
  const only = proxyGroups({ groups: [groups[1]], nodes }, "global", false);
  assert.equal(only.policyCount, 0);
  assert.equal(only.visibleGroups.length, 1);
  assert.equal(only.primary, undefined);
});

test("name alone cannot hide or enable a real group, in preview or live mode", () => {
  for (const type of ["selector", "Selector", "URLTest", "Unknown"]) {
    const real = { ...selector("GLOBAL", "A"), type };
    for (const mode of ["global", "rule", "direct"]) {
      const result = proxyGroups({ groups: [groups[0], real], nodes, global_outbound: "GLOBAL" }, mode, false);
      assert.equal(result.visibleGroups.includes(real), true);
      assert.equal(isInventory(real), false);
      assert.equal(isSelector(real), type.toLowerCase() === "selector");
      assert.equal(result.primary === real, mode === "global");
    }
  }
});

test("generated global replaces only its duplicate when active and keeps Auto and AI independent", () => {
  const global = { ...selector("GLOBAL", "GLOBAL · Auto", "Manual", "A", "B", "C"),
    automatic: "GLOBAL · Auto", follow: "Manual", now: "C", effective: "C" };
  const auto = { ...selector("Auto", "Auto · URLTest", "A", "B"), automatic: "Auto · URLTest" };
  const snapshot = { groups: [auto, groups[3], groups[0], global], nodes, global_outbound: "GLOBAL" };
  const active = proxyGroups(snapshot, "global", true);
  assert.deepEqual(active.visibleGroups.map(g => g.name), ["GLOBAL", "Auto", "AI"]);
  assert.equal(active.primary, global);
  assert.equal(active.manualGroups.get("B"), "GLOBAL");
  for (const mode of ["rule", "direct"]) {
    const result = proxyGroups(snapshot, mode, false);
    assert.deepEqual(result.visibleGroups.slice(0, -1).map(g => g.name), ["Auto", "Manual", "AI"]);
    const standalone = result.visibleGroups.at(-1);
    assert.deepEqual(standalone.all, ["C"]);
    assert.equal(standalone.type, "Ungrouped");
    assert.equal(isSelector(standalone), false);
    assert.equal(result.policyCount, 3);
    const covered = { ...snapshot, groups: [...snapshot.groups, selector("_hidden", "C")] };
    assert.equal(proxyGroups(covered, mode, false).visibleGroups.length, 3);
    assert.equal(result.primary, undefined);
  }
  const extra = {...snapshot, groups: [global, selector("Manual", "A", "D")]};
  assert.equal(proxyGroups(extra, "global", false).visibleGroups.length, 2);
});

test("offline previews hide only matching implementation groups", () => {
  const parent = {...selector("GLOBAL", "GLOBAL · Auto", "Manual", "A", "B"), now: "Manual"};
  const manual = selector("Manual", "A", "B");
  const auto = selector("Auto", "Auto · URLTest", "A", "B");
  const test = {...selector("Auto · URLTest", "A", "B"), type:"urltest"};
  const privateChild = selector("GLOBAL · Auto", "A", "B");
  assert.deepEqual(previewGroups([parent, privateChild]), [parent, privateChild]);
  const projected = previewGroups([manual, auto, parent, { ...privateChild, now: null }, test]);
  assert.deepEqual(projected.map(g => g.name), ["Manual","Auto","GLOBAL"]);
  assert.equal(projected[1].automatic, test.name);
  assert.equal(projected[2].follow, manual.name);
  assert.equal(previewGroups([auto, {...test, all:["C"]}]).length, 2);
});

test("I72: isProxyNode tolerates missing types and scrubIpAddresses masks embedded IPv4/IPv6 without breaking timestamps", () => {
  assert.equal(isProxyNode(undefined), false);
  assert.equal(isProxyNode(null), false);
  assert.equal(isProxyNode("direct"), false);
  assert.equal(isProxyNode("vless"), true);

  const sample = "12:34:56 dial tcp 198.51.100.42:443 via 2001:db8:85a3::8a2e/64 subnet 10.0.1.0/24";
  assert.equal(scrubIpAddresses(sample, false), sample);
  const masked = scrubIpAddresses(sample, true);
  assert.ok(masked.includes("12:34:56"), "clock timestamp must stay readable");
  assert.ok(!masked.includes("198.51.100.42"), "IPv4 must be masked");
  assert.ok(!masked.includes("2001:db8:85a3::8a2e"), "IPv6 must be masked");
  assert.ok(!masked.includes("10.0.1.0/24"), "CIDR must be masked");
});
