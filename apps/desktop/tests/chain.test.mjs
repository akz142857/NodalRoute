import test from "node:test";
import assert from "node:assert/strict";
import { chainChoices, chainImpact, chainNodes, chainScope, isolatedChainScope, reachable } from "../src/chain.ts";

const nodes = chainNodes({ outbounds: [
  { tag: "Office", type: "selector", outbounds: ["Auto", "A"] },
  { tag: "Auto", type: "urltest", outbounds: ["B"] },
  { tag: "A", type: "socks", password: "omitted" },
  { tag: "B", type: "vless", detour: "C" },
  { tag: "C", type: "http" },
  { tag: "D", type: "http" },
  { tag: "DIRECT", type: "direct" },
  { tag: "Reject", type: "block" },
  { tag: "DNS", type: "dns" },
] });

test("only concrete exits and valid relays are offered, without connection secrets", () => {
  const { relays, exits } = chainChoices(nodes, new Map(), []);
  assert.deepEqual(exits.map(n => n.tag), ["A", "B", "C", "D"]);
  assert.deepEqual(relays.map(n => n.tag), ["Office", "Auto", "A", "B", "C", "D"]);
  assert.equal("password" in nodes.get("A"), false);
});

test("relay-first and exit-first choices exclude identical cycles through groups and detours", () => {
  const { relays, exits, forward, reverse } = chainChoices(nodes, new Map(), []);
  assert.deepEqual(reachable(forward, "Office"), new Set(["Office", "Auto", "A", "B", "C"]));
  for (const relay of relays) for (const exit of exits) {
    assert.equal(reachable(forward, relay.tag).has(exit.tag), reachable(reverse, exit.tag).has(relay.tag));
  }
});

test("replacing or removing an unsaved chain changes available nodes immediately", () => {
  const saved = new Map([["B", "C"]]);
  const rule = { enabled: true, landing_tag: "B", transit_tag: "D" };
  const draft = chainChoices(nodes, saved, [rule]);
  assert.deepEqual(reachable(draft.forward, "B"), new Set(["B", "D"]));
  const removed = chainChoices(nodes, saved, []);
  assert.deepEqual(reachable(removed.forward, "B"), new Set(["B"]));
});

test("shared detours require isolation and unchanged paths still require an explicit target", () => {
  const map = chainNodes({outbounds: [
    ...["Video", "AI", "Default"].map(tag => ({tag, type:"selector", outbounds:["Exit"]})),
    {tag:"Exit",type:"http",detour:"A"},
    {tag:"A",type:"socks"}, {tag:"B",type:"socks"},
  ]});
  const choices = chainChoices(map, new Map(), []);
  assert.equal(chainScope(map, choices, "Exit", "A", "").group, "");
  assert.equal(chainScope(map, choices, "Exit", "B", "foreign").group, "");
  assert.deepEqual(chainScope(map, choices, "Exit", "B", "AI").conflicts, ["Default","Video"]);
  assert.deepEqual(chainScope(map, choices, "Exit", "A", "AI").conflicts, []);
  assert.deepEqual(chainScope(map, choices, "Exit", "", "AI").conflicts, ["Default","Video"]);
});

test("indirect consumers block switching even when the native detour is unchanged", () => {
  const map = chainNodes({outbounds: [
    {tag:"Parent",type:"urltest",outbounds:["AI"]},
    {tag:"AI",type:"selector",outbounds:["Exit"]},
    {tag:"Exit",type:"http",detour:"A"}, {tag:"A",type:"socks"},
  ]});
  const scope = chainScope(map, chainChoices(map, new Map(), []), "Exit", "A", "AI");
  assert.deepEqual(scope.groups.map(g => g.tag), ["AI"]);
  assert.deepEqual(scope.conflicts, ["Parent"]);
});

test("preview includes hidden parents, group detours and non-group consumers", () => {
  const map = chainNodes({outbounds: [
    {tag:"AI", type:"selector", outbounds:["Exit"], refs:["独立路由或默认出口","dns"]},
    {tag:"Exit", type:"http", detour:"A", refs:["独立路由或默认出口"]},
    {tag:"Other ", type:"selector", detour:"Exit", outbounds:["A"]},
    {tag:"A", type:"socks"}, {tag:"B", type:"socks"},
  ]});
  const choices = chainChoices(map, new Map(), []);
  assert.ok(!choices.relays.some(n => n.tag === "Other "));
  assert.deepEqual(chainScope(map, choices, "Exit", "A", "AI").conflicts, ["dns"]);
  assert.deepEqual(chainScope(map, choices, "Exit", "B", "AI").conflicts, ["Other ", "dns", "独立路由或默认出口"]);
});

test("isolatedChainScope hides generated clones, auto-selects single group, and reports group consumers without blocking", () => {
  const map = chainNodes({ outbounds: [
    { tag: "Proxy", type: "selector", outbounds: ["HK", "US", "HK → US"], refs: ["独立路由或默认出口", "dns"] },
    { tag: "HK", type: "socks" },
    { tag: "US", type: "socks" },
    { tag: "HK → US", type: "socks", detour: "HK", chain_clone: true },
  ] });
  const choices = chainChoices(map, new Map(), []);
  assert.deepEqual(choices.exits.map(n => n.tag), ["HK", "US"]);
  assert.deepEqual(choices.relays.map(n => n.tag), ["Proxy", "HK", "US"]);
  const scope = isolatedChainScope(map, choices, "US", "HK", "");
  assert.equal(scope.group, "Proxy");
  assert.equal(scope.autoSelected, true);
  assert.deepEqual(scope.groupConsumers, ["dns"]);
  assert.equal(scope.cycleBlocked, false);
});

test("isolatedChainScope prevents cycles into target selectors and prefers groups containing landing", () => {
  const map = chainNodes({ outbounds: [
    { tag: "Other", type: "selector", outbounds: ["HK"] },
    { tag: "AI", type: "selector", outbounds: ["US"] },
    { tag: "Manual-Exit", type: "selector", outbounds: ["HK", "US"] },
    { tag: "Parent", type: "selector", outbounds: ["AI", "Other", "Manual-Exit"] },
    { tag: "HK", type: "socks" },
    { tag: "US", type: "socks" },
  ] });
  const choices = chainChoices(map, new Map(), []);
  // Transit HK does not reach any selector; AI contains US so AI comes first when no preferredGroup is given.
  const normal = isolatedChainScope(map, choices, "US", "HK", "");
  assert.equal(normal.groups[0].tag, "AI");
  assert.equal(normal.group, "AI");
  assert.equal(normal.autoSelected, true);
  assert.equal(normal.cycleBlocked, false);
  // With preferredGroup=Manual-Exit (containing US), smart default selects Manual-Exit immediately.
  const preferred = isolatedChainScope(map, choices, "US", "HK", "", "Manual-Exit");
  assert.equal(preferred.groups[0].tag, "Manual-Exit");
  assert.equal(preferred.group, "Manual-Exit");
  assert.equal(preferred.autoSelected, true);
  // Transit Parent reaches Parent, AI, Other, Manual-Exit -> all selectors would form cycles!
  const blocked = isolatedChainScope(map, choices, "US", "Parent", "", "Manual-Exit");
  assert.equal(blocked.groups.length, 0);
  assert.equal(blocked.cycleBlocked, true);
});

test("chainImpact reports a replaced chain and the exit a group falls back to", () => {
  const rule = { id: "x", enabled: true, landing_tag: "US", transit_tag: "HK", group: "AI", isolated: true,
    active_in_group: true, fallback: { tag: "direct", proxy_only: false } };
  const change = { action: "disable", landing: "US", transit: "HK", group: "AI" };
  assert.deepEqual(chainImpact([rule], change), {
    replaced: undefined, released: { group: "AI", tag: "direct", proxy_only: false } });
  // Same group: the new clone is selected right after the reload.
  assert.deepEqual(chainImpact([rule], { ...change, action: "apply", transit: "SG" }), { replaced: rule, released: undefined });
  // Moving to another group releases the old one.
  const moved = chainImpact([rule], { ...change, action: "apply", group: "Video" });
  assert.equal(moved.replaced, rule);
  assert.equal(moved.released.group, "AI");
  assert.deepEqual(chainImpact([rule], { ...change, action: "apply" }), { replaced: undefined, released: undefined });
  assert.deepEqual(chainImpact([{ ...rule, active_in_group: false }], change).released, undefined);
  assert.deepEqual(chainImpact([rule], { ...change, landing: "JP" }), {});
  assert.deepEqual(chainImpact([rule], { ...change, action: "acknowledge" }), {});
});
