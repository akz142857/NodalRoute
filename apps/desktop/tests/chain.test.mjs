import test from "node:test";
import assert from "node:assert/strict";
import { chainChoices, chainNodes, reachable } from "../src/chain.ts";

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
