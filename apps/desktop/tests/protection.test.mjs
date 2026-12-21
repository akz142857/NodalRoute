import test from "node:test";
import assert from "node:assert/strict";
import { guardTone } from "../src/protection.ts";

test("protection badges only turn green with a verified scope", () => {
  const active = { state: "verified", mode: "node", node: "SG-02", count: 1 };
  assert.equal(guardTone(active), "green");
  assert.equal(guardTone({ ...active, state: "off" }), "neutral");
  for (const state of ["blocked", "outside"]) assert.equal(guardTone({ ...active, state }), "red");
  for (const patch of [{ state: "unknown" }, { state: "recovering" }, { node: null },
    { mode: null }, { count: 0 }, { mode: "region", region: null }]) {
    assert.equal(guardTone({ ...active, ...patch }), "amber");
  }
});
