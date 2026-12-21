import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { guardTone } from "../src/protection.ts";
import { english } from "../src/en.ts";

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

test("anti-drift DNS and Tailscale protection errors are translated and routed in formatError", () => {
  const dnsErr = "无法核验防漂移 DNS 规则，请重新开启 TUN 后重试。";
  const tsErr = "请先连接 Tailscale，启用共存与地址绕过并检查地址冲突。";
  assert.ok(english[dnsErr], "missing English translation for anti-drift DNS error");
  assert.ok(english[tsErr], "missing English translation for Tailscale protection error");
  const apiSource = readFileSync(new URL("../src/api.ts", import.meta.url), "utf8");
  assert.match(apiSource, /无法核验防漂移 DNS 规则/, "formatError must match anti-drift DNS error");
  assert.match(apiSource, /e\.message\.includes\("Tailscale"\)/, "formatError must match Tailscale errors");
});
