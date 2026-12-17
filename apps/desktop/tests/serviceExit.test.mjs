import test from "node:test";
import assert from "node:assert/strict";
import { measuredExit, observeExit } from "../src/serviceExit.ts";
import { containsAddress, maskNodeName } from "../src/ipPrivacy.ts";

test("route labels and guard messages mask embedded addresses without changing normal names", () => {
  for (const name of [
    "1.1.1.1", "London 1.1.1.1:443", "切换到 1.1.1.1（节点）", "2001:db8::1",
    "Exit [2001:db8::1]:443", "地址 ::ffff:1.1.1.1", "IP 1.1.1.1 and 8.8.8.8",
  ]) {
    assert.equal(maskNodeName(name, false), name);
    assert.equal(containsAddress(name), true);
    assert.doesNotMatch(maskNodeName(name, true), /1\.1\.1\.1|8\.8\.8\.8|2001:db8::1/);
  }
  assert.equal(maskNodeName("London 1.1.1.1:443", true), "London 1.1.*.*:443");
  assert.equal(maskNodeName("2001:db8::1", true), "2001:db8::****");
  assert.equal(maskNodeName("AI · Tokyo 02", true), "AI · Tokyo 02");
});

let revision = 0;
const sample = (ip, host = "claude.ai", error = null) => ({
  id: "claude", exit_ip: ip,
  exit_trace: { host, checked_at: new Date(Date.UTC(2026, 11, 17, 4, 0, revision++)).toISOString(), error },
});

test("failed and legacy samples never become the current exit", () => {
  const history = new Map();
  const first = sample("203.0.113.1");
  assert.equal(observeExit(history, first), false);
  for (const record of [
    { id: "claude", exit_ip: "203.0.113.2" },
    sample("203.0.113.2", "claude.ai", "timeout"),
    sample(null),
  ]) {
    assert.equal(measuredExit(record), null);
    assert.equal(observeExit(history, record), false);
  }
  assert.equal(observeExit(history, first), false);
  assert.equal(observeExit(history, sample("203.0.113.2")), true);
});

test("malformed service IPs never replace either address family baseline", () => {
  const history = new Map();
  for (const ip of ["1.1.1.1", "2606:4700:4700::1111"]) observeExit(history, sample(ip));
  for (const ip of ["", "n/a", "1", "300.2.3.4", "1.2.3.4:443", "abcd::0::1", "[::1]", "01.1.1.1"]) {
    const bad = sample(ip);
    assert.equal(measuredExit(bad), null);
    assert.equal(observeExit(history, bad), false);
  }
  assert.equal(history.size, 2);
  assert.equal(observeExit(history, sample("1.1.1.1")), false);
  assert.equal(observeExit(history, sample("2606:4700:4700::1111")), false);
});

test("a different host, service or IP family has its own baseline", () => {
  const history = new Map();
  for (const record of [
    sample("203.0.113.1"),
    sample("2001:db8::1"),
    sample("203.0.113.2", "api.anthropic.com"),
    { ...sample("203.0.113.3"), id: "other" },
    sample("203.0.113.1"),
  ]) assert.equal(observeExit(history, record), false);
  assert.equal(observeExit(history, sample("2001:db8::2")), true);
});

test("wrong service, invalid time and replayed samples cannot rotate a baseline", () => {
  const first = sample("1.1.1.1");
  const latest = sample("8.8.8.8");
  assert.equal(measuredExit({ ...first, id: "openai" }), null);
  assert.equal(measuredExit({ ...first, id: "gemini" }), null);
  assert.equal(measuredExit({ ...first, exit_trace: { ...first.exit_trace, checked_at: "unknown" } }), null);
  const history = new Map();
  assert.equal(observeExit(history, latest), false);
  assert.equal(observeExit(history, first), false);
  assert.equal(observeExit(history, sample("8.8.8.8")), false);
});
