import test from "node:test";
import assert from "node:assert/strict";
import { matchesObservation, pathScope } from "../src/pathObservation.ts";

const snapshot = {
  instance_id: "app", active_profile_id: "profile", active_kernel_id: "core",
  routing_mode: "rule", tun: { status: "disabled" },
  kernel: { status: "running", mixed_port: 7891, profile_id: "profile" },
};
const session = "42/start";
const route = "app/8";
const scope = pathScope(snapshot, session, route);
const now = Date.parse("2026-12-18T01:00:00Z");
const response = {
  instance_id: "app", route: 8,
  checked_at: new Date(now).toISOString(), port: 7891, tun_interface: null,
  path: { host: "claude.ai", steps: [], country_code: null }, http_status: 403, latency_ms: 45,
};

test("only a confirmed route and profile can be replayed, independently of heartbeats", () => {
  assert.equal(scope.canReplay, true);
  assert.deepEqual(pathScope({ ...snapshot, revision: 97, updated_at: "later" }, session, route), scope);
  for (const invalid of [
    pathScope(snapshot, null, route),
    pathScope(snapshot, session, ""),
    pathScope(snapshot, session, "app2/8"),
    pathScope(snapshot, session, "app/-1"),
    pathScope(snapshot, session, "app/8/9"),
    pathScope(snapshot, session, "app/"),
    pathScope(snapshot, session, "app/9007199254740992"),
    pathScope({ ...snapshot, instance_id: undefined }, session, "/8"),
    pathScope({ ...snapshot, kernel: { ...snapshot.kernel, profile_id: null } }, session, route),
    pathScope({ ...snapshot, active_profile_id: null }, session, route),
    pathScope({ ...snapshot, active_profile_id: "other" }, session, route),
    pathScope({ ...snapshot, tun_issue: "identity" }, session, route),
  ]) assert.equal(invalid.canReplay, false);
  for (const other of [
    pathScope(snapshot, session, "app/9"),
    pathScope(snapshot, "42/restarted", route),
    pathScope({ ...snapshot, active_kernel_id: "new" }, session, route),
    pathScope({ ...snapshot, routing_mode: "global" }, session, route),
  ]) assert.notEqual(other.key, scope.key);
});

test("TUN observations must match the active interface and its port, not the user kernel", () => {
  const tun = { status: "active", interface_name: "utun1", mixed_port: 8888, profile_id: "profile" };
  const active = pathScope({ ...snapshot, tun }, "tun/24/utun1/8888", route);
  assert.equal(active.canReplay, true);
  const sample = { ...response, tun_interface: "utun1", port: 8888 };
  assert.equal(matchesObservation(active, "claude", sample, now, now), true);
  for (const change of [{ port: 7891 }, { tun_interface: null }, { tun_interface: "utun2" }]) {
    assert.equal(matchesObservation(active, "claude", { ...sample, ...change }, now, now), false);
  }
  assert.equal(matchesObservation(scope, "claude", sample, now, now), false);
});

test("HTTP errors are observations, while wrong hosts and impossible times are rejected", () => {
  for (const [target, host] of [["claude", "claude.ai"], ["gpt", "chatgpt.com"], ["gemini", "gemini.google.com"]]) {
    const sample = { ...response, path: { ...response.path, host } };
    assert.equal(matchesObservation(scope, target, sample, now - 5000, now - 5000), true);
    assert.equal(matchesObservation(scope, target, sample, now - 5001, now - 5001), false);
    assert.equal(matchesObservation(scope, target, sample, now + 5000, now + 5000), true);
    assert.equal(matchesObservation(scope, target, sample, now + 5001, now + 5001), false);
    assert.equal(matchesObservation(scope, target, sample, now - 12000, now), true);
    assert.equal(matchesObservation(scope, target, { ...sample, checked_at: "bad" }, now, now), false);
    assert.equal(matchesObservation(scope, target, { ...sample, path: { ...sample.path, host: host + ".example" } }, now, now), false);
  }
});

test("a response must agree with the profile and process and contain renderable evidence", () => {
  for (const other of [pathScope(snapshot, session, "old/8"),
    pathScope({ ...snapshot, active_profile_id: "other" }, session, route)]) {
    assert.equal(matchesObservation(other, "claude", response, now, now), false);
  }
  for (const patch of [{ instance_id: "other" }, { route: 9 }, { http_status: 0 }, { latency_ms: -1 }, { path: null },
    ...[null, [null], [{ kind: "proxy" }], [{ kind: "bad", tag: "wrong" }]]
      .map(steps => ({ path: { ...response.path, steps } }))]) {
    assert.equal(matchesObservation(scope, "claude", { ...response, ...patch }, now, now), false);
  }
});
