import test from "node:test";
import assert from "node:assert/strict";
import { scrubIpAddresses } from "../src/ipPrivacy.ts";
import {
  buildWavePaths,
  collapseUserHome,
  compareLiveConnections,
  heatLevel,
  historyUnchanged,
  parseYmd,
  pctLabel,
  rovingArrowMove,
} from "../src/pages/traffic/logic.ts";

test("scrubIpAddresses masks IPv4-mapped IPv6 CIDRs without mangling and preserves timestamps", () => {
  assert.equal(
    scrubIpAddresses("ip_cidr=::ffff:104.21.45.67/128", true),
    "ip_cidr=::ffff:104.21.*.*/**",
  );
  assert.equal(
    scrubIpAddresses("ip_cidr=203.0.113.42/24 at 12:34:56", true),
    "ip_cidr=203.0.*.*/** at 12:34:56",
  );
  assert.equal(
    scrubIpAddresses("ip_cidr=::ffff:104.21.45.67/128", false),
    "ip_cidr=::ffff:104.21.45.67/128",
  );
});

test("rovingArrowMove handles 1D wrap, 2D grids, edge containment, and IME guards", () => {
  assert.deepEqual(rovingArrowMove({ key: "ArrowLeft" }, 0, 3, { wrap: true }), { next: 2, handled: true });
  assert.deepEqual(rovingArrowMove({ key: "ArrowRight" }, 2, 3, { wrap: true }), { next: 0, handled: true });
  // Edge arrow keys are still marked `handled: true` so callers prevent scrolling the page.
  assert.deepEqual(rovingArrowMove({ key: "ArrowLeft" }, 0, 7), { next: null, handled: true });
  assert.deepEqual(rovingArrowMove({ key: "ArrowUp" }, 2, 24, { rowStep: 6 }), { next: null, handled: true });
  assert.deepEqual(rovingArrowMove({ key: "ArrowDown" }, 2, 24, { rowStep: 6 }), { next: 8, handled: true });
  assert.deepEqual(rovingArrowMove({ key: "ArrowUp" }, 2, 7), { next: null, handled: false });
  assert.deepEqual(rovingArrowMove({ key: "ArrowRight", keyCode: 229 }, 0, 3, { wrap: true }), { next: null, handled: false });
  assert.deepEqual(rovingArrowMove({ key: "ArrowRight", metaKey: true }, 0, 3, { wrap: true }), { next: null, handled: false });
});

test("historyUnchanged prefers monotonic ledger_revision and detects active_days_30d fallback changes", () => {
  const base = {
    target: { kind: "app", name: "Safari" },
    range: "last_7d",
    ledger_revision: 42,
    today_date: "2026-12-22",
    bundle_path: "/Applications/Safari.app",
    upload: 100,
    download: 200,
    proxy_bytes: 300,
    direct_bytes: 0,
    unattributed_bytes: 0,
    tcp_bytes: 300,
    udp_bytes: 0,
    connections: 2,
    live_up_bps: 10,
    live_down_bps: 20,
    live_count: 1,
    live_proxy_count: 1,
    live_direct_count: 0,
    live_series: [],
    period_total_bytes: 1000,
    rank: 1,
    today: { upload: 100, download: 200 },
    last_30d: { upload: 100, download: 200 },
    active_days_30d: 3,
    daily_30d: [],
    today_hourly: [],
    hosts: [],
    hosts_other: null,
    outbounds: [],
    outbounds_other: null,
    rules: [],
    rules_other: null,
    processes: [],
    processes_other: null,
    active_connections: [],
  };
  assert.equal(historyUnchanged(base, { ...base, live_down_bps: 999 }), true);
  assert.equal(historyUnchanged(base, { ...base, ledger_revision: 43 }), false);
  const noRev = { ...base, ledger_revision: undefined };
  assert.equal(historyUnchanged(noRev, { ...noRev, active_days_30d: 4 }), false);
});

test("compareLiveConnections orders by live rate DESC then RFC3339 timestamp DESC (fractional-safe)", () => {
  const mk = (id, down_bps, start, download = 0) => ({
    id, host: "a.example", destination_ip: "1.1.1.1", destination_port: "443", network: "tcp",
    process: null, rule: "", rule_payload: "", chains: [], direct: false, upload: 0, download, up_bps: 0, down_bps, start,
  });
  const list = [
    mk("older-z", 0, "2026-12-22T10:00:00Z"),
    mk("newer-frac", 0, "2026-12-22T10:00:00.250Z"),
    mk("active-fast", 5000, "2026-12-22T09:00:00Z"),
  ];
  list.sort(compareLiveConnections);
  assert.deepEqual(list.map(c => c.id), ["active-fast", "newer-frac", "older-z"]);
});

test("wave paths, heatLevel, parseYmd, pctLabel, and collapseUserHome handle boundary values", () => {
  const emptyWave = buildWavePaths([], 0);
  assert.ok(emptyWave.line.startsWith("M 0 "));
  assert.ok(!emptyWave.line.includes("NaN"));
  assert.equal(heatLevel(0, 100), 0);
  assert.equal(heatLevel(10, 100), 1);
  assert.equal(heatLevel(40, 100), 2);
  assert.equal(heatLevel(70, 100), 3);
  assert.equal(heatLevel(90, 100), 4);
  assert.deepEqual(parseYmd("2026-12-22"), { year: 2026, month: 12, day: 22, dow: 2 });
  assert.equal(pctLabel(1, 5000), "<0.1%");
  assert.equal(pctLabel(0, 5000), "0%");
  assert.equal(collapseUserHome("/Users/alice/Applications/Foo.app"), "~/Applications/Foo.app");
  assert.equal(collapseUserHome("/Applications/Safari.app"), "/Applications/Safari.app");
});
