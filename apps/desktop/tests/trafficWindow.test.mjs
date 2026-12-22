import test from "node:test";
import assert from "node:assert/strict";
import { getSeries, pushTrafficWindow, resetTelemetryStore } from "../src/telemetryStore.ts";

test("backfill follows producer timestamps, scoped sequence and genuine gaps", t => {
  const now = 100_000;
  t.mock.method(Date, "now", () => now);
  globalThis.window = { setTimeout: () => 1, clearTimeout() {} };
  t.after(() => { resetTelemetryStore(); delete globalThis.window; });
  resetTelemetryStore("tun");
  const send = (sequence, samples, source = "tun") =>
    pushTrafficWindow({ sequence, samples, source });
  const rows = Array.from({length: 48}, (_, i) => [now - (47-i)*1000, i, i*2]);
  send(1, rows.slice(0, 1));
  assert.ok(getSeries().stale);
  send(48, rows);
  const restored = getSeries();
  assert.equal(restored.stale, false);
  assert.equal(restored.samples.length, 48);
  assert.ok(restored.samples.every((p, i) => !p.gapBefore && p.up === i));
  send(47, rows.slice(0, 47));
  send(48, [[now, 56, 53]]);
  send(49, [[now, -1, 42]]);
  send(49, [[now, 4, 42]], "retired");
  assert.equal(getSeries(), restored);

  send(49, [...rows.slice(1), [now, 8, 8]]);
  assert.equal(getSeries().samples[46], restored.samples[47]);
  assert.equal(restored.samples[47].up, 47);
  resetTelemetryStore("kernel");
  send(100, rows);
  assert.equal(getSeries().samples.length, 0);
  send(4, [[87000, 0, 0], [91999, 0, 0], [96999, 8, 9], [95000, 7, 8]], "kernel");
  assert.deepEqual(getSeries().samples.map(p => p.gapBefore), [false,false,true,true]);
  assert.ok(getSeries().stale);
  send(5, [[now, 0, 0]], "kernel");
  assert.equal(getSeries().stale, false);
  assert.equal(getSeries().samples[0].down, 0);
});
