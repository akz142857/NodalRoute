import test from "node:test";
import assert from "node:assert/strict";
import { evidence } from "./b5/evidence.ts";
import { assignedDeck, deck, fixture, size, version } from "./b5/study.mjs";
import { summarize } from "./b5/analyze.mjs";

test("B5: a successful host path cannot fill a failed trace, or vice versa", () => {
  for (const service of ["claude", "openai"]) {
    const input = fixture(service, "sample");
    const { exit, route } = evidence(input);
    assert.equal(exit.value, null);
    assert.equal(route.status, 200);
    assert.notEqual(exit.time, route.time);
    assert.match(exit.reason, service === "claude" ? /超时/ : /有效/);
    const ok = fixture(service, "path");
    ok.path.data.path.steps = [];
    assert.deepEqual(evidence(ok).route.labels, []);
    assert.equal(evidence(ok).exit.value, "192.0.*.*");
  }
});

test("B5: late results cannot cross a context change, even on return to the same profile", () => {
  const input = fixture("claude", "recovery");
  for (const context of [{}, {}]) {
    const view = evidence({ ...input, context });
    assert.equal(view.pending, null);
    assert.equal(view.exit.value, null);
    assert.equal(view.route.time, undefined);
  }
  input.path.context = {};
  assert.equal(evidence(input).route.time, undefined);
  assert.ok(evidence(input).exit.value);
});

test("B5: a sibling host, legacy sample or wrong service is not independent evidence", () => {
  const input = fixture("claude", "path");
  input.path.data.path.host = "api.anthropic.com";
  input.report.data.exit_trace.host = "chatgpt.com";
  assert.deepEqual(evidence(input).route.labels, []);
  assert.equal(evidence(input).exit.value, null);
  input.report.data.exit_trace = null;
  assert.equal(evidence(input).exit.value, null);
  for (const service of ["gemini", "antigravity", "openai"]) {
    const view = evidence({ ...fixture("claude", "path"), service });
    assert.equal(view.exit.value, null);
    assert.equal(view.route.time, undefined);
  }
});

test("B5: an unresolved selector or unclassified outbound is not a verified path", () => {
  const input = fixture("openai", "path");
  for (const kind of ["group", "outbound"]) {
    input.path.data.path.steps.at(-1).kind = kind;
    assert.deepEqual(evidence(input).route.labels, []);
  }
  input.path.data.path.steps = [{ kind: "proxy", tag: "Tokyo" }, { kind: "direct", tag: "DIRECT" }];
  assert.deepEqual(evidence(input).route.labels, []);
});

test("B5: profile-only recovery stays separate and all displayed labels are masked", () => {
  const input = fixture("openai", "recovery");
  input.path.data.path.steps[1].tag = "Tokyo 192.0.2.17";
  input.recovery.data.previous = "US 2001:db8::42";
  const view = evidence(input);
  assert.equal(view.pending.current, null);
  assert.doesNotMatch(JSON.stringify(view), /192\.0\.2\.17|2001:db8::42/);
  input.recovery.data.profile = "another";
  assert.equal(evidence(input).pending, null);
});

test("B5: A/B task packs exchange layouts without changing evidence or answers", () => {
  const first = deck(false), second = deck(true);
  assert.equal(first.length, 6);
  first.forEach(({ layout, ...card }, i) => {
    assert.notEqual(layout, second[i].layout);
    assert.deepEqual({ ...card, layout: second[i].layout }, second[i]);
    assert.notEqual(layout, first[(i + 3) % 6].layout);
    assert.ok(card.options[card.correct]);
  });
});

test("B5: the task prompts have supporting evidence in both packs", () => {
  for (const reverse of [false, true]) {
    const cards = deck(reverse);
    assert.match(cards[0].panels[1][2], /直连/);
    assert.match(cards[1].panels[0][2], /超时/);
    assert.match(cards[2].panels[2][2], /AI 组.*原选择 Taipei/);
    assert.match(cards[3].panels[1][2], /节点 Osaka/);
    assert.match(cards[4].panels[0][2], /未返回有效/);
    assert.match(cards[5].panels[2][2], /Work 组.*当前 未知/);
    assert.doesNotMatch(JSON.stringify(cards), /192\.0\.2\.17/);
  }
});

test("B5: cross-source task requires both observations, while pending changes are independent", () => {
  // Same host and HTTP status throughout. Vary one observation at a time,
  // including a distracting change to a different group in this profile.
  const outcomes = new Set();
  for (const direct of [false, true]) {
    for (const timeout of [false, true]) {
      for (const pending of [false, true]) {
        const input = fixture("claude", "sample");
        if (direct) input.path.data = fixture("claude", "path").path.data;
        if (!timeout) input.report.data = fixture("claude", "path").report.data;
        if (pending) input.recovery = {context: input.context, data: fixture("openai", "recovery").recovery.data};
        const view = evidence(input);
        assert.equal(view.route.status, 200);
        assert.equal(view.route.labels.at(-1), direct ? "直连" : "节点 Seattle");
        assert.equal(view.exit.value, timeout ? null : "192.0.*.*");
        assert.notEqual(view.route.time, view.exit.time);
        assert.equal(view.pending?.group, pending ? "Work" : undefined);
        outcomes.add(JSON.stringify([view.route, view.exit]));
      }
    }
  }
  assert.equal(outcomes.size, 4);
});

function completed(slot) {
  const rows = assignedDeck(slot).map(card => ({
    answer: card.correct, ms: card.layout === "A" ? 4500 : 3200,
    switches: card.layout === "A" ? 1 : 0, hidden: false,
  }));
  return { version, slot, rows, preference: null };
}

test("B5: assigned slots counterbalance both sources and layouts per task", () => {
  const summary = summarize(Array.from({length:size}, (_, i) => completed(i + 1)));
  assert.deepEqual(summary.packs, { AFirst: 6, BFirst: 6 });
  assert.equal(summary.overall.pairedTiming.pairs, 36);
  for (const stats of Object.values(summary.byTask)) {
    assert.equal(stats.A.correct, 12);
    assert.equal(stats.B.correct, 12);
    assert.equal(stats.pairedTiming.medianBMinusAMs, -1300);
  }
});

test("B5: a faster second attempt can hide behind a pooled layout advantage", () => {
  const records = [1, 2, 3].map(completed);
  for (const { rows } of records) {
    rows.forEach((row, i) => { row.ms = i < 3 ? 5000 : 3000; });
  }
  const { byTask } = summarize(records);
  assert.equal(byTask.path.pairedTiming.medianBMinusAMs, -2000);
  assert.equal(byTask.sample.pairedTiming.medianBMinusAMs, 2000);
  for (const { byFirstLayout } of Object.values(byTask)) {
    assert.equal(byFirstLayout.A.pairedTiming.medianBMinusAMs, -2000);
    assert.equal(byFirstLayout.B.pairedTiming.medianBMinusAMs, 2000);
  }
  assert.equal(byTask.sample.byFirstLayout.B.A.attempts, 2);
  assert.equal(byTask.path.byFirstLayout.B.A.attempts, 1);
  const one = summarize([records[0]]);
  assert.equal(one.byTask.sample.byFirstLayout.A.pairedTiming.medianBMinusAMs, null);
});

test("B5: skips, interruptions and unsafe recovery choices remain visible", () => {
  const first = completed(1);
  first.rows[0].hidden = true;
  first.rows[1].answer = null;
  first.rows[5].answer = 0;
  const { overall, byTask } = summarize([first]);
  assert.equal(overall.A.attempts, 3);
  assert.equal(overall.A.interrupted, 1);
  assert.equal(overall.B.correct, 1);
  assert.equal(overall.B.skipped, 1);
  assert.equal(overall.onlyACorrect, 2);
  assert.equal(byTask.recovery.B.wrongRecoveryChoice, 1);
  assert.equal(overall.pairedTiming.pairs, 0);
  assert.equal(overall.pairedTiming.medianBMinusAMs, null);
  assert.equal(summarize([]).complete, 0);
});

test("B5: duplicate, stale, partial or impossible results cannot enter the sample", () => {
  const original = completed(1);
  assert.throws(() => summarize([original, original]), /重复/);
  for (const bad of [{slot:0},{slot:13},{version:"old"},{rows:[]},{score:6},{preference:"invalid"}]) {
    assert.throws(() => summarize([{...original,...bad}]));
  }
  for (const bad of [{ms:-1},{answer:99},{hidden:1},{switches:1},{extra:true}]) {
    const invalid = completed(1);
    Object.assign(invalid.rows[1],bad);
    assert.throws(() => summarize([invalid]));
  }
});
