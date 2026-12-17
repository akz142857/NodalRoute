// Only pass explicitly shared, completed first attempts. No directory scanning.
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { version, assignedDeck } from "./study.mjs";

function median(values) {
  if (!values.length) return null;
  const sorted = [...values].sort((a, b) => a - b);
  return (sorted[Math.floor((sorted.length - 1) / 2)] + sorted[Math.floor(sorted.length / 2)]) / 2;
}

function checkKeys(value, names) {
  if (!value || typeof value !== "object" || Array.isArray(value)
      || Object.keys(value).sort().join("|") !== [...names].sort().join("|")) {
    throw Error("结果字段不匹配");
  }
}

function score(record) {
  checkKeys(record, ["version", "slot", "rows", "preference"]);
  const { slot, rows, preference } = record;
  if (record.version !== version || ![null, "A", "B", "same"].includes(preference)) {
    throw Error("试用版本或偏好无效");
  }
  const cards = assignedDeck(slot);
  if (!Array.isArray(rows) || rows.length !== cards.length) throw Error("缺少任务记录");
  return cards.map(({ task, layout, correct, options }, index) => {
    const row = rows[index];
    checkKeys(row, ["answer", "ms", "switches", "hidden"]);
    const { answer, ms, switches, hidden } = row;
    if ((answer !== null && !(Number.isInteger(answer) && answer >= 0 && answer < options.length))
        || !Number.isSafeInteger(ms) || ms < 0 || !Number.isSafeInteger(switches) || switches < 0
        || (layout === "B" && switches !== 0) || typeof hidden !== "boolean") {
      throw Error("任务记录无效");
    }
    return { task, layout, ms, switches, hidden, ok: answer === correct, skipped: answer === null };
  });
}

function pairStats(pairs) {
  function counts(side) {
    const rows = pairs.map(pair => pair[side]);
    return {
      attempts: rows.length, correct: rows.filter(r => r.ok).length,
      skipped: rows.filter(r => r.skipped).length,
      interrupted: rows.filter(r => r.hidden).length,
      wrongRecoveryChoice: rows.filter(r => r.task === "recovery" && !r.ok && !r.skipped).length,
      sourceSwitches: rows.reduce((s, r) => s + r.switches, 0),
    };
  }
  // Exclude only from time comparisons. A skipped or wrong decision is still
  // in the accuracy denominator and cannot earn a speed advantage.
  const valid = pairs.filter(({ A, B }) => A.ok && B.ok && !A.hidden && !B.hidden);
  return {
    A: counts("A"), B: counts("B"),
    onlyACorrect: pairs.filter(({ A, B }) => A.ok && !B.ok).length,
    onlyBCorrect: pairs.filter(({ A, B }) => !A.ok && B.ok).length,
    pairedTiming: {
      pairs: valid.length, medianAMs: median(valid.map(p => p.A.ms)),
      medianBMs: median(valid.map(p => p.B.ms)),
      medianBMinusAMs: median(valid.map(p => p.B.ms - p.A.ms)),
    },
  };
}

export function summarize(records) {
  const used = new Set();
  const packs = { AFirst: 0, BFirst: 0 };
  const preferences = { A: 0, B: 0, same: 0, skipped: 0 };
  const pairs = [];
  for (const record of records) {
    const rows = score(record);
    if (used.has(record.slot)) throw Error("重复编号，请先核对首次记录");
    used.add(record.slot);
    packs[rows[0].layout + "First"]++;
    preferences[record.preference ?? "skipped"]++;
    for (const A of rows.filter(r => r.layout === "A")) {
      const B = rows.find(r => r.layout === "B" && r.task === A.task);
      // Tasks alternate layouts, so the first layout for this task can differ
      // from the first layout of the pack.
      pairs.push({ A, B, first: rows.indexOf(A) < rows.indexOf(B) ? "A" : "B" });
    }
  }
  const byTask = Object.fromEntries(["path", "sample", "recovery"].map(task => {
    const matches = pairs.filter(p => p.A.task === task);
    return [task, {
      ...pairStats(matches),
      byFirstLayout: {
        A: pairStats(matches.filter(p => p.first === "A")),
        B: pairStats(matches.filter(p => p.first === "B")),
      },
    }];
  }));
  return { version, complete: used.size, packs, preferences, overall: pairStats(pairs), byTask };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const records = process.argv.slice(2).map(file => JSON.parse(readFileSync(file, "utf8")));
  console.log(JSON.stringify(summarize(records), null, 2));
}
