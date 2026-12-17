// Generate self-contained offline trials. No app runtime or observer is required.
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { assignedDeck, size, version } from "./study.mjs";

function run(cards, slot, version) {
  const root = document.querySelector("main");
  const names = { path: "主机路径", sample: "出口检测", recovery: "恢复选择" };
  const label = String(slot).padStart(2, "0");
  const rows = [];
  let preference = null;
  function add(parent, tag, text) {
    const el = document.createElement(tag);
    el.textContent = text;
    parent.append(el);
    return el;
  }
  function button(parent, text, click) {
    const el = add(parent, "button", text);
    el.onclick = e => { if (e.detail < 2) click(); };
    return el;
  }
  function title(text) {
    const el = add(root, "h1", text);
    el.tabIndex = -1;
    el.focus();
  }
  function intro() {
    rows.length = 0;
    preference = null;
    root.replaceChildren();
    add(root, "small", "NodalRoute  /  试用 " + label);
    title("你会怎样判断这条线路？");
    add(root, "p", "接下来有 6 个独立场景，约需 2 分钟。请根据每题提供的记录作答。遇到不确定的情况可以跳过。");
    add(root, "p", "有时你可以切换查看不同来源，有时全部记录会放在一起。点击答案后直接进入下一题，请按自己的习惯判断。");
    add(root, "aside", "记录均为虚构。本页不联网，不会更改代理。选择、用时、页面切换及偏好仅暂存在本页。你可以随时退出，结束后自行决定是否保存和分享结果。");
    button(root, "开始试做", play).className = "primary";
  }
  function finish() {
    root.replaceChildren();
    add(root, "small", "试用 " + label + "  /  已完成");
    title("谢谢你的试用");
    for (const layout of ["A", "B"]) {
      const group = rows.map((r, i) => ({ ...r, card: cards[i] })).filter(r => r.card.layout === layout);
      const count = group.filter(r => r.answer === r.card.correct).length;
      add(root, "h2", (layout === "A" ? "分开查看" : "集中查看") + " · " + count + " / 3");
      for (const r of group) {
        add(root, "div", names[r.card.task] + " · " +
          (r.answer === null ? "跳过" : r.answer === r.card.correct ? "正确" : "未答对") +
          " · " + (r.ms / 1000).toFixed(1) + " 秒 · 切换 " + r.switches + " 次" + (r.hidden ? " · 中断" : ""));
      }
    }
    add(root, "p", "两种布局的题目不同。单次成绩仅供参考。结果不会自动发送，愿意分享时请保存文件并交给试用组织者。");
    button(root, "保存匿名结果", () => {
      const data = JSON.stringify({ version, slot, rows, preference });
      const link = document.createElement("a");
      link.href = URL.createObjectURL(new Blob([data], {type:"application/json"}));
      link.download = "nodalroute-b5-" + label + ".json";
      root.append(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    }).className = "primary";
    button(root, "清除本页结果", intro);
  }
  function play() {
    root.replaceChildren();
    const index = rows.length;
    const card = cards[index];
    if (!card) {
      add(root, "small", "6 个场景已完成  /  选答");
      title("下次排查时，你更愿意怎样查看？");
      for (const [value, text] of [["A","按来源分开查看"],["B","同一页集中查看"],["same","都可以"],[null,"跳过"]]) {
        button(root, text, () => { preference = value; finish(); });
      }
      return;
    }
    add(root, "small", "试用 " + label + "  /  任务 " + (index + 1) + " / " + cards.length);
    const progress = add(root, "progress", "");
    progress.max = cards.length;
    progress.value = index + 1;
    progress.setAttribute("aria-label", "任务进度");
    title(card.question);
    const nav = add(root, "nav", "");
    const area = add(root, "section", "");
    let switches = 0, current = 0, hidden = document.hidden;
    function show(selected) {
      if (current !== selected) switches++;
      current = selected;
      area.replaceChildren();
      card.panels.forEach(([name, source, value], i) => {
        if (card.layout === "A" && i !== selected) return;
        const block = add(area, "article", "");
        add(block, "small", name + "　" + source);
        add(block, "strong", value);
      });
      Array.from(nav.children).forEach((el, i) => el.setAttribute("aria-pressed", String(i === current)));
    }
    if (card.layout === "A") card.panels.forEach(([name], i) => button(nav, name, () => show(i)));
    show(0);
    add(root, "small", "请选择一项");
    document.onvisibilitychange = () => { if (document.hidden) hidden = true; };
    const started = performance.now();
    [...card.options, "跳过此题"].forEach((text, i) => button(root, text, () => {
      if (rows.length !== index) return;
      document.onvisibilitychange = null;
      rows.push({ answer: i === card.options.length ? null : i, ms: Math.round(performance.now() - started), switches, hidden });
      play();
    }));
  }
  intro();
}

function render(slot) {
  const cards = JSON.stringify(assignedDeck(slot)).replaceAll("<", "\\u003c");
  return `<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>NodalRoute · 出口判断试用</title>
<style>
:root{color-scheme:light dark;--accent:light-dark(#0759bf,#88bfff);--line:light-dark(#d4d9e1,#47474c)}
body{margin:0;background:light-dark(#f5f6f8,#161619);font:16px/1.55 system-ui,sans-serif}
main{max-width:640px;margin:auto;padding:clamp(18px,5vw,42px)}
h1{font-size:clamp(21px,4vw,27px);letter-spacing:-.02em;line-height:1.35;outline:none}
h2{font-size:18px}small,aside{display:block;color:light-dark(#525966,#b9bcc4)}
aside{font-size:14px;border-left:3px solid var(--line);padding-left:14px;margin:24px 0}
progress{width:100%;height:7px;accent-color:var(--accent)}
section{border-radius:16px;background:Canvas;margin:10px 0 20px;overflow-wrap:anywhere}
article{padding:12px 16px}article+article{border-top:1px solid var(--line)}
strong{display:block;margin-top:3px;font-weight:550}
button{font:inherit;color:var(--accent);cursor:pointer;min-height:42px;text-align:left;display:block;
width:100%;margin:8px 0;border:1px solid var(--line);border-radius:11px;padding:9px 14px;background:Canvas}
button:hover,button:focus-visible{border-color:var(--accent)}button:focus-visible{outline:2px solid var(--accent)}
nav{display:flex;gap:5px;flex-wrap:wrap}nav button{font-size:14px;width:auto;text-align:center;flex:auto;margin:0}
button[aria-pressed=true],.primary{background:var(--accent);color:light-dark(white,#111);text-align:center}
</style><main></main><script>(${run.toString()})(${cards},${slot},${JSON.stringify(version)})</script></html>`;
}

if (process.argv[2] === "--pack") {
  const dir = process.argv[3];
  mkdirSync(dir, {recursive:true});
  for (let slot = 1; slot <= size; slot++) {
    writeFileSync(join(dir, String(slot).padStart(2,"0") + ".html"), render(slot));
  }
} else {
  console.log(render(Number(process.argv[2] ?? 1)));
}
