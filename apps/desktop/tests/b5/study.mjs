// Synthetic, local-only task cards. No connection to Tauri, DNS, or the network.
import { evidence } from "./evidence.ts";

export function fixture(service, task) {
  const host = service === "claude" ? "claude.ai" : "chatgpt.com";
  const context = {};
  const reading = data => ({ context, data });
  const second = service === "openai";
  const node = second ? "Osaka" : "Seattle";
  // A route observation is not the source of a pending change's profile or group.
  const group = task === "recovery" ? "Web" : second ? "Work" : "AI";
  const direct = task === "path" && !second;
  const error = task === "sample" ? (second ? "invalid_response" : "timeout") : null;
  return {
    service, profile: "fixture", context,
    report: reading({ id: service, exit_ip: error ? null : "192.0.2.17",
      exit_trace: { host, checked_at: "2026-12-17T08:15:20Z", error } }),
    path: reading({ checked_at: "2026-12-17T08:17:31Z", http_status: 200,
      latency_ms: 54, port: 7890, tun_interface: null, path: {
        host, country_code: null, steps: direct ? [{ kind: "direct", tag: "DIRECT" }]
          : [{ kind: "group", tag: group }, { kind: "proxy", tag: node }],
      } }),
    recovery: task !== "recovery" ? undefined : reading({
      profile: "fixture", group: second ? "Work" : "AI", landing: node, previous: second ? "Madrid" : "Taipei",
      expected: node, current: second ? null : node, state: "changed",
    }),
  };
}

const tasks = {
  path: ["该主机应经代理访问。这次路径检测符合预期吗？", ["符合，走了代理", "不符合，走了直连", "证据不足"]],
  sample: ["这份服务出口记录说明了什么？", ["出口 IP 已确认", "检测超时", "响应无效"]],
  recovery: ["上次切组没有完成确认。要恢复原线路，下一步应核对什么？",
    ["确认保留当前状态", "核对 Work 组原来的 Madrid", "核对 AI 组原来的 Taipei"]],
};
// Answer key comes from the scenario specification, never from the renderer.
const answers = { claude: [1, 1, 2], openai: [0, 2, 1] };

export const version = "B5-1";
export const size = 12;
export function assignedDeck(slot) {
  if (!Number.isInteger(slot) || slot < 1 || slot > size) throw Error("试用编号超出范围");
  return deck(slot % 2 === 0);
}

export function deck(reverse) {
  return ["claude", "openai"].flatMap((service, i) => Object.entries(tasks).map(([task, [question, options]], j) => {
    const { host, route, exit, pending } = evidence(fixture(service, task));
    const panels = [
      ["服务详情", host + " · " + exit.time.slice(11, 19) + " UTC", exit.value ?? exit.reason],
      ["概览 · 查看链路", host + " · " + route.time.slice(11, 19) + " UTC",
        (route.labels.join(" → ") || "路径未确认") + " · HTTP " + route.status],
      ["链式代理", "当前订阅", pending
        ? pending.group + " 组 · 原选择 " + pending.previous + " · 当前 " + (pending.current ?? "未知")
        : "无待核对记录"],
    ];
    return { task, question, options, panels, correct: answers[service][j],
      layout: (i + j + Number(reverse)) % 2 === 0 ? "A" : "B" };
  }));
}
