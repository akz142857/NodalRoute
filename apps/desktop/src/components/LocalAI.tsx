import { useEffect, useRef, useState } from "react";
import { invoke, isTauri } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { Clipboard } from "lucide-react";
import type { RuntimeSnapshot } from "../types";
import { api, formatError } from "../api";
import { tr, useLanguage } from "../interface";
import { toast } from "../toastStore";
import { AppleSheet } from "./AppleSheet";
import { ConfirmAction, Group, Row } from "./settings/Controls";

type Rights = { checks: boolean; proposals: boolean };
type Request = Rights & {
  id: string; name: string; kind: "pair" | "bind" | "review" | "check_review";
  code?: string; exe?: string;
  info?: { target: string; control: string; action?: string; shared?: string[] };
  diff?: { scope: string; from: string; to: string };
};
type Access = {
  url: string | null; disabled: boolean; executable: string;
  failure?: string; recovery: boolean; pending: Request[];
  clients: (Rights & { id: string; name: string; bound: boolean })[];
  sessions: (Rights & { id: string; seconds: number; awaiting_exchange: boolean })[];
  recent: { id: string; name: string; status: string; result?: {error?: string; target?: string; retry_until?: string} }[];
};
const access = (action = "status", item = "", checks = false, proposals = false) =>
  invoke<Access>("local_ai_access", { action, item, checks, proposals });

function feedback(reason: unknown) {
  if (reason === "address_changed") return tr("本机 API 地址已变更，请重新复制。");
  if (reason === "pair_pending") return tr("已有配对请求，请先完成配对或在通用设置中撤销授权。");
  if (reason === "session_limit") return tr("临时会话已满，请在通用设置中撤销不用的会话。");
  if (reason === "invalid_client") return tr("请填写客户端名称。最多登记 12 个客户端，可先撤销不用的授权。");
  if (reason === "storage") return tr("无法保存授权设置，请检查存储空间和数据目录权限后重试。");
  if (reason === "disabled") return tr("本地接入已停用，请在通用设置中启用。");
  if (reason === "expired") return tr("请求已失效，请让助手重新申请。");
  return tr("请重试，或在通用设置中预览并复制脱敏报告。") + " " + formatError(reason);
}
function useAccess() {
  const [state, setState] = useState<Access>();
  useEffect(() => {
    if (!isTauri()) return;
    let seq = 0, done = false;
    let timer: number | undefined;
    const refresh = () => {
      if (done) return;
      window.clearTimeout(timer);
      const index = ++seq;
      access().then(s => {
        if (done || seq !== index) return;
        // A new HTTP pair or MCP binding can appear ahead of an approval
        // the user is reading. Keep that exact request until it is resolved.
        setState(previous => {
          const current = previous?.pending[0];
          const index = current ? s.pending.findIndex(r => r.id === current.id) : -1;
          if (index <= 0) return s;
          const pending = [...s.pending];
          pending.unshift(...pending.splice(index, 1));
          return { ...s, pending };
        });
        if (s.pending.length || s.sessions.length) timer = window.setTimeout(refresh, 5000);
      }).catch(e => {
        if (!done && seq === index) toast.error(feedback(e));
      });
    };
    const off = listen("nodalroute://ai-access", refresh);
    void off.then(refresh);
    const focus = () => refresh();
    window.addEventListener("focus", focus);
    return () => { done = true; window.clearTimeout(timer); void off.then(stop => stop()); window.removeEventListener("focus", focus); };
  }, []);
  return state;
}
export async function copyAI() {
  try {
    const s = await access("prepare_copy");
    if (!s.url) throw Error("listen_failed");
    try { await navigator.clipboard.writeText(s.url); }
    catch { toast.error(tr("无法写入剪贴板，请检查权限后重新复制。")); return; }
    await access("copy", s.url);
    toast.success(tr("已复制本机 API 地址"), tr("请在 5 分钟内发给可访问此电脑的助手。"));
  } catch (e) { toast.error(feedback(e)); }
}
function statusText(status: string) {
  const labels: Record<string, string> = {
    checking: tr("检测中"), checked: tr("已完成检测"),
    applying: tr("正在应用"), verifying: tr("正在复测"),
    denied: tr("已拒绝"), expired: tr("请求已失效"),
    succeeded: tr("修复已验证"), rolled_back: tr("复测未通过，已恢复原值"),
    retry: tr("请在 45 秒内重新打开目标应用并重试，旧连接无法验证新规则。"),
    failed: tr("操作未完成，请在通用设置中查看详情。"),
  };
  return labels[status] ?? status;
}
function rightsText(r: Rights) {
  return [tr("读取诊断"), r.checks && tr("申请联网检测"), r.proposals && tr("提交修复建议")].filter(Boolean).join(" · ");
}

function Permissions({ rights, change }: { rights: Rights; change: (v: Rights) => void }) {
  return <div className="space-y-2">
    <p>{tr("允许读取脱敏状态和分流信息。助手可能将这些数据发送给云端模型。")}</p>
    <label className="flex gap-2"><input type="checkbox" checked={rights.checks} onChange={e => change({ ...rights, checks: e.target.checked, proposals: e.target.checked && rights.proposals })}/>{tr("允许申请联网检测")}</label>
    <label className="flex gap-2"><input type="checkbox" checked={rights.proposals} onChange={e => change({ checks: true, proposals: e.target.checked })}/>{tr("允许提交修复建议，每次执行前由我确认")}</label>
  </div>;
}

function Approval({ request: r }: { request: Request }) {
  const [rights, setRights] = useState({ checks: true, proposals: true });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const submit = async (allow: boolean) => {
    if (busy) return;
    setBusy(true);
    try { await access(allow ? "allow" : "deny", r.id, rights.checks, rights.proposals); }
    catch (e) { setError(feedback(e)); setBusy(false); }
  };
  const change = r.kind === "review";
  return <AppleSheet open title={change ? tr("确认网络变更") : r.kind === "check_review" ? tr("允许联网检测？") : tr("允许本机助手接入？")}
    subtitle={r.name} dismissOnBackdrop={false} onClose={() => void submit(false)}
    footer={<>
      <button className="pref-button" data-initial-focus disabled={busy} onClick={() => void submit(false)}>{tr("拒绝")}</button>
      <button className="hig-bezel rounded-lg bg-[var(--ds-accent)] px-4 py-1.5 text-xs text-white" disabled={busy} onClick={() => void submit(true)}>{change ? tr("应用并复测") : tr("允许")}</button>
    </>}>
    <div className="space-y-3 text-[13px] leading-relaxed">
      {r.kind === "pair" && <>
        <p>{tr("核对助手显示的配对码。允许后会话有效期为 15 分钟，临时凭据可能进入对话。")}</p>
        <p className="text-center font-mono text-3xl tracking-widest">{r.code}</p>
        <Permissions rights={rights} change={setRights}/>
      </>}
      {r.kind === "bind" && <>
        <p>{tr("确认发起连接的程序。授权持续到撤销，程序路径变更后需要重新登记。")}</p>
        <code className="block break-all">{r.exe}</code>
        <p>{rightsText(r)}</p>
      </>}
      {r.diff && <>
        <strong className="block break-all"><bdi>{r.diff.scope}</bdi></strong>
        <p className="break-all rounded-lg bg-black/5 p-3 dark:bg-white/10"><bdi>{r.diff.from}</bdi> → <bdi>{r.diff.to}</bdi></p>
        {r.info?.action === "select_node" ? <p>{tr("该组的全部流量会切换出口，可能影响其他服务。")} {r.info.shared?.join(", ")}</p> :
          <p>{tr("该进程的所有匹配流量将改走代理。重载内核会短暂中断连接，随后请重新访问目标服务。")}</p>}
        <p>{tr("如果验证失败或超时，将在仍能确认变更归属时恢复原值。")}</p>
      </>}
      {r.info && <p>{tr("代理 HTTPS 检测目标与对照")} · {r.info.target} / {r.info.control}</p>}
      {error && <p role="alert">{error}</p>}
    </div>
  </AppleSheet>;
}

export function AccessPrompts() {
  useLanguage();
  const state = useAccess();
  const request = state?.pending[0];
  const retry = state?.recent.find(j => j.status === "retry")?.result;
  const shown = useRef(new Map<string, string>());
  useEffect(() => {
    if (request) void api.showMainWindow();
  }, [request?.id]);
  useEffect(() => {
    for (const id of shown.current.keys()) {
      if (!state?.recent.some(j => j.id === id)) shown.current.delete(id);
    }
    for (const j of state?.recent ?? []) {
      if (shown.current.get(j.id) === j.status) continue;
      shown.current.set(j.id, j.status);
      if (j.status === "retry") { void api.showMainWindow(); continue; }
      if (!["denied", "expired"].includes(j.status)) toast.info(j.name, statusText(j.status));
    }
  }, [state]);
  if (request) return <Approval key={request.id} request={request}/>;
  return retry?.retry_until ? <div role="status" className="pointer-events-none fixed inset-x-4 bottom-5 z-50 mx-auto max-w-md rounded-xl bg-neutral-800 px-4 py-3 text-sm text-white shadow-lg">
    <strong>{retry.target} · {tr("重试截止时间")} {new Date(retry.retry_until).toLocaleTimeString()}</strong>
    <div>{statusText("retry")}</div>
  </div> : null;
}

export function ReportPreview({ onNotify }: { onNotify: (s: string) => void }) {
  const [report, setReport] = useState("");
  const preview = async () => {
    try { setReport(JSON.stringify(await api.exportDiagnostics(), null, 2)); }
    catch (e) { onNotify(formatError(e)); }
  };
  const copy = async () => {
    try { await navigator.clipboard.writeText(report); setReport(""); onNotify(tr("已复制脱敏诊断报告")); }
    catch (e) { toast.error(formatError(e)); }
  };
  return <>
    <button className="pref-button" onClick={preview}><Clipboard size={14}/>{tr("预览报告")}</button>
    {report && <AppleSheet open title={tr("诊断报告")} onClose={() => setReport("")}
      subtitle={tr("请检查即将分享的内容。只会复制下方文本。")}
      footer={<button className="pref-button" onClick={copy}>{tr("复制报告")}</button>}>
      <pre className="max-h-[48vh] select-text overflow-auto whitespace-pre-wrap break-all text-xs">{report}</pre>
    </AppleSheet>}
  </>;
}

function repairHint(snapshot: RuntimeSnapshot) {
  if (snapshot.tun.status !== "disabled") return tr("当前 TUN 状态下可读取诊断，暂不支持 AI 修复。请保留现有网络保护。");
  if (!snapshot.kernel_ready) return tr("内核未就绪，仍可读取诊断。联网检测和修复需要普通内核在规则模式下运行。");
  if (snapshot.routing_mode !== "rule") return tr("当前可读取诊断。联网检测和修复仅适用于规则模式。");
  return tr("联网检测和修复均需在本机逐次确认。");
}

function jobHint(status: string, error?: string) {
  if (status !== "failed") return statusText(status);
  switch (error) {
    case "cooldown": return tr("两次检测至少间隔 15 秒，请稍后重新申请。");
    case "busy": return tr("另一项任务正在运行，请在完成后重新申请。");
    case "stale": return tr("网络状态已变化，请让助手重新读取诊断并检测。");
    case "recovery_pending": return tr("请先核对当前节点与应用分流，处理下方的恢复记录。");
    case "unproven_route":
    case "different_paths":
    case "flat_selector_required": return tr("无法确认检测目标和对照使用同一代理线路，已停止。请先核对分流规则。");
    default: return tr("未完成。请核对当前网络模式和代理状态后重试。");
  }
}

export function AccessSettings({ snapshot, reveal }: { snapshot: RuntimeSnapshot; reveal: boolean }) {
  const s = useAccess();
  const section = useRef<HTMLDivElement>(null);
  const ready = !!s;
  useEffect(() => {
    if (reveal && ready) section.current?.scrollIntoView({ block: "start" });
  }, [reveal, ready]);
  const [name, setName] = useState("");
  const [rights, setRights] = useState({ checks: true, proposals: true });
  const [adding, setAdding] = useState(false);
  const [format, setFormat] = useState("Codex");
  const inFlight = useRef(false);
  const [registering, setRegistering] = useState(false);
  const [registrationError, setRegistrationError] = useState("");
  const act = async (action: string, item = "") => {
    const register = action === "register";
    if (register) {
      if (inFlight.current) return;
      inFlight.current = true;
      setRegistering(true);
      setRegistrationError("");
    }
    try {
      await access(action, item, rights.checks, rights.proposals);
      if (register) setAdding(false);
    } catch (e) {
      if (register) setRegistrationError(feedback(e));
      else toast.error(feedback(e));
    } finally {
      if (register) {
        inFlight.current = false;
        setRegistering(false);
      }
    }
  };
  function config(id: string) {
    const command = s!.executable;
    const args = ["--mcp", id];
    const text = format === "Codex" ? '[mcp_servers.nodalroute]\ncommand = ' + JSON.stringify(command) + '\nargs = ' + JSON.stringify(args)
      : JSON.stringify({ mcpServers: { nodalroute: { command, args } } }, null, 2);
    navigator.clipboard.writeText(text).then(() => toast.success(tr("已复制 MCP 配置"), tr("合并到客户端配置后，首次调用工具时请在此确认程序身份。"))).catch(e => toast.error(formatError(e)));
  }
  if (!s) return null;
  return <div ref={section}><Group title={tr("AI 接入")} note={tr("临时 HTTP 仅限本机。MCP 通过本地进程连接，退出后服务停止。")}>
    <Row title={s.disabled ? tr("本地接入已停用") : (s.url ?? tr("HTTP 按需启动"))} hint={s.failure ? feedback(s.failure) : s.disabled ? undefined : repairHint(snapshot)}>
      {s.disabled ? <button className="pref-button" onClick={() => act("enable")}>{tr("启用接入")}</button> :
      <><button className="pref-button" onClick={copyAI}>{tr("复制给 AI")}</button>
      <ConfirmAction label={tr("停用接入")} message={tr("关闭监听并撤销所有授权。正在执行的修复将继续验证。")} onConfirm={() => act("disable")}/></>}
    </Row>
    {s.sessions.map(g => <Row key={g.id} title={"HTTP · " + g.id.slice(0,6)}
      hint={[(g.awaiting_exchange ? tr("已允许，等待助手领取会话") : tr("会话剩余时间")) + " · " + g.seconds + "s", rightsText(g)].join(" · ")}>
      <button className="pref-button" onClick={() => act("revoke", g.id)}>{tr("撤销授权")}</button>
    </Row>)}
    {!s.disabled && <Row title={tr("MCP 客户端")}>
      <select aria-label={tr("配置格式")} className="pref-field" value={format} onChange={e => setFormat(e.target.value)}><option>Codex</option><option>Claude Code</option><option>Antigravity</option></select>
      <button className="pref-button" onClick={() => {setName(format); setRegistrationError(""); setAdding(true);}}>{tr("登记客户端")}</button>
    </Row>}
    {adding && <AppleSheet open title={tr("登记客户端")} onClose={() => { if (!registering) setAdding(false); }} footer={<button className="pref-button" disabled={registering || !name.trim()} onClick={() => act("register", name)}>{tr("登记")}</button>}>
      <fieldset disabled={registering} className="space-y-3 text-[13px]">
        <input data-initial-focus className="pref-field" aria-label={tr("客户端名称")} value={name} maxLength={30}
          onChange={e => { setName(e.target.value); setRegistrationError(""); }}/>
        <Permissions rights={rights} change={setRights}/>
        {registrationError && <p role="alert">{registrationError}</p>}
      </fieldset>
    </AppleSheet>}
    {s.clients.map(c => <Row key={c.id} title={c.name} hint={[c.bound ? tr("已授权此程序") : tr("复制配置到客户端，首次调用时确认"), rightsText(c)].join(" · ")}>
      <button className="pref-button" onClick={() => config(c.id)}>{tr("复制配置")}</button>
      <button className="pref-button" onClick={() => act("revoke", c.id)}>{tr("撤销授权")}</button>
    </Row>)}
    {s.recent.slice(-4).reverse().map(j => <Row key={j.id} title={j.name} hint={jobHint(j.status, j.result?.error)}><code className="text-xs">{j.result?.error}</code></Row>)}
    {s.recovery && <Row title={tr("上次修复结果未确认")} hint={tr("请核对当前节点与应用分流。确认前将暂停新的修复。")}>
      <ConfirmAction label={tr("已核对当前状态")} message={tr("保留当前设置并清除恢复记录？此操作不会重试修复。")} onConfirm={() => act("acknowledge")}/>
    </Row>}
  </Group></div>;
}
