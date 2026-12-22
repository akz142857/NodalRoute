import { ServiceHealth } from "../components/ServiceHealth";
import { ServiceRouteSheet } from "../components/ServiceRouteSheet";
import { Bell, Bot, CircleHelp, Hand, LockKeyhole, Orbit, ShieldCheck, ShieldAlert, ShieldHalf, Sparkles, TimerReset, TriangleAlert, Waypoints } from "lucide-react";
import { measuredExit, missingExitReason } from "../serviceExit";
import { useCallback, useEffect, useRef, useState } from "react";
import { api, formatError, maskNodeName } from "../api";
import { ConfirmSheet } from "../components/ConfirmSheet";
import { describe, different, modes, serviceNames, services, type useExitProtection } from "../exitProtection";
import { tr, useLanguage } from "../interface";
import { pushToast } from "../toastStore";
import { routingModes, runtimeTitle, tunWarning } from "../runtime";
import type {
  ExitPolicy,
  ExitService,
  ExitStatus,
  RuntimeSnapshot,
  ServiceRouteItemStatus,
  ServiceRouteRecoveryAction,
  ServiceRoutesStatus,
} from "../types";

const icons = { openai: Bot, claude: Orbit, gemini: Sparkles, antigravity: Waypoints };
const colors = { openai:"var(--ds-teal)", claude:"var(--ds-amber)", gemini:"var(--ds-accent)", antigravity:"var(--ds-indigo)" };
const options = [
  ["notify", Bell, "提醒路径风险，不影响连接。"],
  ["confirm", Hand, "先拒绝风险连接，可临时放行。"],
  ["block", LockKeyhole, "拒绝风险连接，不提供临时放行。"],
] as const;
const labels = {
  direct: "预计直连", mixed: "可能直连", proxy: "代理路径", unknown: "需实际匹配", rejected: "已有拒绝规则",
} as const;
type Props = {
  visible: boolean;
  protection: ReturnType<typeof useExitProtection>;
  snapshot: RuntimeSnapshot;
  hideIp?: boolean;
  onRules: () => Promise<void>;
  onOverview: () => void;
  onProxies: () => void;
};
type Dialog = { title: string; message: string; action: string; run: () => Promise<ExitStatus>; destructive?: boolean };

const bezel = "hig-bezel shrink-0 rounded-lg px-3 py-1.5 text-xs font-medium";
const detail = "text-[12px] leading-5 text-[var(--ds-text-secondary)]";
const heading = "hig-section-header mb-2 px-1";

function routeExecutionLabel(item: ServiceRouteItemStatus): string {
  switch (item.execution_state) {
    case "applied":
      return item.observed_connections > 0
        ? tr("已观察到 {0} 条连接", item.observed_connections)
        : tr("已应用，等待新连接");
    case "saved_pending_start":
      return tr("已保存，尚未接管");
    case "paused_direct":
      return tr("直连期间已暂停");
    case "rejected_configured":
      return tr("拒绝规则已配置");
    case "incompatible_protection":
      return tr("受保护限制");
    case "recovery_required":
      return tr("需核对恢复");
    default:
      return "";
  }
}

export default function ExitProtectionPage({ visible, protection, snapshot, hideIp = false, onRules, onOverview, onProxies }: Props) {
  const language = useLanguage();
  const { status, risks, report, changes, history, failed, refresh, accept } = protection;
  const [dialog, setDialog] = useState<Dialog>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [routeStatus, setRouteStatus] = useState<ServiceRoutesStatus | null>(null);
  const [editingService, setEditingService] = useState<ExitService | null>(null);
  const [recovering, setRecovering] = useState(false);

  const [confirmReset, setConfirmReset] = useState(false);
  const [routeError, setRouteError] = useState("");
  const routeRequest = useRef(0);
  const refreshServiceRoutes = useCallback(async () => {
    const seq = ++routeRequest.current;
    try {
      const next = await api.serviceRoutesStatus(null);
      if (seq === routeRequest.current && next?.services) {
        setRouteStatus(next);
        setRouteError("");
      }
    } catch (err) {
      if (seq === routeRequest.current) setRouteError(formatError(err));
    }
  }, []);

  useEffect(() => {
    if (!visible) return;
    void refreshServiceRoutes();
    return () => { ++routeRequest.current; };
  }, [visible, refreshServiceRoutes, snapshot.instance_id, snapshot.routing_mode,
    snapshot.service_route_count, snapshot.active_profile_id, snapshot.kernel_ready,
    snapshot.tun.status, snapshot.tun_issue, snapshot.tun_proxy_ready, status?.route]);

  const runRecovery = async (action: ServiceRouteRecoveryAction) => {
    if (!routeStatus || recovering) return;
    setRecovering(true);
    setError("");
    try {
      const next = await api.recoverServiceRoute(action, routeStatus.store_revision);
      ++routeRequest.current;
      setRouteStatus(next);
      await refresh();
    } catch (err) {
      setError(formatError(err));
    } finally {
      setRecovering(false);
    }
  };
  if (!status || failed) return (
    <div className="flex h-48 items-center justify-center gap-3 text-sm" role="status">
      {failed ? <>{tr("无法读取保护策略")}<button className={bezel} onClick={refresh}>{tr("重新检查")}</button></> : tr("加载工作区中...")}
    </div>
  );

  const { policy, applied, tun, uncertain, lease, revision } = status;
  const pending = !!applied && different(policy, applied);
  const running = !!applied;
  const direct = risks.some(p => p.path === "direct");
  const mode = applied?.mode ?? policy.mode;
  const tunReadOnly = tun && (!status.tun_live_policy || uncertain || pending);
  const canAllow = mode === "confirm" && running && !lease && !tun && !uncertain && !pending;
  const warning = uncertain || pending || risks.length > 0;
  const Icon = uncertain || pending ? TriangleAlert : lease ? TimerReset : !running ? ShieldHalf :
    warning ? ShieldAlert : mode === "notify" ? Bell : ShieldCheck;
  const color = uncertain || pending ? "var(--ds-red)" : lease || warning ? "var(--ds-amber)" : "var(--ds-accent)";
  const clock = (at: string | number) => new Date(at).toLocaleTimeString(language, {hour:"2-digit",minute:"2-digit",second:"2-digit"});
  const title = uncertain ? tr("保护状态待核实") : pending ? tr("新策略尚未生效") :
    !running ? tr("等待内核启动") : lease ? tr("临时放行至 {0}", clock(lease.until)) :
    risks.length ? mode === "notify" ? tr("存在直连风险 · 仅提示") : canAllow ? tr("风险连接需确认") : tr("已启用直连拦截") :
    mode === "notify" ? tr("仅提示，不拦截") : tr("已启用直连保护");
  const reason = snapshot.tun_issue ? tunWarning(snapshot) : uncertain ? (tun
    ? tr("TUN 已启动，但无法核实当前的出口保护规则。请在全局概览中关闭再开启 TUN。")
    : tr("无法确认内核当前执行的规则。请重新启动内核。")) :
    pending ? tr("当前仍执行「{0}」。请重新应用策略。", tr(modes[mode])) :
    !running ? tr("策略已保存在本机。启动内核后，只检查经 NodalRoute 转发的连接。") :
    lease ? tr("仅允许 {0} 临时直连。网络或分流模式变化时将结束放行。", serviceNames[lease.service]) :
    risks.length ? (direct ? tr("当前分流规则允许直连。") : tr("策略组含直连或未知出口。")) + " " +
      (mode === "notify" ? tr("仅提示，连接不受影响") : tr("请改用只含代理节点的路径，然后在原应用重试。")) :
    tr("内核会逐条检查所选服务的新连接。低分、延迟或访问挑战只作参考。");

  async function run(action: () => Promise<ExitStatus>) {
    setError("");
    setBusy(true);
    try { accept(await action()); }
    catch (err) { setError(formatError(err)); await refresh(); }
    finally { setBusy(false); }
  }
  function update(next: ExitPolicy) {
    const reload = !!applied && different(next, applied) && (applied.mode !== "notify" || next.mode !== "notify");
    const save = () => api.setExitProtection(next, revision, reload);
    if (!reload) { void run(save); return; }
    if (tun) {
      setDialog({
        title: tr("在 TUN 中应用「{0}」？", tr(modes[next.mode])),
        message: tr("对 {0} 的新连接生效。现有连接保持不变，TUN 下不支持临时放行。", next.services.map(s => serviceNames[s]).join("、")),
        action: tr("应用到 TUN"), run: save,
      });
      return;
    }
    setDialog({
      title: tr("应用「{0}」并重载内核？", tr(modes[next.mode])),
      message: tr("将应用于 {0}。重载会断开现有连接并结束临时放行。", next.services.map(s => serviceNames[s]).join("、")),
      action: tr("应用并重载"), run: save,
    });
  }
  function allow(service: ExitService) {
    if (!status) return;
    const {route} = status;
    setDialog({
      title: tr("临时放行 5 分钟？"),
      message: tr("将暂停对 {0} 的直连保护。这些服务可能使用本地网络。已拒绝的请求不会重发，请回原应用重试。", serviceNames[service]),
      action: tr("允许 5 分钟"), destructive: true, run: () => api.allowExit(route, service),
    });
  }

  return (
    <div className="space-y-5 pb-3 text-[13px]">
      <section className="hig-card rounded-2xl p-4">
        <div className="flex flex-wrap items-center gap-3">
          <div className="grid size-11 shrink-0 place-items-center rounded-[13px]" style={{ color, background: "color-mix(in srgb, currentColor 12%, transparent)" }}>
            <Icon size={24} aria-hidden />
          </div>
          <div className="min-w-0 flex-1 basis-64" aria-live="polite" aria-atomic="true">
            <h1 className="text-[16px] font-semibold tracking-tight">{title}</h1>
            <p className={detail}>{reason}</p>
          </div>
          <div className="flex flex-wrap gap-2">
            {(!running || uncertain) && <button className={bezel} onClick={onOverview}>{tr("前往全局概览")}</button>}
            {pending && !tun && <button className={bezel} onClick={() => update(policy)}>{tr("重新应用")}</button>}
            {lease && <button className={bezel} disabled={busy} onClick={() => run(api.revokeExit)}>{tr("结束放行")}</button>}
            {!pending && !uncertain && !lease && risks.length > 0 && (status.routing_mode === "direct" && !tun ?
              <button className={bezel} onClick={onRules}>{tr("切回规则分流")}</button> :
              <button className={bezel} onClick={onProxies}>{tr("查看代理节点")}</button>)}
          </div>
        </div>
        {running && <div className="mt-3 flex flex-wrap gap-x-4 gap-y-1 border-t border-[var(--ds-separator)] pt-2.5 text-[11.5px] text-[var(--ds-text-secondary)]">
          <span>{tr(routingModes.find(m => m[0] === status.routing_mode)?.[1] ?? "规则分流")}</span>
          <span>{snapshot.tun_issue ? runtimeTitle(snapshot) : tun ? snapshot.system_proxy.status === "active" ? tr("系统代理 + TUN 双重接管中") : tr("TUN 已激活")
            : snapshot.traffic_routed ? tr("系统代理已接管") : tr("仅代理端口 · 系统流量未接管")}</span>
          {routeStatus && routeStatus.active_binding_count > 0 && (
            <span className="font-medium text-[var(--ds-accent)]">
              {routeStatus.paused_in_direct_count > 0
                ? tr("全局直连期间已暂停 {0} 项服务固定出口", routeStatus.paused_in_direct_count)
                : tr("已配置 {0} 项服务策略", routeStatus.active_binding_count)}
            </span>
          )}
          <span className="ml-auto">{tr("已选 {0} 项服务", applied.services.length)}</span>
        </div>}
        {routeError && <div role="alert" className="mt-2 flex items-center gap-2 text-xs">
          {tr("无法读取服务路由")} · {routeError}
          <button className={bezel} onClick={() => void refreshServiceRoutes()}>{tr("重新检查")}</button>
        </div>}
        {routeStatus?.recovery_required && (
          <div role="alert" className="mt-3 flex flex-wrap items-center gap-2 rounded-xl border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-700 dark:text-red-300">
            <div className="min-w-0 flex-1">
              <div className="font-semibold">{tr("服务路由需要核对恢复")}</div>
              {routeStatus.recovery_reason && <div className="mt-0.5 text-[11.5px]">{routeStatus.recovery_reason}</div>}
            </div>
            {routeStatus.protection_blocked ? <span>{routeStatus.protection_reason}</span>
              : routeStatus.kernel_running ? <span>{tr("请先停止普通代理内核，再核对服务策略。")}</span>
              : routeStatus.pending_recovery ? <>
                <button type="button" disabled={recovering} onClick={() => void runRecovery("reconcile")} className={bezel}>
                  {tr("对账恢复")}
                </button>
                <button type="button" disabled={recovering} onClick={() => void runRecovery("block_affected")} className={bezel}>
                  {tr("将失效绑定转为阻止")}
                </button>
              </> : <button type="button" className={bezel} onClick={() => setConfirmReset(true)}>{tr("重置服务路由")}</button>}
          </div>
        )}
        {error && <p role="alert" className="mt-2 break-words text-xs text-[var(--ds-red)]">{error}</p>}
      </section>
      <ServiceHealth visible={visible} modelsOnly />
      <section>
        <h2 className={heading}>{tr("遇到直连或无法保证只走代理时")}</h2>
        <div className="grid grid-cols-1 gap-2 @min-[520px]:grid-cols-3" role="group" aria-label={tr("保护方式")}>
          {options.map(([key, Symbol, text]) => {
            const selected = policy.mode === key;
            return <button type="button" key={key} aria-pressed={selected} aria-label={tr(modes[key])}
              disabled={tunReadOnly || busy} onClick={() => !selected && update({...policy, mode:key})}
              style={selected ? { boxShadow: "inset 0 0 0 1.5px var(--ds-accent)", borderColor:"transparent",
                backgroundColor:"color-mix(in srgb, var(--ds-accent) 6%, var(--ds-card-bg))" } : undefined}
              className={`hig-card flex min-w-0 flex-col gap-1.5 rounded-xl p-3 text-left disabled:opacity-65 ${selected ?
                "" : "hover:brightness-95 dark:hover:brightness-110"}`}>
              <span className="flex w-full items-center gap-2 font-semibold">
                <Symbol size={16} className={selected ? "text-[var(--ds-accent)]" : "text-[var(--ds-text-secondary)]"} />
                {tr(modes[key])}
                <span aria-hidden className={`ml-auto size-3.5 rounded-full ${selected ?
                  "border-[4px] border-[var(--ds-accent)]" : "border border-[var(--ds-text-secondary)]/50"}`} />
              </span>
              <span className={detail}>{tun && key === "confirm" ? tr("TUN 下拒绝风险连接，无法临时放行。") : tr(text)}</span>
            </button>;
          })}
        </div>
        {tun && <p className="hig-footnote mt-2">{tunReadOnly
          ? tr("当前 TUN 会话无法在线修改保护规则。请重新开启 TUN 后检查。")
          : tr("更改仅影响新连接。TUN 下「确认」与「拦截」都会拒绝风险连接。")}</p>}
      </section>
      <section>
        <div className={`flex items-center justify-between ${heading}`}>
          <h2>{tr("服务范围")}</h2>
          <span className="font-normal">{tr("当前配置推演 · HTTPS")}</span>
        </div>
        <div className="hig-card divide-y divide-[var(--ds-separator)] rounded-2xl">
          {services.map(id => {
            const Symbol = icons[id];
            const selected = policy.services.includes(id);
            const prediction = status.paths.find(p => p.service === id);
            const path = prediction?.path;
            const allowed = lease?.service === id;
            const risk = selected && !allowed && (path === "direct" || path === "mixed");
            const sample = report?.via_proxy ? report.services?.find(s => s.id === id) : null;
            const ip = measuredExit(sample);
            const trace = sample?.exit_trace;
            const denied = history.find(item => item.type === "denied" && item.affected.includes(id));
            const last = selected && policy.services.length === 1;
            const routeItem = routeStatus?.services.find(s => s.service === id);
            const hasBinding = routeItem && routeItem.intent_kind !== "inherit";
            const routeSummary = routeItem?.intent_kind === "fixed_node" && routeItem.node_label
              ? `${tr("固定出口")} · ${maskNodeName(routeItem.node_label, hideIp)}${routeItem.profile_name ? ` · ${maskNodeName(routeItem.profile_name, hideIp)}` : ""}`
              : routeItem?.intent_kind === "blocked"
                ? tr("已阻止该服务")
                : tr("沿用原分流");
            const execNote = routeItem ? routeExecutionLabel(routeItem) : "";
            return <div key={id} className="flex flex-wrap items-center gap-3 px-4 py-3">
              <Symbol aria-hidden size={20} className="shrink-0" style={{color:colors[id]}} />
              <div className="min-w-0 flex-1 basis-48">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">{serviceNames[id]}</span>
                  <span className={`rounded-md px-1.5 py-0.5 text-[10.5px] ${
                    routeItem?.intent_kind === "blocked"
                      ? "bg-red-500/12 text-red-700 dark:text-red-300"
                      : hasBinding
                        ? "bg-[color-mix(in_srgb,var(--ds-accent)_12%,transparent)] text-[var(--ds-accent)]"
                        : "bg-black/[0.04] text-[var(--ds-text-secondary)] dark:bg-white/[0.07]"
                  }`}>
                    {routeSummary}
                  </span>
                </div>
                <div className="text-[11px] leading-4 break-all text-[var(--ds-text-secondary)]">
                  {prediction?.host ?? status.domains[id]?.[0]}
                  {execNote && <span className="ml-2 font-medium text-[var(--ds-text-primary)]">{execNote}</span>}
                  {routeItem?.issue_message && <span className="ml-2 text-amber-700 dark:text-amber-400">{routeItem.issue_message}</span>}
                  {selected && denied && <span className="ml-2 font-medium text-amber-700 dark:text-amber-400">{tr("上次拦截 {0}", clock(denied.at))}</span>}
                  {selected && sample && <span className="block">
                    {[trace?.host, ip ? tr("出口实测") : tr(missingExitReason(sample)), ip && sample.exit_country_code,
                      ip && (ip.includes(":") ? "IPv6" : "IPv4"), trace && clock(trace.checked_at)].filter(Boolean).join(" · ")}
                  </span>}
                  {selected && changes.includes(id) && <span className="ml-2">{tr("出口发生变化")}</span>}
                </div>
              </div>
              <div className="min-w-0 text-right text-[12px]">
                <div className={risk ? "font-medium text-amber-700 dark:text-amber-400" : "text-[var(--ds-text-secondary)]"}>
                  {!selected ? tr("不参与保护") : allowed ? tr("已临时放行") : path ? tr(labels[path]) : ""}
                </div>
                {risk && <div className="hig-footnote">{mode === "notify" ? tr("仅提示") : canAllow ? tr("需确认") : tr("将拦截")}</div>}
              </div>
              {routeItem && (
                <button
                  type="button"
                  className={bezel}
                  disabled={busy || !!routeError}
                  onClick={() => setEditingService(id)}
                >
                  {routeStatus?.protection_blocked ? tr("预览出口") : hasBinding ? tr("更改出口") : tr("选择出口")}
                </button>
              )}
              {canAllow && selected && !hasBinding && <button type="button" className={bezel}
                aria-label={tr("临时放行 {0}", serviceNames[id])}
                onClick={() => allow(id)}>{tr("临时放行…")}</button>}
              <button role="switch" className="hig-switch" aria-label={serviceNames[id]} aria-checked={selected}
                title={last ? tr("请保留至少一项服务") : serviceNames[id]} disabled={busy || tunReadOnly || last}
                onClick={() => update({...policy, services: selected ? policy.services.filter(s => s !== id) : [...policy.services,id]})}>
                <span className="hig-switch-thumb" />
              </button>
            </div>;
          })}
        </div>
        <p className="hig-footnote mt-2 px-1">{tr("推演仅代表示例域名，不是拦截记录。保护只覆盖经过内核且可识别的服务域名，不含绕过代理的流量或 Google 共用登录。")}</p>
      </section>
      <section>
        <div className={`flex items-center justify-between ${heading}`}>
          <h2>{tr("本次会话提醒")}</h2>
          {!!history.length && <button className="font-normal text-[var(--ds-accent)]" onClick={protection.clear}>{tr("清空记录")}</button>}
        </div>
        <div className="hig-card divide-y divide-[var(--ds-separator)] rounded-xl">
          {history.length === 0 && <p className={`px-4 py-3 ${detail}`}>{tr("暂无提醒。网络评分和 IP 信誉不会单独触发拦截。")}</p>}
          {history.map((item,i) => <div key={item.at + "-" + i} className="flex gap-4 px-4 py-2.5 text-xs">
            <time className="shrink-0 tabular-nums text-[var(--ds-text-secondary)]">{clock(item.at)}</time>
            <div>{describe(item)}
              {item.type !== "denied" && item.affected.length > 0 && <div className="hig-footnote mt-1">{item.affected.map(id => serviceNames[id].split(" · ")[0]).join(" · ")}</div>}
            </div>
          </div>)}
        </div>
        <details className="mt-3 px-1 text-xs">
          <summary className="cursor-pointer text-[var(--ds-accent)]"><CircleHelp className="mr-1 inline" size={14}/>{tr("为什么会被拦截？")}</summary>
          <p className={`mt-2 ${detail}`}>{tr("保护按实际命中的路由判断。若出口为直连、未知类型，或策略组存在非代理成员，确认和拦截模式都会拒绝匹配的连接。改为只含代理节点的策略组即可恢复。原配置中的拒绝规则一直有效。")}</p>
          <dl className="mt-2 space-y-1.5">
            {services.filter(s => policy.services.includes(s)).map(s =>
              <div key={s}>
                <dt className="font-medium">{serviceNames[s]}</dt>
                <dd className={`break-words ${detail}`}>{status.domains[s].join(" · ")}</dd>
              </div>
            )}
          </dl>
        </details>
      </section>
      {dialog && <ConfirmSheet {...dialog} onCancel={() => setDialog(undefined)}
        onConfirm={async () => { try {accept(await dialog.run()); setError("");} catch (err) {await refresh(); throw err;} }} />}
      {confirmReset && routeStatus && <ConfirmSheet
        title={tr("清空无法读取的本机服务策略？")} action={tr("重置服务路由")}
        message={tr("所有服务将恢复原分流，可能直连。此操作无法撤销。")}
        onCancel={() => setConfirmReset(false)}
        onConfirm={async () => {
          const next = await api.recoverServiceRoute("clear_corrupted", routeStatus.store_revision);
          ++routeRequest.current;
          setRouteStatus(next);
          await refresh();
        }} />}
      {editingService && routeStatus && (() => {
        const activeItem = routeStatus.services.find(s => s.service === editingService);
        return activeItem ? (
          <ServiceRouteSheet
            open
            item={activeItem}
            status={routeStatus}
            hideIp={hideIp}
            onClose={() => setEditingService(null)}
            onApplied={(next, notice) => {
              ++routeRequest.current;
              setRouteStatus(next);
              pushToast(notice);
              void refresh();
            }}
          />
        ) : null;
      })()}
    </div>
  );
}
