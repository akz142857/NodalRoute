import { Activity, ChevronDown, ExternalLink, RefreshCw } from "lucide-react";
import { useEffect, useState, useSyncExternalStore } from "react";
import { api, formatError } from "../api";
import { useRouteKey } from "../evalStore";
import { statusLabel, tr, useLanguage } from "../interface";
import { pushToast } from "../toastStore";
import type { ExternalServiceStatus, ServiceStatusBoardReport } from "../types";

type State = {
  route: string;
  busy: boolean;
  modelsOnly?: boolean;
  checked: number;
  report?: ServiceStatusBoardReport;
  error?: string;
};

// The two views share a single in-flight request and only the current route's results.
const empty: State = { route: "", busy: false, checked: 0 };
let state = empty;
let refreshMinutes = 5;
const listeners = new Set<() => void>();
function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}
function publish(next: State) {
  state = next;
  listeners.forEach(listener => listener());
}

async function refresh(route: string, modelsOnly: boolean) {
  if (state.route === route && state.busy) return;
  const request = { ...(state.route === route ? state : empty), route, modelsOnly, busy: true, error: undefined };
  publish(request);
  try {
    const report = await api.probeServiceStatuses(modelsOnly);
    if (state !== request) return;
    if (!report.services.length) throw new Error(tr("没有可用的服务状态"));
    publish({ route, modelsOnly, report, busy: false, checked: Date.now() });
  } catch (e) {
    if (state === request) publish({ ...request, busy: false, checked: Date.now(), error: formatError(e) });
  }
}

export function useServiceHealth(modelsOnly = false) {
  const route = useRouteKey();
  const current = useSyncExternalStore(subscribe, () => state.route === route ? state : empty);
  // A full diagnostics result covers the model view, but not vice versa.
  const checked = !modelsOnly && current.modelsOnly && !current.error ? 0 : current.checked;
  const services = current.report?.services.filter(service => !modelsOnly || service.category === "AI");
  return { ...current, route, checked, services, refresh: () => refresh(route, modelsOnly) };
}

function badge(indicator: string) {
  switch (indicator) {
    case "none": return [tr("正常"), "var(--ds-green)"];
    case "minor": return [tr("服务降级"), "var(--ds-amber)"];
    case "major": return [tr("部分故障"), "var(--ds-red)"];
    case "critical": return [tr("重大故障"), "var(--ds-red)"];
    case "maintenance": return [tr("维护中"), "var(--ds-indigo)"];
    default: return [tr("状态未知"), "var(--ds-text-secondary)"];
  }
}

function incidentStage(status: string) {
  switch (status) {
    case "investigating": return tr("正在调查");
    case "identified": return tr("已找到原因");
    case "monitoring": return tr("持续观察");
    case "ongoing": return tr("事件处理中");
    default: return status;
  }
}

function openStatus(id: string, url: string) {
  return api.openServiceStatus(id).catch(() =>
    pushToast(tr("无法打开官方状态页") + "\n" + url, { tone: "error" }));
}

function Service({ service }: { service: ExternalServiceStatus }) {
  const [label, color] = badge(service.indicator);
  return <div className="min-w-0 px-3.5 py-3 text-xs [overflow-wrap:anywhere]">
    <div className="flex flex-wrap items-center justify-between gap-1.5">
      <button type="button" className="flex items-center gap-1 font-semibold hover:text-[var(--ds-accent)]"
        onClick={() => openStatus(service.id, service.status_url)} title={service.status_url} aria-label={tr("打开 {0} 官方状态页", service.name)}>
        {service.name}<ExternalLink size={12} className="text-[var(--ds-text-secondary)]"/>
      </button>
      <span className="inline-flex items-center gap-1.5 text-[11.5px] font-medium" style={{ color }}>
        <span className="size-1.5 rounded-full bg-current" />{label}
      </span>
    </div>
    <p className="mt-1 flex flex-wrap items-center justify-between gap-1 text-[11.5px] text-[var(--ds-text-secondary)]">
      <span>{statusLabel(service.description)}</span>
      {service.latency_ms != null && <span className="tabular-nums" title={tr("状态页请求耗时")}>{service.latency_ms} ms</span>}
    </p>
    {!!service.affected_components.length && <p className="mt-1">{tr("受影响或维护中的组件：{0}", service.affected_components.join(", "))}</p>}
    {service.active_incidents.map((incident, i) => (
      <p key={i} className="mt-1.5 text-[11.5px]">
        <span className="font-medium text-amber-700 dark:text-amber-400">{incidentStage(incident.status)}</span> · {incident.name}
      </p>
    ))}
  </div>;
}

export function ServiceHealth({ visible, modelsOnly = false }: { visible: boolean; modelsOnly?: boolean }) {
  const language = useLanguage();
  const [expanded, setExpanded] = useState(!modelsOnly);
  const minutes = useSyncExternalStore(subscribe, () => refreshMinutes);
  function setMinutes(value: number) {
    refreshMinutes = value;
    listeners.forEach(listener => listener());
  }
  const { route, report, services, busy, error, checked, refresh: run } = useServiceHealth(modelsOnly);
  useEffect(() => {
    if (!visible || !expanded || busy || !route) return;
    const interval = minutes * 60_000;
    if (!interval) return;
    const elapsed = Date.now() - checked;
    const delay = !checked || elapsed < 0 ? 0 : Math.max(0, interval - elapsed);
    const timer = window.setTimeout(() => void refresh(route, modelsOnly), delay);
    return () => window.clearTimeout(timer);
  }, [visible, expanded, busy, checked, minutes, route, modelsOnly]);

  const counts = { ok: 0, degraded: 0, maintenance: 0, unknown: 0 };
  for (const service of services ?? []) {
    switch (service.indicator) {
      case "none": counts.ok++; break;
      case "minor": case "major": case "critical": counts.degraded++; break;
      case "maintenance": counts.maintenance++; break;
      default: counts.unknown++;
    }
  }
  const title = <><Activity size={16} className="text-[var(--ds-accent)]"/>{tr("服务健康")}</>;
  return <section aria-label={tr("服务健康")} className="hig-card overflow-hidden rounded-2xl text-[12px]">
    <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
      {modelsOnly ? <button type="button" aria-expanded={expanded} onClick={() => setExpanded(!expanded)}
        className="flex grow items-center gap-2 text-[13px] font-semibold">
        {title}
        {!expanded && <span className="text-[11.5px] font-normal text-[var(--ds-text-secondary)]">{tr("OpenAI、Claude、Gemini 和 Antigravity")}</span>}
        <ChevronDown size={14} className={expanded ? "rotate-180" : "ml-auto"}/>
      </button> : <h2 className="flex items-center gap-2 text-[13px] font-semibold">{title}</h2>}
      {expanded && <div className="flex items-center gap-2">
        <select className="hig-bezel h-7 rounded-lg px-2 text-[11.5px]" aria-label={tr("服务健康刷新周期")}
          value={minutes} onChange={e => setMinutes(Number(e.target.value))}>
          <option value={5}>{tr("每 5 分钟")}</option>
          <option value={15}>{tr("每 15 分钟")}</option>
          <option value={0}>{tr("仅手动")}</option>
        </select>
        <button type="button" className="hig-bezel flex h-7 items-center gap-1.5 rounded-lg px-2.5 text-[11.5px] disabled:opacity-60"
          onClick={run} disabled={busy} aria-label={tr("刷新服务健康")}>
          <RefreshCw size={13} className={busy ? "motion-safe:animate-spin" : ""}/>{busy ? tr("正在检查…") : tr("立即刷新")}
        </button>
      </div>}
    </div>
    {expanded && <>
      <div className="space-y-1 px-4 pb-3 text-[11.5px] text-[var(--ds-text-secondary)]" aria-live="polite">
        {error && <p className="break-words text-[var(--ds-amber)]">{report && tr("刷新失败，仍显示上次检测结果。请稍后重试。")} {error}</p>}
        {report && <div className="flex flex-wrap justify-between gap-1 tabular-nums">
          <strong className="font-medium text-[var(--ds-text-primary)]">{tr("正常 {0} · 异常 {1} · 维护 {2} · 未知 {3}", counts.ok, counts.degraded, counts.maintenance, counts.unknown)}</strong>
          <span>{report.via_proxy ? tr("经代理端口") : tr("直连")} · {new Date(report.generated_at).toLocaleString(language)}</span>
        </div>}
        <p>{tr("官方通报仅供参考。本机能否访问取决于实际链路，查询失败时显示未知。")}</p>
      </div>
      {report && <div className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,270px),1fr))] [&>div]:border-t [&>div]:border-[var(--ds-separator)]">
        {services?.map(service => <Service key={service.id} service={service} />)}
        <div className="px-3.5 py-3 text-xs">
          <button type="button" className="flex items-center gap-1 font-semibold hover:text-[var(--ds-accent)]"
            onClick={() => openStatus("ai-studio", "https://aistudio.google.com/status")}>
            Gemini API · AI Studio <ExternalLink size={12} className="text-[var(--ds-text-secondary)]"/>
          </button>
          <p className="mt-1 text-[11.5px] text-[var(--ds-text-secondary)]">{tr("请前往官方状态页查看，未计入统计。")}</p>
        </div>
      </div>}
    </>}
  </section>;
}
