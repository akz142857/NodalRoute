import { chainChoices, chainNodes, isGroup, reachable, type ChainNode } from "../chain";
import { statusLabel, tr, useExperience, useLanguage } from "../interface";
import React, { Suspense, lazy, useEffect, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Bot,
  CheckCircle2,
  ChevronRight,
  Cloud,
  Copy,
  Eye,
  EyeOff,
  Gauge,
  Globe,
  Link2,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Wrench,
  XCircle,
  Zap,
} from "lucide-react";
import { api, formatBytes, formatError, maskIp } from "../api";
import { useEvalState } from "../evalStore";
import { EvalControlBar } from "./EvalControlBar";
import type { AiServiceId } from "./AiServiceDetailView";

const EvalEngineV3Panel = lazy(() =>
  import("./EvalEngineV3Panel").then((m) => ({ default: m.EvalEngineV3Panel })),
);
const AiServiceDetailView = lazy(() =>
  import("./AiServiceDetailView").then((m) => ({ default: m.AiServiceDetailView })),
);

function maskEmbeddedIps(text: string, hideIp: boolean): string {
  if (!hideIp || !text) return text;
  return text.replace(
    /\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g,
    (_, a, b) => `${a}.${b}.*.*`,
  );
}
import type {
  AppSettings,
  CloudflareDiagnosticsReport,
  ConnectivityMatrixReport,
  ExitSummaryReport,
  IpIntelReport,
  LatencyTier,
  LeakDiagnosticsReport,
  RdapLookupReport,
  RuntimeSnapshot,
  ServiceStatusBoardReport,
  SpeedTestResult,
} from "../types";

export type ProbeSection = "exit" | "matrix" | "ai" | "cloudflare" | "leaks" | "intel";

interface Props {
  embedded?: boolean;
  visible?: boolean;
  hideIp: boolean;
  onToggleHideIp: () => void;
  activeProfileId?: string | null;
  initialSection?: ProbeSection;
  initialServiceId?: AiServiceId | null;
  initialIntelQuery?: string | null;
  navNonce?: number;
  onSnapshotUpdate?: (snap: RuntimeSnapshot) => void;
  onNotify: (msg: string) => void;
}

const SECTION_TABS: { id: ProbeSection; label: string; icon: React.ReactNode }[] = [
  { id: "ai", get label() { return tr("核心 AI 评估 (4 大模型)"); }, icon: <Bot className="h-3.5 w-3.5" /> },
  { id: "exit", get label() { return tr("出口与分流"); }, icon: <Globe className="h-3.5 w-3.5" /> },
  { id: "matrix", get label() { return tr("连通矩阵"); }, icon: <Activity className="h-3.5 w-3.5" /> },
  { id: "cloudflare", get label() { return tr("Cloudflare 与测速"); }, icon: <Cloud className="h-3.5 w-3.5" /> },
  { id: "leaks", get label() { return tr("DNS / UDP 泄露"); }, icon: <ShieldAlert className="h-3.5 w-3.5" /> },
  { id: "intel", get label() { return tr("IP 情报与黑名单"); }, icon: <Search className="h-3.5 w-3.5" /> },
];

export const NetworkProbePanel: React.FC<Props> = ({
  embedded = false,
  visible = true,
  hideIp,
  onToggleHideIp,
  activeProfileId,
  initialSection,
  initialServiceId,
  initialIntelQuery,
  navNonce,
  onSnapshotUpdate,
  onNotify,
}) => {
  useLanguage();
  const { assessment } = useExperience();
  const [section, setSection] = useState<ProbeSection>(initialSection ?? "ai");
  const [selectedAiService, setSelectedAiService] = useState<AiServiceId | null>(
    initialServiceId ?? null,
  );
  const [loading, setLoading] = useState<Record<string, boolean>>({});
  const chainSection = useRef<HTMLDivElement>(null);

  // Unified global evaluation state (shared with Overview & Tray Popover)
  const {
    routeKey,
    report: currentReport,
    previousReport,
    running: evalRunning,
    intervalMins: autoEvalIntervalMins,
  } = useEvalState();

  const aiReport = currentReport ?? previousReport;

  // Cached probe results (stay alive across section switches)
  const [exitReport, setExitReport] = useState<ExitSummaryReport | null>(null);
  const [matrixReport, setMatrixReport] = useState<ConnectivityMatrixReport | null>(null);
  const [statusBoard, setStatusBoard] = useState<ServiceStatusBoardReport | null>(null);
  const [cfReport, setCfReport] = useState<CloudflareDiagnosticsReport | null>(null);
  const [speedResult, setSpeedResult] = useState<SpeedTestResult | null>(null);
  const [speedPresetMb, setSpeedPresetMb] = useState<number>(10);
  const [leakReport, setLeakReport] = useState<LeakDiagnosticsReport | null>(null);

  // IP Intel & RDAP state
  const [intelQuery, setIntelQuery] = useState<string>("");
  const [intelMode, setIntelMode] = useState<"ip" | "rdap">("ip");
  const [intelReport, setIntelReport] = useState<IpIntelReport | null>(null);
  const [rdapReport, setRdapReport] = useState<RdapLookupReport | null>(null);
  const [dnsblFilter, setDnsblFilter] = useState<string>("all");
  const [showRawRdap, setShowRawRdap] = useState<boolean>(false);

  // Hardening & Chain-Proxy state
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [nodes, setNodes] = useState<Map<string, ChainNode> | null>(null);
  const [landingTag, setLandingTag] = useState<string>("");
  const [transitTag, setTransitTag] = useState<string>("");
  const [autoSelectLanding, setAutoSelectLanding] = useState<boolean>(true);
  const [hardeningBusy, setHardeningBusy] = useState<boolean>(false);

  const choices = React.useMemo(() => chainChoices(nodes, new Map(), settings?.chain_proxies ?? []),
    [nodes, settings?.chain_proxies]);
  const blockedExits = React.useMemo(() => reachable(choices.forward, transitTag), [choices, transitTag]);
  const needsHardeningContext = visible && (!embedded || section === "ai");
  useEffect(() => {
    if (!needsHardeningContext) return;
    let cancelled = false;
    setNodes(null);
    api.getSettings().then(result => { if (!cancelled) setSettings(result); }).catch(() => {});
    if (activeProfileId) {
      api
        .previewCompile(activeProfileId)
        .then((compiled) => {
          if (cancelled) return;
          const current = chainNodes(compiled.compiled_json);
          setNodes(current);
          const leafTags = chainChoices(current, new Map(), []).exits.map(n => n.tag);
          if (leafTags.length >= 2) {
            const resCandidate =
              leafTags.find((t) => /res|isp|home|static|住宅/i.test(t)) ?? leafTags[leafTags.length - 1];
            const transitCandidate = leafTags.find((t) => t !== resCandidate && t !== "direct") ?? "";
            setLandingTag((prev) => (prev && leafTags.includes(prev) ? prev : resCandidate));
            setTransitTag((prev) => (prev && prev !== "direct" && leafTags.includes(prev) ? prev : transitCandidate));
          }
        })
        .catch(() => {});
    }
    return () => { cancelled = true; };
  }, [activeProfileId, needsHardeningContext]);

  const applyHardeningAction = async (
    opts: Parameters<typeof api.applyNetworkHardening>[0],
    successMsg: string,
  ) => {
    setHardeningBusy(true);
    try {
      const snap = await api.applyNetworkHardening(opts);
      onSnapshotUpdate?.(snap);
      const nextSettings = await api.getSettings();
      setSettings(nextSettings);
      onNotify(snap.kernel_ready ? successMsg : tr("更改已保存，下次启动内核或 TUN 时生效。"));
    } catch (e) {
      onNotify(formatError(e));
    } finally {
      setHardeningBusy(false);
    }
  };

  const removeChainRule = async (id: string) => {
    if (!settings) return;
    setHardeningBusy(true);
    try {
      // Preferences (including the monitor switch) may have changed since this panel opened.
      const latest = await api.getSettings();
      const updated = await api.updateSettings({
        ...latest,
        chain_proxies: latest.chain_proxies.filter((r) => r.id !== id),
      });
      setSettings(updated);
      const snap = await api.applyNetworkHardening({});
      onSnapshotUpdate?.(snap);
      onNotify(snap.kernel_ready ? tr("已移除链式落地规则并热重载内核") : tr("更改已保存，下次启动内核或 TUN 时生效。"));
    } catch (e) {
      onNotify(formatError(e));
    } finally {
      setHardeningBusy(false);
    }
  };

  const requests = useRef(new Map<string, symbol>());
  const runTask = async <T,>(key: string, fn: () => Promise<T>, onOk: (v: T) => void) => {
    const request = Symbol();
    requests.current.set(key, request);
    setLoading((prev) => ({ ...prev, [key]: true }));
    try {
      const res = await fn();
      if (requests.current.get(key) === request) onOk(res);
    } catch (e) {
      if (requests.current.get(key) === request) onNotify(formatError(e));
    } finally {
      if (requests.current.get(key) === request) {
        requests.current.delete(key);
        setLoading((prev) => ({ ...prev, [key]: false }));
      }
    }
  };

  const runExit = () => runTask("exit", () => api.probeExitSummary(), setExitReport);
  const runMatrix = () => runTask("matrix", () => api.probeConnectivityMatrix(), setMatrixReport);
  const runStatusBoard = () =>
    runTask("status", () => api.probeServiceStatuses(), setStatusBoard);
  const runCf = () => runTask("cf", () => api.probeCloudflareDiagnostics(), setCfReport);
  const runSpeed = () =>
    runTask(
      "speed",
      () => api.runCloudflareSpeedtest(speedPresetMb, Math.max(2, Math.round(speedPresetMb / 5))),
      setSpeedResult,
    );
  const runLeaks = () => runTask("leaks", () => api.probeLeaks(), setLeakReport);
  const runIpIntel = (q?: string) => {
    const target = (q ?? intelQuery).trim();
    setIntelMode("ip");
    setIntelReport(null);
    runTask("intel", () => api.probeIpIntel(target || null), setIntelReport);
  };
  const runRdap = (q?: string) => {
    const target = (q ?? intelQuery).trim();
    if (!target) {
      onNotify(tr("请输入域名、IP 或 ASN (例如 claude.ai / 1.1.1.1 / AS15169)"));
      return;
    }
    setIntelMode("rdap");
    setRdapReport(null);
    setShowRawRdap(false);
    runTask("rdap", () => api.probeRdap(target), setRdapReport);
  };

  const jumpToIpIntel = (ip: string) => {
    setSection("intel");
    setIntelQuery(ip);
    setIntelMode("ip");
    runIpIntel(ip);
  };

  const autoProbedRef = useRef<Set<string>>(new Set());

  // Invalidate in-flight callbacks before paint. Leave expensive tests (including
  // bandwidth) idle until the user explicitly starts them again.
  const lastRoute = useRef(routeKey);
  React.useLayoutEffect(() => {
    const old = lastRoute.current;
    lastRoute.current = routeKey;
    if (!old || old === routeKey) return;
    requests.current.clear();
    autoProbedRef.current.clear();
    setLoading({});
    setExitReport(null);
    setMatrixReport(null);
    setStatusBoard(null);
    setCfReport(null);
    setSpeedResult(null);
    setLeakReport(null);
    setIntelReport(null);
    setRdapReport(null);
  }, [routeKey]);

  // Auto-load Statuspage board once AI report is populated
  useEffect(() => {
    if (visible && section === "ai" && !selectedAiService && currentReport && !statusBoard && !autoProbedRef.current.has("status")) {
      autoProbedRef.current.add("status");
      runTask("status", () => api.probeServiceStatuses(), setStatusBoard);
    }
  }, [currentReport, statusBoard, visible, section, selectedAiService]);

  // Auto-probe lightweight diagnostic tabs on first visit instead of showing empty boxes
  useEffect(() => {
    if (!visible || !routeKey || autoProbedRef.current.has(section)) return;
    if (section === "exit" && !exitReport && !loading.exit) {
      autoProbedRef.current.add("exit");
      runExit();
    } else if (section === "matrix" && !matrixReport && !loading.matrix) {
      autoProbedRef.current.add("matrix");
      runMatrix();
    } else if (section === "cloudflare" && !cfReport && !loading.cf) {
      autoProbedRef.current.add("cloudflare");
      runCf();
    } else if (section === "leaks" && !leakReport && !loading.leaks) {
      autoProbedRef.current.add("leaks");
      runLeaks();
    }
  }, [section, visible, routeKey]);

  useEffect(() => {
    if (initialSection) setSection(initialSection);
    setSelectedAiService(initialServiceId ?? null);
    if (initialIntelQuery) {
      setSection("intel");
      setIntelQuery(initialIntelQuery);
      runIpIntel(initialIntelQuery);
    }
  }, [initialSection, initialServiceId, initialIntelQuery, navNonce]);

  const copyText = async (text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
      onNotify(tr("已复制 {0}", label));
    } catch {
      onNotify(tr("无法访问剪贴板，请手动复制"));
    }
  };

  const renderLatencyBars = (tier: LatencyTier, ms: number | null) => {
    const filled =
      tier === "excellent" ? 9 : tier === "good" ? 6 : tier === "slow" ? 3 : 0;
    const color =
      tier === "excellent"
        ? "bg-[var(--ds-green)]"
        : tier === "good"
          ? "bg-[var(--ds-accent)]"
          : tier === "slow"
            ? "bg-[var(--ds-amber)]"
            : "bg-[var(--ds-red)]";
    return (
      <div className="flex items-center gap-2">
        <div className="flex gap-0.5">
          {Array.from({ length: 10 }).map((_, idx) => (
            <span
              key={idx}
              className={`h-2 w-1 rounded-xs ${
                idx < filled ? color : "bg-black/10 dark:bg-white/10"
              }`}
            />
          ))}
        </div>
        <span
          className={`mono w-14 text-right text-[11px] ${
            tier === "timeout" ? "text-[var(--ds-red)]" : "text-[var(--ds-text-secondary)]"
          }`}
        >
          {ms !== null ? `${ms} ms` : tr("超时")}
        </span>
      </div>
    );
  };

  const renderStatusIcon = (status: "ok" | "warning" | "error") => {
    if (status === "ok") return <CheckCircle2 className="h-4 w-4 text-[var(--ds-green)]" />;
    if (status === "warning") return <AlertTriangle className="h-4 w-4 text-[var(--ds-amber)]" />;
    return <XCircle className="h-4 w-4 text-[var(--ds-red)]" />;
  };

  const scoreTone = (score: number) =>
    score >= 85
      ? "text-[var(--ds-green)]"
      : score >= 70
        ? "text-[var(--ds-accent)]"
        : score >= 50
          ? "text-[var(--ds-amber)]"
          : "text-[var(--ds-red)]";

  const scoreBarTone = (score: number) =>
    score >= 85
      ? "bg-[var(--ds-green)]"
      : score >= 70
        ? "bg-[var(--ds-accent)]"
        : score >= 50
          ? "bg-[var(--ds-amber)]"
          : "bg-[var(--ds-red)]";

  return (
    <div className={embedded ? (visible ? "act-probe" : "hidden") : "space-y-5"}>
      {/* Apple macOS Segmented Navigation Bar */}
      <div className={embedded ? "act-tools" : "flex flex-wrap items-center justify-between gap-2"}>
        {embedded ? (
          <label className="flex items-center gap-2">
            {tr("检测项目")}
            <select className="act-field" value={section} onChange={e => {
              setSelectedAiService(null);
              setSection(e.target.value as ProbeSection);
            }}>
              {SECTION_TABS.map(t => <option key={t.id} value={t.id}>{t.label}</option>)}
            </select>
          </label>
        ) : <div
          role="tablist"
          aria-label={tr("检测模块")}
          className="inline-flex flex-wrap gap-0.5 rounded-xl bg-black/6 p-1 dark:bg-white/8"
        >
          {SECTION_TABS.map((t) => (
            <button
              key={t.id}
              type="button"
              role="tab"
              aria-selected={section === t.id}
              onClick={() => {
                setSection(t.id);
                setSelectedAiService(null);
              }}
              className={`flex items-center gap-1.5 rounded-[9px] px-3 py-1.5 text-[12px] font-medium transition ${
                section === t.id
                  ? "bg-[var(--ds-surface-elevated)] text-[var(--ds-text-primary)] shadow-2xs"
                  : "text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
              }`}
            >
              <span className={section === t.id ? "text-[var(--ds-accent)]" : "opacity-75"}>
                {t.icon}
              </span>
              {t.label}
            </button>
          ))}
        </div>}
        {!(embedded && section === "ai" && selectedAiService) && <button
          type="button"
          onClick={onToggleHideIp}
          aria-pressed={hideIp}
          className="hig-bezel inline-flex h-7 items-center gap-1.5 rounded-lg px-2.5 text-[11px] font-medium text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
          title={tr("截图分享前一键隐藏公网 IP 地址")}
        >
          {hideIp ? <EyeOff className="h-3.5 w-3.5 text-[var(--ds-accent)]" /> : <Eye className="h-3.5 w-3.5" />}
          {hideIp ? tr("IP 已脱敏") : tr("隐藏 IP")}
        </button>}
      </div>

      <div key={section}
        className={embedded ? "act-scroll act-probe-body" : ""}>
      {/* SECTION 1: Exit IP & Split-Tunneling */}
      {section === "exit" && (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-2 px-0.5">
            <div className="text-[12px] text-[var(--ds-text-secondary)]">
              {tr("对比直连与代理出口，查看各站点的实际路径。")}
            </div>
            <button
              type="button"
              disabled={loading.exit}
              onClick={runExit}
              className="inline-flex h-7 items-center gap-1.5 rounded-full bg-[var(--ds-accent)] px-3.5 text-[11.5px] font-medium text-[var(--ds-on-accent)] transition hover:opacity-90 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading.exit ? "animate-spin" : ""}`} />
              {loading.exit ? tr("探测中...") : exitReport ? tr("重新检测") : tr("开始出口分流检测")}
            </button>
          </div>

          {!exitReport && !loading.exit && (
            <div className="hig-card rounded-2xl p-10 text-center text-[12px] text-[var(--ds-text-secondary)]">
              {tr("点击右上角「开始出口分流检测」，并发验证直连出口、代理出口与分流站点真实 IP。")}
            </div>
          )}

          {exitReport && (
            <>
              <div className="hig-card overflow-hidden rounded-2xl">
                <div className="hig-ai-grid gap-px bg-[var(--ds-separator)]">
                  <div className="hig-grid-cell p-4">
                    <div className="flex items-center justify-between text-[11px] text-[var(--ds-text-secondary)]">
                      <span className="font-medium">{tr("本机直连出口 (Direct)")}</span>
                      <span className="mono rounded-full bg-black/6 px-2 py-0.5 text-[10px] dark:bg-white/10">
                        no_proxy
                      </span>
                    </div>
                    <div className="mt-2 flex items-center justify-between gap-2">
                      <button
                        type="button"
                        disabled={!exitReport.direct_exit}
                        onClick={() => exitReport.direct_exit && jumpToIpIntel(exitReport.direct_exit.ip)}
                        className="mono text-[16px] font-semibold tracking-tight hover:text-[var(--ds-accent)]"
                      >
                        {maskIp(exitReport.direct_exit?.ip, hideIp)}
                      </button>
                      {exitReport.direct_exit?.country && (
                        <span className="rounded-full bg-black/6 px-2 py-0.5 text-[11px] dark:bg-white/10">
                          {exitReport.direct_exit.country}
                          {exitReport.direct_exit.city ? ` · ${exitReport.direct_exit.city}` : ""}
                        </span>
                      )}
                    </div>
                    <div className="mt-1.5 truncate text-[11.5px] text-[var(--ds-text-secondary)]">
                      {[exitReport.direct_exit?.asn, exitReport.direct_exit?.org].filter(Boolean).join(" · ") || tr("未能获取直连归属")}
                    </div>
                  </div>

                  <div className="hig-grid-cell p-4">
                    <div className="flex items-center justify-between text-[11px] text-[var(--ds-text-secondary)]">
                      <span className="font-medium">{tr("代理落地出口 (Proxy)")}</span>
                      <span className="mono rounded-full bg-[var(--ds-green)]/14 px-2 py-0.5 text-[10px] font-medium text-[var(--ds-green)]">
                        {exitReport.proxy_running ? `127.0.0.1:${exitReport.mixed_port}` : tr("内核未运行")}
                      </span>
                    </div>
                    <div className="mt-2 flex items-center justify-between gap-2">
                      <button
                        type="button"
                        disabled={!exitReport.proxy_exit}
                        onClick={() => exitReport.proxy_exit && jumpToIpIntel(exitReport.proxy_exit.ip)}
                        className="mono text-[16px] font-semibold tracking-tight hover:text-[var(--ds-accent)]"
                      >
                        {exitReport.proxy_running
                          ? maskIp(exitReport.proxy_exit?.ip, hideIp)
                          : tr("未启动代理")}
                      </button>
                      {exitReport.proxy_exit?.country && (
                        <span className="rounded-full bg-[var(--ds-accent)]/14 px-2 py-0.5 text-[11px] font-medium text-[var(--ds-accent)]">
                          {exitReport.proxy_exit.country}
                          {exitReport.proxy_exit.is_hosting ? tr(" · 机房") : ""}
                        </span>
                      )}
                    </div>
                    <div className="mt-1.5 flex flex-wrap items-center justify-between gap-2 text-[11.5px] text-[var(--ds-text-secondary)]">
                      <span className="truncate">
                        {[exitReport.proxy_exit?.asn, exitReport.proxy_exit?.org].filter(Boolean).join(" · ") || "-"}
                      </span>
                      {exitReport.cloudflare_colo && (
                        <span className="mono shrink-0 text-[var(--ds-accent)]">CF {exitReport.cloudflare_colo}</span>
                      )}
                    </div>
                  </div>
                </div>
              </div>

              {exitReport.unique_exit_ips.length > 0 && (
                <div className="hig-card flex flex-wrap items-center gap-2 rounded-2xl px-4 py-3 text-[12px]">
                  <span className="text-[var(--ds-text-secondary)]">{tr("分流出口汇总（点击查情报）：")}</span>
                  {exitReport.unique_exit_ips.map((ip) => (
                    <button
                      key={ip}
                      type="button"
                      onClick={() => jumpToIpIntel(ip)}
                      className="hig-bezel mono rounded-full px-2.5 py-0.5 text-[11px] hover:text-[var(--ds-accent)]"
                    >
                      {maskIp(ip, hideIp)}
                    </button>
                  ))}
                </div>
              )}

              <section>
                <div className="mb-2 px-1">
                  <h2 className="hig-section-header">{tr("分流目标实测明细")}</h2>
                </div>
                <div className="hig-card overflow-auto rounded-2xl">
                  <table className="w-full text-left text-[12px]" aria-label={tr("分流目标实测明细")}>
                    <thead className="border-b border-[var(--ds-separator)] text-[11px] text-[var(--ds-text-secondary)]">
                      <tr>
                        <th className="px-4 py-2.5 font-medium">{tr("探测目标")}</th>
                        <th className="px-4 py-2.5 font-medium">{tr("路径")}</th>
                        <th className="px-4 py-2.5 font-medium">{tr("实测出口 IP")}</th>
                        <th className="px-4 py-2.5 font-medium">{tr("归属地 / 运营商")}</th>
                        <th className="px-4 py-2.5 text-right font-medium">{tr("延迟")}</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--ds-separator)]">
                      {exitReport.split_checks.map((row) => (
                        <tr key={row.id} className="transition-colors hover:bg-[var(--ds-row-hover)]">
                          <td className="px-4 py-2.5">
                            <div className="font-medium">{statusLabel(row.label)}</div>
                            <div className="text-[11px] text-[var(--ds-text-secondary)]">
                              {statusLabel(row.category)}
                              {row.colo ? ` · Colo ${row.colo}` : ""}
                            </div>
                          </td>
                          <td className="px-4 py-2.5">
                            <span
                              className={`rounded-full px-2 py-0.5 text-[10.5px] font-medium ${
                                row.path === "proxy"
                                  ? "bg-[var(--ds-accent)]/14 text-[var(--ds-accent)]"
                                  : "bg-black/6 text-[var(--ds-text-secondary)] dark:bg-white/10"
                              }`}
                            >
                              {row.path === "proxy" ? "Proxy" : "Direct"}
                            </span>
                          </td>
                          <td className="mono px-4 py-2.5">
                            {row.exit_ip ? (
                              <button
                                type="button"
                                onClick={() => jumpToIpIntel(row.exit_ip!)}
                                className="hover:text-[var(--ds-accent)] hover:underline"
                              >
                                {maskIp(row.exit_ip, hideIp)}
                              </button>
                            ) : (
                              <span className="text-[var(--ds-red)]">{row.error ?? tr("失败")}</span>
                            )}
                          </td>
                          <td className="px-4 py-2.5 text-[var(--ds-text-secondary)]">
                            <span className="line-clamp-2" title={row.org ?? undefined}>
                              {[row.country ?? row.country_code, row.org].filter(Boolean).join(" · ") || "-"}
                            </span>
                          </td>
                          <td className="mono px-4 py-2.5 text-right text-[var(--ds-text-secondary)]">
                            {row.latency_ms !== null ? `${row.latency_ms} ms` : "-"}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>
            </>
          )}
        </div>
      )}

      {/* SECTION 2: 24-Site Connectivity Matrix */}
      {section === "matrix" && (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-2 px-0.5">
            <div className="text-[12px] text-[var(--ds-text-secondary)]">
              {tr("按当前网络路径检测常用站点的连通性与响应时间。")}
            </div>
            <button
              type="button"
              disabled={loading.matrix}
              onClick={runMatrix}
              className="inline-flex h-7 items-center gap-1.5 rounded-full bg-[var(--ds-accent)] px-3.5 text-[11.5px] font-medium text-[var(--ds-on-accent)] transition hover:opacity-90 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading.matrix ? "animate-spin" : ""}`} />
              {loading.matrix ? tr("并发探测中...") : matrixReport ? tr("重新测试") : tr("运行 24 站连通矩阵")}
            </button>
          </div>

          {!matrixReport && !loading.matrix && (
            <div className="hig-card rounded-2xl p-10 text-center text-[12px] text-[var(--ds-text-secondary)]">
              {tr("点击右上角按钮，分组评估国内直连、AI 服务、开发平台与国际流媒体的真实连通性与延迟。")}
            </div>
          )}

          {matrixReport && (
            <>
              <div className="hig-card flex flex-wrap items-center justify-between gap-2 rounded-2xl px-4 py-3 text-[12px]">
                <span className="tabular-nums">
                  {tr("总可达：")}<strong className="text-[var(--ds-green)]">{matrixReport.total_reachable}</strong> /{" "}
                  {matrixReport.total_tested}{tr(" · 探测路径：")}
                  <span className="mono font-medium">{matrixReport.via_proxy ? "sing-box Proxy" : "Direct"}</span>
                </span>
                <div className="flex items-center gap-3 text-[11px] text-[var(--ds-text-secondary)]">
                  <span className="flex items-center gap-1"><span className="h-2 w-2 rounded-full bg-[var(--ds-green)]" />{tr("优 ≤180ms")}</span>
                  <span className="flex items-center gap-1"><span className="h-2 w-2 rounded-full bg-[var(--ds-accent)]" />{tr("良 ≤450ms")}</span>
                  <span className="flex items-center gap-1"><span className="h-2 w-2 rounded-full bg-[var(--ds-amber)]" />{tr("慢")}</span>
                  <span className="flex items-center gap-1"><span className="h-2 w-2 rounded-full bg-[var(--ds-red)]" />{tr("超时")}</span>
                </div>
              </div>

              <div className="hig-ai-grid gap-4">
                {matrixReport.groups.map((grp) => (
                  <div key={grp.group} className="hig-card overflow-hidden rounded-2xl">
                    <div className="flex items-center justify-between border-b border-[var(--ds-separator)] px-4 py-3">
                      <span className="text-[13px] font-semibold">{grp.group}</span>
                      <span className="mono text-[11px] text-[var(--ds-text-secondary)]">
                        {grp.reachable}/{grp.total}{tr(" 可达")}
                        {grp.avg_latency_ms !== null ? tr(" · 均值 {0} ms", grp.avg_latency_ms) : ""}
                      </span>
                    </div>
                    <div className="divide-y divide-[var(--ds-separator)]">
                      {grp.items.map((item) => (
                        <div
                          key={item.id}
                          className="flex items-center justify-between gap-2 px-4 py-2 text-[12px]"
                        >
                          <div className="flex min-w-0 items-center gap-2">
                            <span
                              className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                                item.reachable ? "bg-[var(--ds-green)]" : "bg-[var(--ds-red)]"
                              }`}
                            />
                            <span className="truncate font-medium" title={item.name}>{item.name}</span>
                            {item.status_code && (
                              <span className="mono text-[10px] text-[var(--ds-text-secondary)]">
                                {item.status_code}
                              </span>
                            )}
                          </div>
                          {renderLatencyBars(item.tier, item.latency_ms)}
                        </div>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            </>
          )}
        </div>
      )}

      {/* SECTION 3: AI Readiness & Official Service Status (or Dedicated Service Detail Drill-Down) */}
      {section === "ai" && selectedAiService && (
        <Suspense fallback={<div className="hig-card rounded-2xl p-8 text-center text-[12px] text-[var(--ds-text-secondary)]">{tr("正在检查…")}</div>}>
        <AiServiceDetailView
          key={routeKey + "/" + selectedAiService}
          visible={visible}
          serviceId={selectedAiService}
          hideIp={hideIp}
          onToggleHideIp={onToggleHideIp}
          onSelectService={setSelectedAiService}
          onBack={() => setSelectedAiService(null)}
          onJumpToChainHardening={() => {
            setSelectedAiService(null);
            window.setTimeout(() => {
              chainSection.current?.scrollIntoView({ behavior: "smooth", block: "center" });
            }, 80);
          }}
          onJumpToLeaksTab={() => {
            setSelectedAiService(null);
            setSection("leaks");
          }}
          onJumpToIpIntel={(ip) => {
            setSelectedAiService(null);
            jumpToIpIntel(ip);
          }}
          onSnapshotUpdate={onSnapshotUpdate}
          onNotify={onNotify}
        />
        </Suspense>
      )}

      {section === "ai" && !selectedAiService && (
        <div className="space-y-6">
          <EvalControlBar
            variant="full"
            extraBusy={loading.status}
            onRefreshExtra={runStatusBoard}
          />

          {!aiReport && (
            <div className="hig-card flex items-center justify-center gap-2.5 rounded-2xl p-10 text-center text-[12px] text-[var(--ds-text-secondary)]">
              {(evalRunning || autoEvalIntervalMins > 0) && (
                <RefreshCw className="h-4 w-4 animate-spin text-[var(--ds-accent)]" />
              )}
              <span>
                {tr(evalRunning || autoEvalIntervalMins > 0 ? assessment.checking : assessment.manual)}
              </span>
            </div>
          )}

          {aiReport && (
            <>
              {/* 2-Tier Apple Bento Score Card: Full-Width Network Exit Anchor + 2x2 Core AI Matrix (Zero Truncation) */}
              <article className="hig-card overflow-hidden rounded-2xl">
                <div className="flex flex-wrap items-center justify-between gap-4 px-5 py-4">
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="text-[12px] font-semibold text-[var(--ds-text-secondary)]">
                        {tr("出口网络综合评估")}
                      </span>
                      <span
                        className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
                          aiReport.network_score >= 85
                            ? "bg-[var(--ds-green)]/14 text-[var(--ds-green)]"
                            : aiReport.network_score >= 70
                              ? "bg-[var(--ds-accent)]/14 text-[var(--ds-accent)]"
                              : aiReport.network_score >= 50
                                ? "bg-[var(--ds-amber)]/15 text-[var(--ds-amber)]"
                                : "bg-[var(--ds-red)]/14 text-[var(--ds-red)]"
                        }`}
                      >
                        {statusLabel(aiReport.network_label)}
                      </span>
                    </div>
                    <div className="mt-1 flex flex-wrap items-baseline gap-2.5">
                      <span className={`mono text-3xl font-bold tracking-tight ${scoreTone(aiReport.network_score)}`}>
                        {aiReport.network_score}
                      </span>
                      <span className="text-[12px] text-[var(--ds-text-secondary)]">/ 100</span>
                      <span className="mono text-[12px] text-[var(--ds-text-primary)]/90">
                        {aiReport.exit_geo
                          ? `${maskIp(aiReport.exit_geo.ip, hideIp)} · ${aiReport.exit_geo.country_code ?? "-"}${aiReport.cloudflare_colo ? ` · CF ${aiReport.cloudflare_colo}` : ""}`
                          : tr("未探测到公网出口")}
                      </span>
                    </div>
                    <div className="mt-1.5 text-[11.5px] text-[var(--ds-text-secondary)]">
                      {statusLabel(aiReport.network_reasons[0] ?? aiReport.network_label)}
                    </div>
                    {aiReport.network_breakdown && (
                      <div className="mt-2 flex flex-wrap items-center gap-1.5 text-[10.5px]">
                        <span className="mono rounded-md bg-black/5 px-2 py-0.5 text-[var(--ds-text-secondary)] dark:bg-white/8">
                          {tr("IP 纯净")}{" "}
                          <strong className={scoreTone(aiReport.network_breakdown.ip_purity_score)}>
                            {aiReport.network_breakdown.ip_purity_score}
                          </strong>
                        </span>
                        <span className="mono rounded-md bg-black/5 px-2 py-0.5 text-[var(--ds-text-secondary)] dark:bg-white/8">
                          {tr("路由门禁")}{" "}
                          <strong className={scoreTone(aiReport.network_breakdown.gate_waf_score)}>
                            {aiReport.network_breakdown.gate_waf_score}
                          </strong>
                        </span>
                        <span className="mono rounded-md bg-black/5 px-2 py-0.5 text-[var(--ds-text-secondary)] dark:bg-white/8">
                          {tr("链路质量")}{" "}
                          <strong className={scoreTone(aiReport.network_breakdown.link_quality_score)}>
                            {aiReport.network_breakdown.link_quality_score}
                          </strong>
                        </span>
                      </div>
                    )}
                  </div>
                  <div className="w-full max-w-[200px] space-y-1.5">
                    <div className="h-1.5 w-full overflow-hidden rounded-full bg-black/8 dark:bg-white/10">
                      <div
                        className={`h-full rounded-full transition-all duration-300 ${scoreBarTone(aiReport.network_score)}`}
                        style={{ width: `${aiReport.network_score}%` }}
                      />
                    </div>
                    <div className="mono flex justify-between text-[10.5px] text-[var(--ds-text-secondary)]">
                      <span>
                        {aiReport.avg_latency_ms !== null
                          ? `${aiReport.avg_latency_ms} ms${aiReport.jitter_ms != null ? tr(" · 波动 {0} ms", aiReport.jitter_ms) : ""}`
                          : "--"}
                      </span>
                      <span>
                        {aiReport.proxycheck_risk !== null ? `Risk ${aiReport.proxycheck_risk}` : ""}
                      </span>
                    </div>
                  </div>
                </div>

                <div className="h-px bg-[var(--ds-separator)]" />

                <div className="hig-ai-grid gap-px bg-[var(--ds-separator)]">
                  {(
                    [
                      {
                        id: "claude",
                        title: "Claude · Code",
                        score: aiReport.claude_score,
                        svc: aiReport.services.find((x) => x.id === "claude"),
                      },
                      {
                        id: "openai",
                        title: "GPT · Codex",
                        score: aiReport.gpt_score,
                        svc: aiReport.services.find((x) => x.id === "openai"),
                      },
                      {
                        id: "gemini",
                        title: "Google Gemini",
                        score: aiReport.gemini_score,
                        svc: aiReport.services.find((x) => x.id === "gemini"),
                      },
                      {
                        id: "antigravity",
                        title: "Antigravity · AGY",
                        score: aiReport.antigravity_score,
                        svc: aiReport.services.find((x) => x.id === "antigravity"),
                      },
                    ] as const
                  ).map((card) => (
                    <button
                      key={card.id}
                      type="button"
                      onClick={() => setSelectedAiService(card.id)}
                      className="hig-grid-cell group px-4 py-3.5 text-left"
                      title={tr("点击查看 {0} 风险详情与一键修复", card.title)}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="flex items-center gap-1 text-[12.5px] font-semibold tracking-[-0.01em]">
                            <span>{card.title}</span>
                            <ChevronRight className="h-3.5 w-3.5 text-[var(--ds-text-secondary)]/55 transition-transform group-hover:translate-x-0.5 group-hover:text-[var(--ds-accent)]" />
                          </div>
                          <div className="mono mt-0.5 truncate text-[11px] text-[var(--ds-text-secondary)]">
                            {card.svc ? [card.svc.exit_country_code, statusLabel(card.svc.ip_type)].filter(Boolean).join(" · ") || "—" : "—"}
                          </div>
                        </div>
                        <div className="flex shrink-0 items-baseline gap-1">
                          <span className={`mono text-[20px] font-bold ${scoreTone(card.score)}`}>
                            {card.score}
                          </span>
                          <span className="text-[10.5px] text-[var(--ds-text-secondary)]">/100</span>
                        </div>
                      </div>
                      <div className="mt-2 h-[5px] w-full overflow-hidden rounded-full bg-black/8 dark:bg-white/10">
                        <div
                          className={`h-full rounded-full transition-all duration-300 ${scoreBarTone(card.score)}`}
                          style={{ width: `${card.score}%` }}
                        />
                      </div>
                      <div className="mt-1.5 truncate text-[11px] text-[var(--ds-text-secondary)]">
                        {statusLabel(card.svc?.score_reasons[0] ?? card.svc?.score_label ?? tr("实证评估完成"))}
                      </div>
                      {card.svc?.breakdown && (
                        <div className="mono mt-1.5 flex items-center justify-between gap-2 text-[10px] text-[var(--ds-text-secondary)]/90">
                          <span className="flex items-center gap-2">
                            <span>IP {card.svc.breakdown.ip_purity_score}</span>
                            <span className="opacity-40">·</span>
                            <span>{tr("门禁 ")}{card.svc.breakdown.gate_waf_score}</span>
                            <span className="opacity-40">·</span>
                            <span>{tr("链路 ")}{card.svc.breakdown.link_quality_score}</span>
                          </span>
                          <span className="text-[var(--ds-accent)] opacity-85 group-hover:opacity-100">
                            {tr("诊断与修复 ›")}
                          </span>
                        </div>
                      )}
                    </button>
                  ))}
                </div>
              </article>

              {/* Engine v2.0 + v3.0: Scenario Weights, 24h Trends, Smart Guard & Hot-Updatable Policy */}
              <Suspense fallback={null}>
                <EvalEngineV3Panel hideIp={hideIp} onNotify={onNotify} />
              </Suspense>

              <div className="grid grid-cols-1 gap-4 @min-[900px]:grid-cols-3">
                <div className="hig-card rounded-2xl p-4 text-[12px] @min-[900px]:col-span-2">
                  <div className="flex items-center justify-between">
                    <span className="text-[13px] font-semibold">{tr("双出口与 IP 纯净度摘要")}</span>
                    <span className="text-[10.5px] text-[var(--ds-text-secondary)]">
                      {tr("参考评分（非官方风控结论）")}
                    </span>
                  </div>
                  <div className="mt-3 grid grid-cols-1 gap-2.5 @min-[560px]:grid-cols-2">
                    <div className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/75 p-3">
                      <div className="text-[11px] text-[var(--ds-text-secondary)]">{tr("本机直连 (Direct)")}</div>
                      <div className="mono mt-1 text-[13px] font-semibold">
                        {maskIp(aiReport.direct_exit?.ip, hideIp)}
                      </div>
                      <div className="mt-0.5 truncate text-[11px] text-[var(--ds-text-secondary)]">
                        {[aiReport.direct_exit?.country, aiReport.direct_exit?.org].filter(Boolean).join(" · ") || "-"}
                      </div>
                    </div>
                    <div className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/75 p-3">
                      <div className="flex items-center justify-between text-[11px] text-[var(--ds-text-secondary)]">
                        <span>{tr("默认代理出口 (Proxy)")}</span>
                        {aiReport.exit_geo && (
                          <button
                            type="button"
                            onClick={() => jumpToIpIntel(aiReport.exit_geo!.ip)}
                            className="text-[10.5px] font-medium text-[var(--ds-accent)] hover:underline"
                          >
                            {tr("查黑名单 ›")}
                          </button>
                        )}
                      </div>
                      <div className="mono mt-1 text-[13px] font-semibold">
                        {maskIp(aiReport.exit_geo?.ip, hideIp)}
                      </div>
                      <div className="mt-0.5 truncate text-[11px] text-[var(--ds-text-secondary)]">
                        {[aiReport.exit_geo?.country, aiReport.exit_geo?.asn, aiReport.exit_geo?.org]
                          .filter(Boolean)
                          .join(" · ") || "-"}
                      </div>
                    </div>
                  </div>
                  <ul className="mt-3 space-y-1 text-[11.5px] text-[var(--ds-text-secondary)]">
                    {aiReport.network_reasons.map((r, i) => (
                      <li key={i}>• {r}</li>
                    ))}
                  </ul>
                </div>

                <div className="hig-card rounded-2xl p-4 text-[12px]">
                  <div className="text-[13px] font-semibold">{tr("macOS 环境一致性")}</div>
                  <div className="mt-2.5 divide-y divide-[var(--ds-separator)] text-[11.5px]">
                    <div className="flex justify-between py-1.5">
                      <span className="text-[var(--ds-text-secondary)]">{tr("本机时区")}</span>
                      <span className="mono">{aiReport.env_consistency.local_timezone ?? "-"}</span>
                    </div>
                    <div className="flex justify-between py-1.5">
                      <span className="text-[var(--ds-text-secondary)]">{tr("出口时区")}</span>
                      <span className="mono">{aiReport.env_consistency.exit_timezone ?? "-"}</span>
                    </div>
                    <div className="flex justify-between py-1.5">
                      <span className="text-[var(--ds-text-secondary)]">{tr("本机 Locale")}</span>
                      <span className="mono">{aiReport.env_consistency.local_locale ?? "-"}</span>
                    </div>
                    <div className="flex justify-between py-1.5">
                      <span className="text-[var(--ds-text-secondary)]">{tr("响应 / 边缘波动")}</span>
                      <span className="mono">
                        {aiReport.avg_latency_ms !== null
                          ? `${aiReport.avg_latency_ms} ms${aiReport.jitter_ms != null ? tr(" · 波动 {0} ms", aiReport.jitter_ms) : ""}`
                          : "-"}
                      </span>
                    </div>
                    <div className="flex justify-between py-1.5">
                      <span className="text-[var(--ds-text-secondary)]">{tr("风险 / 黑名单")}</span>
                      <span className="mono">
                        {aiReport.proxycheck_risk !== null ? `Risk ${aiReport.proxycheck_risk}` : tr("未查")}
                        {aiReport.dnsbl_total > 0 ? ` · ${aiReport.dnsbl_hits}/${aiReport.dnsbl_total}` : ""}
                      </span>
                    </div>
                    {aiReport.ptr_hostname && (
                      <div className="flex justify-between gap-2 py-1.5">
                        <span className="shrink-0 text-[var(--ds-text-secondary)]">{tr("PTR 反解")}</span>
                        <span className="mono truncate" title={aiReport.ptr_hostname}>
                          {aiReport.ptr_hostname}
                        </span>
                      </div>
                    )}
                  </div>
                  {aiReport.env_consistency.notes.length > 0 && (
                    <div className="mt-2.5 rounded-xl bg-black/5 p-2.5 text-[11px] text-[var(--ds-text-secondary)] dark:bg-white/6">
                      {aiReport.env_consistency.notes.map((n, idx) => (
                        <div key={idx}>• {n}</div>
                      ))}
                    </div>
                  )}
                </div>
              </div>

              {/* 4 Core AI Detailed Endpoint Cards */}
              <section>
                <div className="mb-2 px-1">
                  <h2 className="hig-section-header">{tr("四大核心 AI 端点实测详情")}</h2>
                </div>
                <div className="hig-ai-grid gap-3.5">
                  {aiReport.services.map((svc) => (
                    <div key={svc.id} className="hig-card flex flex-col justify-between rounded-2xl p-4 text-[12px]">
                      <div>
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-[13.5px] font-semibold tracking-[-0.01em]">{svc.name}</span>
                          <div className="flex items-center gap-1.5">
                            <span
                              className={`mono rounded-full px-2 py-0.5 text-[11px] font-semibold ${
                                svc.score >= 85
                                  ? "bg-[var(--ds-green)]/14 text-[var(--ds-green)]"
                                  : svc.score >= 70
                                    ? "bg-[var(--ds-accent)]/14 text-[var(--ds-accent)]"
                                    : svc.score >= 50
                                      ? "bg-[var(--ds-amber)]/15 text-[var(--ds-amber)]"
                                      : "bg-[var(--ds-red)]/14 text-[var(--ds-red)]"
                              }`}
                            >
                              {svc.score}{tr(" 分")}
                            </span>
                            {renderStatusIcon(svc.status)}
                          </div>
                        </div>
                        <div className="mt-2 flex flex-wrap items-center gap-1.5 text-[11px]">
                          <span className="rounded-full bg-black/6 px-2 py-0.5 text-[var(--ds-text-secondary)] dark:bg-white/10">
                            {statusLabel(svc.ip_type)}
                          </span>
                          {svc.cf_challenged ? (
                            <span className="rounded-full bg-[var(--ds-amber)]/15 px-2 py-0.5 text-[10.5px] font-medium text-[var(--ds-amber)]">
                              {tr("CF 挑战拦截")}
                            </span>
                          ) : (
                            <span className="rounded-full bg-[var(--ds-green)]/14 px-2 py-0.5 text-[10.5px] font-medium text-[var(--ds-green)]">
                              {tr("WAF 放行")}
                            </span>
                          )}
                          {svc.risk_source_score !== null && (
                            <span
                              className={`mono rounded-full px-2 py-0.5 text-[10.5px] ${
                                svc.risk_source_score >= 66
                                  ? "bg-[var(--ds-red)]/14 text-[var(--ds-red)]"
                                  : svc.risk_source_score >= 33
                                    ? "bg-[var(--ds-amber)]/15 text-[var(--ds-amber)]"
                                    : "bg-[var(--ds-green)]/14 text-[var(--ds-green)]"
                              }`}
                            >
                              Risk {svc.risk_source_score}
                              {svc.subnet_devices && svc.subnet_devices > 0 ? tr(" · 同段 {0}台", svc.subnet_devices) : ""}
                            </span>
                          )}
                          {svc.dnsbl_total > 0 && (
                            <span
                              className={`mono rounded-full px-2 py-0.5 text-[10.5px] ${
                                svc.dnsbl_hits > 0 || svc.tor_exit
                                  ? "bg-[var(--ds-red)]/14 text-[var(--ds-red)]"
                                  : "bg-black/6 text-[var(--ds-text-secondary)] dark:bg-white/10"
                              }`}
                            >
                              {svc.tor_exit ? tr("Tor 出口") : `DNSBL ${svc.dnsbl_hits}/${svc.dnsbl_total}`}
                            </span>
                          )}
                          {svc.exit_ip && (
                            <button
                              type="button"
                              onClick={() => jumpToIpIntel(svc.exit_ip!)}
                              className="mono text-[var(--ds-accent)] hover:underline"
                              title={tr("点击深度查询该出口 IP 情报与黑名单")}
                            >
                              {maskIp(svc.exit_ip, hideIp)}
                            </button>
                          )}
                          {svc.exit_colo && (
                            <span className="mono text-[10.5px] text-[var(--ds-text-secondary)]">
                              CF {svc.exit_colo}
                            </span>
                          )}
                        </div>
                        {svc.ptr_hostname && (
                          <div className="mono mt-1 truncate text-[10.5px] text-[var(--ds-text-secondary)]" title={svc.ptr_hostname}>
                            PTR: {svc.ptr_hostname}
                          </div>
                        )}
                        <div className="mt-1.5 text-[11px] text-[var(--ds-text-secondary)]">{svc.region_note}</div>
                        {svc.official_status && (
                          <div className="mt-1 text-[11px]">
                            {tr("官方状态：")}
                            <span
                              className={
                                svc.official_indicator === "none"
                                  ? "text-[var(--ds-green)]"
                                  : "text-[var(--ds-amber)]"
                              }
                            >
                              {svc.official_status}
                            </span>
                          </div>
                        )}
                        <div className="mt-3 divide-y divide-[var(--ds-separator)] overflow-hidden rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/75">
                          {svc.endpoints.map((ep) => (
                            <div
                              key={ep.host}
                              className="flex items-center justify-between gap-2 px-3 py-1.5 text-[11px]"
                            >
                              <div className="flex min-w-0 items-center gap-1.5">
                                <span className="truncate font-medium">{ep.name}</span>
                                {ep.cf_mitigated && (
                                  <span className="shrink-0 rounded-full bg-[var(--ds-amber)]/15 px-1.5 py-0.5 text-[9.5px] text-[var(--ds-amber)]">
                                    {ep.cf_mitigated}
                                  </span>
                                )}
                                {ep.geo_blocked && (
                                  <span className="shrink-0 rounded-full bg-[var(--ds-red)]/14 px-1.5 py-0.5 text-[9.5px] text-[var(--ds-red)]">
                                    {tr("地区拦截")}
                                  </span>
                                )}
                              </div>
                              <span
                                className={`mono shrink-0 ${
                                  ep.geo_blocked
                                    ? "text-[var(--ds-red)]"
                                    : ep.cf_mitigated
                                      ? "text-[var(--ds-amber)]"
                                      : ep.reachable
                                        ? "text-[var(--ds-green)]"
                                        : "text-[var(--ds-red)]"
                                }`}
                              >
                                {ep.reachable
                                  ? `${ep.latency_ms} ms${ep.status_code ? ` (${ep.status_code})` : ""}`
                                  : ep.error ?? tr("失败")}
                              </span>
                            </div>
                          ))}
                        </div>
                      </div>
                      {svc.score_reasons.length > 0 && (
                        <div className="mt-2.5 space-y-0.5 border-t border-[var(--ds-separator)] pt-2 text-[10.5px] text-[var(--ds-text-secondary)]">
                          {svc.score_reasons.map((r, i) => (
                            <div key={i}>• {r}</div>
                          ))}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </section>

              {/* 5-Layer Empirical Evidence Ledger */}
              {aiReport.evidence_items && aiReport.evidence_items.length > 0 && (
                <section>
                  <div className="mb-2 flex items-center justify-between px-1">
                    <h2 className="hig-section-header">{tr("真实实证证据台账")}</h2>
                    <span className="text-[11px] text-[var(--ds-text-secondary)]">
                      {tr("全部来自实时探测与第三方情报库，绝无虚构加分")}
                    </span>
                  </div>
                  <div className="hig-card overflow-hidden rounded-2xl">
                    <div className="hig-ai-grid gap-px bg-[var(--ds-separator)]">
                      {aiReport.evidence_items.map((ev, idx) => (
                        <div
                          key={`${ev.source}-${ev.label}-${idx}`}
                          className="hig-grid-cell flex items-start gap-2.5 px-4 py-2.5 text-[12px]"
                        >
                          <span className="mt-0.5 shrink-0">{renderStatusIcon(ev.status)}</span>
                          <div className="min-w-0">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="font-medium">{ev.label}</span>
                              <span className="rounded-full bg-black/6 px-1.5 py-0.5 text-[9.5px] text-[var(--ds-text-secondary)] dark:bg-white/10">
                                {ev.source}
                              </span>
                            </div>
                            <div className="mono mt-0.5 break-all text-[11px] text-[var(--ds-text-secondary)]">
                              {maskEmbeddedIps(ev.value, hideIp)}
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                </section>
              )}

              {/* Actionable Network Hardening & Residential Chain-Proxy Panel */}
              <section>
                <div className="mb-2 flex items-center justify-between px-1">
                  <h2 className="hig-section-header">{tr("网络加固与链式住宅落地")}</h2>
                  <span className="text-[11px] text-[var(--ds-text-secondary)]">
                    {tr("直接编译进 sing-box 1.14 并自动热重载")}
                  </span>
                </div>

                <div className="hig-card overflow-hidden rounded-2xl text-[12px]">
                  {aiReport.action_hints && aiReport.action_hints.length > 0 && (
                    <div className="border-b border-[var(--ds-amber)]/25 bg-[var(--ds-amber)]/10 px-4 py-3 text-[11.5px]">
                      <div className="mb-1 flex items-center gap-1.5 font-medium text-[var(--ds-amber)]">
                        <Wrench className="h-3.5 w-3.5" />
                        {tr("针对当前检测结果的优化建议")}
                      </div>
                      {aiReport.action_hints.map((hint, idx) => (
                        <div key={idx} className="text-[var(--ds-text-primary)]/90">
                          • {hint}
                        </div>
                      ))}
                    </div>
                  )}

                  {/* Grouped Settings Rows for Hardening */}
                  <div className="flex items-center justify-between gap-4 px-4 py-3.5">
                    <div className="flex min-w-0 items-center gap-3">
                      <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-[8px] bg-[var(--ds-green)]/14 text-[var(--ds-green)]">
                        <ShieldCheck className="h-4 w-4" />
                      </div>
                      <div className="min-w-0">
                        <div className="text-[13px] font-medium">{tr("托管 DNS 防泄漏 + 关闭 IPv6 侧漏")}</div>
                        <div className="mt-0.5 text-[11.5px] text-[var(--ds-text-secondary)]">
                          {tr("强制海外域名走代理 DoH 解析，消除国内 DNS 与 IPv6 泄露")}
                        </div>
                      </div>
                    </div>
                    <button
                      type="button"
                      disabled={hardeningBusy}
                      onClick={() =>
                        applyHardeningAction(
                          { enableDnsOverride: true, disableIpv6: true },
                          tr("已开启托管 DNS 防泄漏并关闭 IPv6，内核已热重载"),
                        )
                      }
                      className={`shrink-0 rounded-full px-3.5 py-1 text-[11.5px] font-medium disabled:opacity-50 ${
                        settings?.dns_override.enabled && !settings?.enable_ipv6
                          ? "bg-[var(--ds-green)]/14 text-[var(--ds-green)]"
                          : "bg-[var(--ds-accent)] text-[var(--ds-on-accent)]"
                      }`}
                    >
                      {settings?.dns_override.enabled && !settings?.enable_ipv6 ? tr("已加固") : tr("一键开启")}
                    </button>
                  </div>

                  <div className="ml-[56px] h-px bg-[var(--ds-separator)]" />

                  <div className="flex items-center justify-between gap-4 px-4 py-3.5">
                    <div className="flex min-w-0 items-center gap-3">
                      <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-[8px] bg-[var(--ds-accent)]/14 text-[var(--ds-accent)]">
                        <Zap className="h-4 w-4" />
                      </div>
                      <div className="min-w-0">
                        <div className="text-[13px] font-medium">{tr("阻断 UDP/443 QUIC + TCP Fast Open")}</div>
                        <div className="mt-0.5 text-[11.5px] text-[var(--ds-text-secondary)]">
                          {tr("强制回落稳定 HTTP/2 over TCP，修复浏览器 QUIC 丢包断流")}
                        </div>
                      </div>
                    </div>
                    <button
                      type="button"
                      disabled={hardeningBusy}
                      onClick={() =>
                        applyHardeningAction(
                          { enableBlockQuic: true, enableTcpFastOpen: true },
                          tr("已开启 UDP/443 QUIC 阻断与 TCP Fast Open，内核已热重载"),
                        )
                      }
                      className={`shrink-0 rounded-full px-3.5 py-1 text-[11.5px] font-medium disabled:opacity-50 ${
                        settings?.block_quic && settings?.tcp_fast_open
                          ? "bg-[var(--ds-green)]/14 text-[var(--ds-green)]"
                          : "bg-[var(--ds-accent)] text-[var(--ds-on-accent)]"
                      }`}
                    >
                      {settings?.block_quic && settings?.tcp_fast_open ? tr("已开启") : tr("一键开启")}
                    </button>
                  </div>

                  <div className="h-px bg-[var(--ds-separator)]" />

                  {/* Visual Residential Chain-Proxy Builder */}
                  <div ref={chainSection} className="p-4">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2 text-[13px] font-medium">
                        <span className="flex h-6 w-6 items-center justify-center rounded-[7px] bg-[var(--ds-indigo)]/14 text-[var(--ds-indigo)]">
                          <Link2 className="h-3.5 w-3.5" />
                        </span>
                        {tr("链式住宅落地 (Outbound Detour)")}
                      </div>
                      <span className="text-[11px] text-[var(--ds-text-secondary)]">
                        {tr("流量先经中转节点，再从落地节点访问网站。")}
                      </span>
                    </div>

                    {choices.exits.length >= 2 ? (
                      <div className="mt-3 flex flex-wrap items-center gap-2">
                        <label className="flex min-w-0 flex-[1_1_170px] items-center gap-1.5 text-[11.5px]">
                          <span className="shrink-0 text-[var(--ds-text-secondary)]">{tr("中转节点")}</span>
                          <select value={transitTag} onChange={e => {
                            setTransitTag(e.target.value);
                            if (reachable(choices.forward, e.target.value).has(landingTag)) setLandingTag("");
                          }} className="hig-select flex-1 truncate">
                            <option value="">{tr("选择中转节点")}</option>
                            {choices.relays.filter(n => !isGroup(n)).map(n => (
                              <option key={n.tag} value={n.tag}>{n.tag}</option>
                            ))}
                          </select>
                        </label>
                        <ArrowRight className="h-3.5 w-3.5 text-[var(--ds-text-secondary)]" />
                        <label className="flex min-w-0 flex-[1_1_170px] items-center gap-1.5 text-[11.5px]">
                          <span className="shrink-0 text-[var(--ds-text-secondary)]">{tr("落地节点")}</span>
                          <select value={landingTag} onChange={e => setLandingTag(e.target.value)}
                            className="hig-select flex-1 truncate">
                            <option value="">{tr("选择落地节点")}</option>
                            {choices.exits.map(n => (
                              <option key={n.tag} value={n.tag} disabled={blockedExits.has(n.tag)}>{n.tag}</option>
                            ))}
                          </select>
                        </label>
                        <label className="flex cursor-pointer items-center gap-1.5 text-[11.5px] text-[var(--ds-text-secondary)]">
                          <input
                            type="checkbox"
                            checked={autoSelectLanding}
                            onChange={(e) => setAutoSelectLanding(e.target.checked)}
                          />
                          {tr("自动切组并复测")}
                        </label>
                        <button
                          type="button"
                          disabled={hardeningBusy || !landingTag || !transitTag || blockedExits.has(landingTag)}
                          onClick={() =>
                            applyHardeningAction(
                              {
                                chainRule: {
                                  id: `chain-${landingTag}`,
                                  enabled: true,
                                  landing_tag: landingTag,
                                  transit_tag: transitTag,
                                },
                                autoSelectChainLanding: autoSelectLanding,
                              },
                              autoSelectLanding
                                ? tr("已应用链式代理 {0} → {1}，请检查策略组的实际选择。", transitTag, landingTag)
                                : tr("已绑定链式落地：{0} 经由 {1} 拨号并热重载内核", landingTag, transitTag),
                            )
                          }
                          className="rounded-full bg-[var(--ds-accent)] px-3.5 py-1 text-[11.5px] font-medium text-[var(--ds-on-accent)] disabled:opacity-45"
                        >
                          {tr("绑定并热重载")}
                        </button>
                      </div>
                    ) : (
                      <div className="mt-2 text-[11.5px] text-[var(--ds-text-secondary)]">
                        {tr("当前配置至少需要 2 个独立代理节点才可配置链式落地。")}
                      </div>
                    )}

                    {settings && settings.chain_proxies && settings.chain_proxies.length > 0 && (
                      <div className="mt-3 divide-y divide-[var(--ds-separator)] overflow-hidden rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/75">
                        {settings.chain_proxies.map((rule) => (
                          <div
                            key={rule.id}
                            className="flex items-center justify-between px-3 py-2 text-[11.5px]"
                          >
                            <span className="mono">
                              <strong>{rule.transit_tag}</strong> → <strong>{rule.landing_tag}</strong>
                            </span>
                            <button
                              type="button"
                              disabled={hardeningBusy}
                              onClick={() => removeChainRule(rule.id)}
                              className="rounded-md p-1 text-[var(--ds-text-secondary)] hover:bg-[var(--ds-red)]/12 hover:text-[var(--ds-red)]"
                              title={tr("移除该链式落地规则")}
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              </section>
            </>
          )}

          {statusBoard && (
            <section>
              <div className="mb-2 flex items-center justify-between px-1">
                <h2 className="hig-section-header">{tr("主流 AI 与开发服务官方状态 (Statuspage)")}</h2>
                <span className="text-[11px] text-[var(--ds-text-secondary)]">
                  {statusBoard.degraded_count === 0
                    ? tr("全部监测服务运行正常")
                    : tr("{0} 项服务存在异常或降级", statusBoard.degraded_count)}
                </span>
              </div>
              <div className="hig-card overflow-hidden rounded-2xl">
                <div className="hig-ai-grid gap-px bg-[var(--ds-separator)]">
                  {statusBoard.services.map((svc) => {
                    const ok = svc.indicator === "none";
                    const warn = svc.indicator === "minor" || svc.indicator === "unknown";
                    return (
                      <div key={svc.id} className="hig-grid-cell p-3.5 text-[12px]">
                        <div className="flex items-center justify-between">
                          <div className="flex items-center gap-2">
                            <span
                              className={`h-2 w-2 rounded-full ${
                                ok
                                  ? "bg-[var(--ds-green)]"
                                  : warn
                                    ? "bg-[var(--ds-amber)]"
                                    : "bg-[var(--ds-red)]"
                              }`}
                            />
                            <span className="font-semibold">{svc.name}</span>
                            <span className="rounded-full bg-black/6 px-1.5 py-0.5 text-[10px] text-[var(--ds-text-secondary)] dark:bg-white/10">
                              {statusLabel(svc.category)}
                            </span>
                          </div>
                          <span className="mono text-[11px] text-[var(--ds-text-secondary)]">
                            {svc.latency_ms !== null ? `${svc.latency_ms} ms` : "-"}
                          </span>
                        </div>
                        <div className="mt-1 text-[11.5px] text-[var(--ds-text-secondary)]">
                          {svc.description}
                        </div>
                        {svc.active_incidents.length > 0 && (
                          <div className="mt-2 space-y-1 border-t border-[var(--ds-separator)] pt-2 text-[11px] text-[var(--ds-amber)]">
                            {svc.active_incidents.map((inc, idx) => (
                              <div key={idx}>
                                [{inc.status}] {inc.name}
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            </section>
          )}
        </div>
      )}

      {/* SECTION 4: Cloudflare Edge & Bandwidth Speedtest */}
      {section === "cloudflare" && (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-2 px-0.5">
            <div className="text-[12px] text-[var(--ds-text-secondary)]">
              {tr("检测 Cloudflare 命中机房、TLS/HTTP/PQ 密钥交换、路由一致性及真实上下行带宽")}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={loading.cf}
                onClick={runCf}
                className="hig-bezel inline-flex h-7 items-center gap-1.5 rounded-lg px-2.5 text-[11.5px] font-medium disabled:opacity-50"
              >
                <RefreshCw className={`h-3.5 w-3.5 text-[var(--ds-accent)] ${loading.cf ? "animate-spin" : ""}`} />
                {loading.cf ? tr("检测边缘...") : tr("边缘检测")}
              </button>
              <select
                aria-label={tr("测速流量档位")}
                value={speedPresetMb}
                onChange={(e) => setSpeedPresetMb(Number(e.target.value))}
                className="hig-bezel h-7 rounded-lg px-2 text-[11.5px]"
              >
                <option value={5}>{tr("轻量 (5MB)")}</option>
                <option value={10}>{tr("标准 (10MB)")}</option>
                <option value={25}>{tr("深度 (25MB)")}</option>
              </select>
              <button
                type="button"
                disabled={loading.speed}
                onClick={runSpeed}
                className="inline-flex h-7 items-center gap-1.5 rounded-full bg-[var(--ds-accent)] px-3.5 text-[11.5px] font-medium text-[var(--ds-on-accent)] transition hover:opacity-90 disabled:opacity-50"
              >
                <Gauge className="h-3.5 w-3.5" />
                {loading.speed ? tr("测速中...") : tr("开始带宽测速")}
              </button>
            </div>
          </div>

          {speedResult && (
            <div className="hig-card overflow-hidden rounded-2xl">
              <div className="grid grid-cols-2 gap-px bg-[var(--ds-separator)] @min-[760px]:grid-cols-4">
                <div className="hig-grid-cell p-4">
                  <div className="text-[11px] font-medium text-[var(--ds-text-secondary)]">{tr("下行吞吐")}</div>
                  <div className="mono mt-1.5 text-xl font-bold text-[var(--ds-green)]">
                    {speedResult.download_mbps.toFixed(1)}{" "}
                    <span className="text-[11px] font-normal text-[var(--ds-text-secondary)]">Mbps</span>
                  </div>
                  <div className="mt-0.5 text-[10.5px] text-[var(--ds-text-secondary)]">
                    {tr("已下载 ")}{formatBytes(speedResult.downloaded_bytes)}
                  </div>
                </div>
                <div className="hig-grid-cell p-4">
                  <div className="text-[11px] font-medium text-[var(--ds-text-secondary)]">{tr("上行吞吐")}</div>
                  <div className="mono mt-1.5 text-xl font-bold text-[var(--ds-accent)]">
                    {speedResult.upload_mbps.toFixed(1)}{" "}
                    <span className="text-[11px] font-normal text-[var(--ds-text-secondary)]">Mbps</span>
                  </div>
                  <div className="mt-0.5 text-[10.5px] text-[var(--ds-text-secondary)]">
                    {tr("已上传 ")}{formatBytes(speedResult.uploaded_bytes)}
                  </div>
                </div>
                <div className="hig-grid-cell p-4">
                  <div className="text-[11px] font-medium text-[var(--ds-text-secondary)]">{tr("边缘 RTT / 抖动")}</div>
                  <div className="mono mt-1.5 text-xl font-bold">
                    {speedResult.rtt_ms}{" "}
                    <span className="text-[11px] font-normal text-[var(--ds-text-secondary)]">ms</span>
                  </div>
                  <div className="mono mt-0.5 text-[10.5px] text-[var(--ds-text-secondary)]">
                    Jitter {speedResult.jitter_ms} ms
                  </div>
                </div>
                <div className="hig-grid-cell p-4">
                  <div className="text-[11px] font-medium text-[var(--ds-text-secondary)]">{tr("命中机房")}</div>
                  <div className="mono mt-1.5 text-xl font-bold">{speedResult.colo ?? "-"}</div>
                  <div className="mt-0.5 truncate text-[10.5px] text-[var(--ds-text-secondary)]">
                    {speedResult.colo_location ?? (speedResult.via_proxy ? "Proxy" : "Direct")}
                  </div>
                </div>
              </div>
            </div>
          )}

          {cfReport && (
            <>
              <div className="hig-card rounded-2xl p-4 text-[12px]">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    {cfReport.routing_consistent ? (
                      <CheckCircle2 className="h-4 w-4 text-[var(--ds-green)]" />
                    ) : (
                      <AlertTriangle className="h-4 w-4 text-[var(--ds-amber)]" />
                    )}
                    <span className="font-medium">{cfReport.consistency_note}</span>
                  </div>
                  <span className="mono rounded-full bg-black/6 px-2 py-0.5 text-[10.5px] text-[var(--ds-text-secondary)] dark:bg-white/10">
                    WARP: {cfReport.warp_status ?? "off"}
                  </span>
                </div>
                {cfReport.protocol_summary && (
                  <div className="mono mt-2 text-[11.5px] text-[var(--ds-accent)]">
                    {tr("协议特征：")}{cfReport.protocol_summary}
                  </div>
                )}
              </div>

              <div className="hig-card overflow-auto rounded-2xl">
                <table className="w-full text-left text-[12px]">
                  <thead className="border-b border-[var(--ds-separator)] text-[11px] text-[var(--ds-text-secondary)]">
                    <tr>
                      <th className="px-4 py-2.5 font-medium">{tr("站点 / 档位")}</th>
                      <th className="px-4 py-2.5 font-medium">{tr("命中机房 (Colo)")}</th>
                      <th className="px-4 py-2.5 font-medium">{tr("出口 IP")}</th>
                      <th className="px-4 py-2.5 font-medium">{tr("协议 / TLS")}</th>
                      <th className="px-4 py-2.5 text-right font-medium">{tr("延迟")}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--ds-separator)]">
                    {cfReport.tiers.map((t) => (
                      <tr key={t.host} className="transition-colors hover:bg-[var(--ds-row-hover)]">
                        <td className="px-4 py-2.5">
                          <div className="font-medium">{t.label}</div>
                          <div className="mono text-[10.5px] text-[var(--ds-text-secondary)]">{t.tier}</div>
                        </td>
                        <td className="px-4 py-2.5">
                          <span className="mono font-medium">{t.colo ?? "-"}</span>
                          {t.colo_location && (
                            <span className="ml-1.5 text-[11px] text-[var(--ds-text-secondary)]">
                              {t.colo_location}
                            </span>
                          )}
                        </td>
                        <td className="mono px-4 py-2.5">
                          {t.ip ? maskIp(t.ip, hideIp) : <span className="text-[var(--ds-red)]">{t.error ?? tr("失败")}</span>}
                        </td>
                        <td className="mono px-4 py-2.5 text-[11px] text-[var(--ds-text-secondary)]">
                          {[t.http_version, t.tls_version, t.kex].filter(Boolean).join(" · ") || "-"}
                        </td>
                        <td className="mono px-4 py-2.5 text-right text-[var(--ds-text-secondary)]">
                          {t.latency_ms !== null ? `${t.latency_ms} ms` : "-"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}

          {!cfReport && !speedResult && !loading.cf && !loading.speed && (
            <div className="hig-card rounded-2xl p-10 text-center text-[12px] text-[var(--ds-text-secondary)]">
              {tr("点击「边缘检测」查看 Cloudflare 机房与协议详情，或点击「开始带宽测速」实测当前节点吞吐。")}
            </div>
          )}
        </div>
      )}

      {/* SECTION 5: Active DNS Leak & UDP/STUN Leak Probe */}
      {section === "leaks" && (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-2 px-0.5">
            <div className="text-[12px] text-[var(--ds-text-secondary)]">
              {tr("检查 DNS 解析器出口和 UDP 地址映射。")}
            </div>
            <button
              type="button"
              disabled={loading.leaks}
              onClick={runLeaks}
              className="inline-flex h-7 items-center gap-1.5 rounded-full bg-[var(--ds-accent)] px-3.5 text-[11.5px] font-medium text-[var(--ds-on-accent)] transition hover:opacity-90 disabled:opacity-50"
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              {loading.leaks ? tr("主动探测中...") : leakReport ? tr("重新检测泄露") : tr("开始 DNS / UDP 泄露检测")}
            </button>
          </div>

          {!leakReport && !loading.leaks && (
            <div className="hig-card rounded-2xl p-10 text-center text-[12px] text-[var(--ds-text-secondary)]">
              {tr("点击右上角按钮，通过随机泛解析域名与 RFC 5389 STUN 探测实际 DNS 出口及节点 SOCKS5 UDP 转发能力。")}
            </div>
          )}

          {leakReport && (
            <div className="hig-ai-grid gap-4">
              {/* DNS Card */}
              <div className="hig-card space-y-3 rounded-2xl p-4 text-[12px]">
                <div className="flex items-center justify-between">
                  <span className="text-[13.5px] font-semibold">{tr("DNS 泄露检测")}</span>
                  {renderStatusIcon(leakReport.dns_verdict)}
                </div>
                <div className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/75 p-3 text-[12px]">
                  {leakReport.dns_summary}
                </div>
                <div className="space-y-1.5">
                  <div className="text-[11px] font-medium text-[var(--ds-text-secondary)]">
                    {tr("实测递归解析器")}
                  </div>
                  {leakReport.dns_observations.length === 0 ? (
                    <div className="text-[11px] text-[var(--ds-text-secondary)]">{tr("无观测数据")}</div>
                  ) : (
                    <div className="divide-y divide-[var(--ds-separator)] overflow-hidden rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/75">
                      {leakReport.dns_observations.map((obs, idx) => (
                        <div key={idx} className="flex items-center justify-between px-3 py-2">
                          <div>
                            <span className="mono font-medium">{maskIp(obs.resolver_ip, hideIp)}</span>
                            <div className="text-[11px] text-[var(--ds-text-secondary)]">
                              {obs.geo ?? tr("未知归属")}
                            </div>
                          </div>
                          <span className="rounded-full bg-black/6 px-2 py-0.5 text-[10.5px] dark:bg-white/10">
                            {obs.path === "proxy" ? "Proxy" : "Direct"}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
                {leakReport.system_dns_servers.length > 0 && (
                  <div className="mono border-t border-[var(--ds-separator)] pt-2.5 text-[11px] text-[var(--ds-text-secondary)]">
                    {tr("系统 DNS：")}{leakReport.system_dns_servers.map(ip => maskIp(ip, hideIp)).join(", ")}
                  </div>
                )}
              </div>

              {/* UDP / STUN Card */}
              <div className="hig-card space-y-3 rounded-2xl p-4 text-[12px]">
                <div className="flex items-center justify-between">
                  <span className="text-[13.5px] font-semibold">{tr("UDP / STUN (WebRTC) 检测")}</span>
                  {renderStatusIcon(leakReport.udp_verdict)}
                </div>
                <div className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/75 p-3 text-[12px]">
                  {leakReport.udp_summary}
                </div>
                <div className="space-y-1.5">
                  <div className="text-[11px] font-medium text-[var(--ds-text-secondary)]">
                    {tr("STUN 映射结果")}
                  </div>
                  <div className="divide-y divide-[var(--ds-separator)] overflow-hidden rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/75">
                    {leakReport.stun_observations.map((st, idx) => (
                      <div key={idx} className="flex items-center justify-between px-3 py-2">
                        <div>
                          <div className="font-medium">
                            {st.path === "proxy_socks5_udp" ? tr("代理 SOCKS5 UDP") : tr("本机直连 UDP")}
                          </div>
                          <div className="mono text-[11px] text-[var(--ds-text-secondary)]">
                            {st.ok
                              ? `${maskIp(st.mapped_ip, hideIp)}:${st.mapped_port ?? ""}`
                              : st.error ?? tr("失败")}
                          </div>
                        </div>
                        <span className="mono text-[11px] text-[var(--ds-text-secondary)]">
                          {st.latency_ms !== null ? `${st.latency_ms} ms` : "-"}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
                <div className="mono border-t border-[var(--ds-separator)] pt-2.5 text-[11px] text-[var(--ds-text-secondary)]">
                  {tr("代理 HTTP：")}{maskIp(leakReport.proxy_exit_ip, hideIp)}{tr(" · 直连：")}
                  {maskIp(leakReport.direct_exit_ip, hideIp)}
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* SECTION 6: IP Intelligence, 12-Source DNSBL & RDAP/WHOIS */}
      {section === "intel" && (
        <div className="space-y-5">
          <div className="hig-card space-y-2.5 rounded-2xl p-3">
            <div className="flex flex-wrap items-center gap-2">
              <Search className="ml-1.5 h-4 w-4 shrink-0 text-[var(--ds-accent)]" />
              <input
                value={intelQuery}
                onChange={(e) => setIntelQuery(e.target.value)}
                onKeyDown={(e) => {
                  if (e.nativeEvent.isComposing || e.keyCode === 229) return;
                  if (e.key === "Enter") {
                    if (intelMode === "rdap") runRdap();
                    else runIpIntel();
                  }
                }}
                aria-label={tr("查询 IP、域名或 ASN")}
                placeholder={tr("IP、域名或 ASN，留空查当前出口")}
                className="min-w-0 flex-1 bg-transparent py-1 text-[12.5px] focus:outline-none"
              />
              <button
                type="button"
                disabled={loading.rdap}
                onClick={() => runRdap()}
                className="hig-bezel h-7 rounded-lg px-3 text-[11.5px] font-medium disabled:opacity-50"
              >
                {loading.rdap ? tr("查询 RDAP...") : "RDAP / WHOIS"}
              </button>
              <button
                type="button"
                disabled={loading.intel}
                onClick={() => runIpIntel()}
                className="inline-flex h-7 items-center gap-1.5 rounded-full bg-[var(--ds-accent)] px-3.5 text-[11.5px] font-medium text-[var(--ds-on-accent)] transition hover:opacity-90 disabled:opacity-50"
              >
                {loading.intel ? tr("查询中...") : tr("IP 情报 + DNSBL")}
              </button>
            </div>
            <div className="flex flex-wrap items-center gap-1.5 border-t border-[var(--ds-separator)] px-1 pt-2 text-[11px] text-[var(--ds-text-secondary)]">
              <span>{tr("快速示例：")}</span>
              {["1.1.1.1", "8.8.8.8", "claude.ai", "AS15169"].map((chip) => (
                <button
                  key={chip}
                  type="button"
                  onClick={() => {
                    setIntelQuery(chip);
                    if (chip.startsWith("AS") || chip === "claude.ai") runRdap(chip);
                    else runIpIntel(chip);
                  }}
                  className="hig-bezel mono rounded-full px-2.5 py-0.5 text-[10.5px] hover:text-[var(--ds-accent)]"
                >
                  {chip}
                </button>
              ))}
            </div>
          </div>

          {intelMode === "ip" && intelReport && (
            <div className="space-y-5">
              <div className="grid grid-cols-1 gap-4 @min-[900px]:grid-cols-3">
                <div className="hig-card rounded-2xl p-4 @min-[900px]:col-span-2">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="mono text-[17px] font-bold tracking-tight">
                          {maskIp(intelReport.resolved_ip, hideIp)}
                        </span>
                        <button
                          type="button"
                          onClick={() => copyText(intelReport.resolved_ip, "IP")}
                          className="rounded-md p-1 text-[var(--ds-text-secondary)] hover:bg-[var(--ds-control-bg)] hover:text-[var(--ds-accent)]"
                          title={tr("复制 IP")}
                        >
                          <Copy className="h-3.5 w-3.5" />
                        </button>
                        {intelReport.is_bogon && (
                          <span className="rounded-full bg-[var(--ds-amber)]/15 px-2 py-0.5 text-[10px] font-medium text-[var(--ds-amber)]">
                            {tr("Bogon / 保留地址")}
                          </span>
                        )}
                      </div>
                      <div className="mt-1 text-[12px] text-[var(--ds-text-secondary)]">
                        {[
                          intelReport.geo?.country,
                          intelReport.geo?.region,
                          intelReport.geo?.city,
                        ]
                          .filter(Boolean)
                          .join(" · ") || tr("未知地理位置")}
                      </div>
                    </div>
                    <div className="text-right">
                      <div
                        className={`mono text-2xl font-bold ${
                          intelReport.trust_score >= 80
                            ? "text-[var(--ds-green)]"
                            : intelReport.trust_score >= 60
                              ? "text-[var(--ds-accent)]"
                              : "text-[var(--ds-red)]"
                        }`}
                      >
                        {intelReport.trust_score}
                      </div>
                      <div className="text-[11px] text-[var(--ds-text-secondary)]">
                        {intelReport.trust_label}
                      </div>
                    </div>
                  </div>

                  <div className="mt-3.5 grid grid-cols-2 gap-2 text-[11.5px]">
                    <div className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/75 p-2.5">
                      <div className="text-[10.5px] text-[var(--ds-text-secondary)]">{tr("ASN / 组织")}</div>
                      <div className="mono mt-0.5 truncate font-medium">
                        {intelReport.geo?.asn ?? "-"} · {intelReport.geo?.org ?? "-"}
                      </div>
                    </div>
                    <div className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/75 p-2.5">
                      <div className="text-[10.5px] text-[var(--ds-text-secondary)]">{tr("反向 DNS (PTR)")}</div>
                      <div className="mono mt-0.5 truncate font-medium">
                        {intelReport.ptr ?? tr("无 PTR 记录")}
                      </div>
                    </div>
                    <div className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/75 p-2.5">
                      <div className="text-[10.5px] text-[var(--ds-text-secondary)]">{tr("RDAP 网段 / RIR")}</div>
                      <div className="mono mt-0.5 truncate font-medium">
                        {intelReport.rdap_cidr ?? "-"} {intelReport.rdap_rir ? `(${intelReport.rdap_rir})` : ""}
                      </div>
                    </div>
                    <div className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/75 p-2.5">
                      <div className="text-[10.5px] text-[var(--ds-text-secondary)]">{tr("属性与滥用联系")}</div>
                      <div className="mono mt-0.5 truncate font-medium">
                        {intelReport.geo?.is_hosting ? tr("机房/云 IP") : tr("非机房")}
                        {intelReport.rdap_abuse_email ? ` · ${intelReport.rdap_abuse_email}` : ""}
                      </div>
                    </div>
                  </div>
                </div>

                <div className="hig-card space-y-2.5 rounded-2xl p-4 text-[12px]">
                  <div className="text-[13px] font-semibold">{tr("外部情报交叉验证")}</div>
                  <div className="text-[11px] text-[var(--ds-text-secondary)]">
                    {tr("需要商业风控库或端口历史时，可跳转外部平台交叉复核：")}
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {[
                      ["AbuseIPDB", `https://www.abuseipdb.com/check/${intelReport.resolved_ip}`],
                      ["BGP.tools", `https://bgp.tools/prefix/${intelReport.resolved_ip}`],
                      ["Shodan", `https://www.shodan.io/host/${intelReport.resolved_ip}`],
                      ["IPinfo", `https://ipinfo.io/${intelReport.resolved_ip}`],
                      ["Scamalytics", `https://scamalytics.com/ip/${intelReport.resolved_ip}`],
                      ["ip.net.coffee", `https://ip.net.coffee/ip/${intelReport.resolved_ip}`],
                    ].map(([label, href]) => (
                      <a
                        key={label}
                        href={href}
                        target="_blank"
                        rel="noreferrer"
                        className="hig-bezel rounded-full px-2.5 py-1 text-[11px] hover:text-[var(--ds-accent)]"
                      >
                        {label} ↗
                      </a>
                    ))}
                  </div>
                </div>
              </div>

              {/* 12-Source DNSBL */}
              {intelReport.dnsbl.length > 0 && (
                <section>
                  <div className="mb-2 flex flex-wrap items-center justify-between gap-2 px-1">
                    <h2 className="hig-section-header tabular-nums">
                      {tr("DNSBL 实时黑名单（命中")}{" "}
                      <span
                        className={
                          intelReport.dnsbl_listed_count > 0
                            ? "text-[var(--ds-red)]"
                            : intelReport.dnsbl_total_count < intelReport.dnsbl.length
                              ? "text-[var(--ds-amber)]"
                              : "text-[var(--ds-green)]"
                        }
                      >
                        {intelReport.dnsbl_listed_count}
                      </span>{" "}
                      / {intelReport.dnsbl_total_count}）
                      {intelReport.dnsbl_total_count < intelReport.dnsbl.length && <>{" · "}{tr("检查未完成")}</>}
                    </h2>
                    <div className="inline-flex rounded-lg bg-black/6 p-0.5 text-[11px] dark:bg-white/8">
                      {(["all", "垃圾邮件", "声誉", "僵尸网络", "代理/Tor"] as const).map((cat) => (
                        <button
                          key={cat}
                          type="button"
                          onClick={() => setDnsblFilter(cat)}
                          className={`rounded-md px-2 py-0.5 font-medium transition ${
                            dnsblFilter === cat
                              ? "bg-[var(--ds-surface-elevated)] text-[var(--ds-text-primary)] shadow-2xs"
                              : "text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
                          }`}
                        >
                          {cat === "all" ? tr("全部") : tr(cat)}
                        </button>
                      ))}
                    </div>
                  </div>
                  <div className="hig-card overflow-hidden rounded-2xl">
                    <div className="hig-local-grid gap-px bg-[var(--ds-separator)]">
                      {intelReport.dnsbl
                        .filter((d) => dnsblFilter === "all" || d.category === dnsblFilter)
                        .map((d) => (
                          <div
                            key={d.zone}
                            className="hig-grid-cell flex items-center justify-between px-3.5 py-2.5 text-[12px]"
                          >
                            <div className="min-w-0">
                              <div className="truncate font-medium">{d.name}</div>
                              <div className="text-[10.5px] text-[var(--ds-text-secondary)] tabular-nums">
                                {statusLabel(d.category)} · {d.latency_ms} ms
                              </div>
                            </div>
                            <span
                              className={`shrink-0 rounded-full px-2 py-0.5 text-[10px] font-medium ${
                                d.listed
                                  ? "bg-[var(--ds-red)]/14 text-[var(--ds-red)]"
                                  : d.error
                                    ? "bg-[var(--ds-amber)]/15 text-[var(--ds-amber)]"
                                    : "bg-[var(--ds-green)]/14 text-[var(--ds-green)]"
                              }`}
                            >
                              {d.listed ? tr("命中 {0}", d.return_code ?? "") : d.error ? tr("检查未完成") : tr("纯净")}
                            </span>
                          </div>
                        ))}
                    </div>
                  </div>
                </section>
              )}
            </div>
          )}

          {intelMode === "rdap" && rdapReport && (
            <div className="hig-card space-y-3.5 rounded-2xl p-4 text-[12px]">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="rounded-full bg-[var(--ds-accent)]/14 px-2 py-0.5 text-[10.5px] font-medium uppercase text-[var(--ds-accent)]">
                    RDAP · {rdapReport.kind}
                  </span>
                  <span className="mono text-[14px] font-semibold">
                    {rdapReport.name ?? rdapReport.query}
                  </span>
                </div>
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={() => setShowRawRdap((v) => !v)}
                    className="hig-bezel rounded-lg px-2.5 py-1 text-[11px] font-medium"
                  >
                    {showRawRdap ? tr("收起原始 JSON") : tr("查看原始 JSON")}
                  </button>
                  <button
                    type="button"
                    onClick={() => copyText(rdapReport.raw_json, "RDAP JSON")}
                    className="hig-bezel rounded-lg px-2.5 py-1 text-[11px] font-medium"
                  >
                    {tr("复制 JSON")}
                  </button>
                </div>
              </div>

              <div className="hig-local-grid gap-2">
                <div className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/75 p-2.5">
                  <div className="text-[10.5px] text-[var(--ds-text-secondary)]">{tr("注册商 / RIR")}</div>
                  <div className="mt-0.5 font-medium">{rdapReport.registrar_or_rir ?? "-"}</div>
                </div>
                <div className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/75 p-2.5">
                  <div className="text-[10.5px] text-[var(--ds-text-secondary)]">Handle / CIDR</div>
                  <div className="mono mt-0.5 font-medium">
                    {rdapReport.cidr ?? rdapReport.handle ?? "-"}
                  </div>
                </div>
                <div className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/75 p-2.5">
                  <div className="text-[10.5px] text-[var(--ds-text-secondary)]">{tr("国家 / 滥用邮箱")}</div>
                  <div className="mono mt-0.5 truncate font-medium">
                    {[rdapReport.country, rdapReport.abuse_email].filter(Boolean).join(" · ") || "-"}
                  </div>
                </div>
                <div className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/75 p-2.5">
                  <div className="text-[10.5px] text-[var(--ds-text-secondary)]">{tr("注册时间")}</div>
                  <div className="mono mt-0.5">{rdapReport.created_at?.slice(0, 10) ?? "-"}</div>
                </div>
                <div className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/75 p-2.5">
                  <div className="text-[10.5px] text-[var(--ds-text-secondary)]">{tr("更新时间")}</div>
                  <div className="mono mt-0.5">{rdapReport.updated_at?.slice(0, 10) ?? "-"}</div>
                </div>
                <div className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/75 p-2.5">
                  <div className="text-[10.5px] text-[var(--ds-text-secondary)]">{tr("到期时间")}</div>
                  <div className="mono mt-0.5">{rdapReport.expires_at?.slice(0, 10) ?? "-"}</div>
                </div>
              </div>

              {rdapReport.nameservers.length > 0 && (
                <div>
                  <div className="mb-1.5 text-[11px] font-medium text-[var(--ds-text-secondary)]">Nameservers</div>
                  <div className="flex flex-wrap gap-1.5">
                    {rdapReport.nameservers.map((ns) => (
                      <span
                        key={ns}
                        className="mono rounded-full border border-[var(--ds-separator)] bg-[var(--ds-surface)] px-2.5 py-0.5 text-[11px]"
                      >
                        {ns}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {rdapReport.statuses.length > 0 && (
                <div>
                  <div className="mb-1.5 text-[11px] font-medium text-[var(--ds-text-secondary)]">{tr("状态锁")}</div>
                  <div className="flex flex-wrap gap-1.5">
                    {rdapReport.statuses.map((st) => (
                      <span
                        key={st}
                        className="mono rounded-full bg-[var(--ds-accent)]/12 px-2.5 py-0.5 text-[11px] text-[var(--ds-accent)]"
                      >
                        {st}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {showRawRdap && (
                <pre className="mono max-h-80 overflow-auto rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)] p-3 text-[11px]">
                  {rdapReport.raw_json}
                </pre>
              )}
            </div>
          )}
        </div>
      )}
      </div>
    </div>
  );
};
