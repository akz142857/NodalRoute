import { isWindows } from "./platform";
import { useLinkDisplay } from "./useLinkDisplay";
import { tr, useExperience, useLanguage } from "./interface";
import { routingModes, serviceRouteSummary, runningSession, runtimeTitle, serviceStatus, useIpPrivacy, useRuntimeSnapshot } from "./runtime";
import React, { useCallback, useEffect, useState } from "react";
import {
  Play,
  Square,
  Globe,
  ShieldCheck,
  RefreshCw,
  Terminal,
  Check,
  ChevronRight,
  FolderOpen,
  Radar,
  ExternalLink,
} from "lucide-react";
import { api, formatBytes, formatError, maskIp } from "./api";
import { pushTrafficWindow, resetTelemetryStore, useTelemetry } from "./telemetryStore";
import {
  disposeEvalStore,
  initEvalStore,
  refreshEvalStateFromBackend,
  triggerGlobalEval,
  useEvalState,
} from "./evalStore";
import type { ProfileMeta, RoutingMode } from "./types";

function scoreColor(score: number | null): string {
  if (score === null) return "var(--ds-text-secondary)";
  if (score >= 85) return "var(--ds-green)";
  if (score >= 70) return "var(--ds-accent)";
  if (score >= 50) return "var(--ds-amber)";
  return "var(--ds-red)";
}

const PopoverSpeedStrip = React.memo(function PopoverSpeedStrip() {
  useLanguage();
  const { downPerSec, upPerSec, stale } = useTelemetry();
  if (stale) return <span className="text-[11px]">{tr("等待流量采样")}</span>;
  return (
    <span className="inline-flex gap-2 whitespace-nowrap text-[11px] tabular-nums text-[var(--ds-text-secondary)]">
      <span>↓ {formatBytes(downPerSec)}/s</span>
      <span>↑ {formatBytes(upPerSec)}/s</span>
    </span>
  );
});

export const TrayPopover: React.FC = () => {
  useLanguage();
  const [snapshot, setSnapshot] = useRuntimeSnapshot();
  React.useLayoutEffect(() => resetTelemetryStore(snapshot.telemetry_id), [snapshot.telemetry_id]);
  const [trayVisible, setTrayVisible] = useState(() => !document.hidden);
  const link = useLinkDisplay(snapshot, trayVisible);
  const { detailed } = useExperience();
  const [profiles, setProfiles] = useState<ProfileMeta[]>([]);
  const { report: currentReport, previousReport, running: evaluating } = useEvalState();
  const evalReport = currentReport ?? previousReport;
  const [defaultPort, setDefaultPort] = useState<number>(7890);
  const [busy, setBusy] = useState(false);
  const [copiedEnv, setCopiedEnv] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [hideIp] = useIpPrivacy();
  const refreshVersion = React.useRef(0);
  const refreshAll = useCallback(async () => {
    const version = ++refreshVersion.current;
    const [sRes, pRes, cfgRes] = await Promise.allSettled([
      api.getSnapshot(),
      api.listProfiles(),
      api.getSettings(),
    ]);
    if (version !== refreshVersion.current) return;
    if (sRes.status === "fulfilled") {
      setSnapshot(sRes.value);
    }
    if (pRes.status === "fulfilled") setProfiles(pRes.value);
    if (cfgRes.status === "fulfilled") setDefaultPort(cfgRes.value.mixed_port || 7890);
  }, []);

  useEffect(() => {
    initEvalStore();
    let disposed = false;
    let unSnap: (() => void) | undefined;
    let unTel: (() => void) | undefined;
    let unOpen: (() => void) | undefined;

    api
      .onSnapshot((snap) => {
        if (disposed) return;
        setSnapshot(snap);
      })
      .then((fn) => {
        if (disposed) fn();
        else unSnap = fn;
      })
      .catch(() => {})
      .finally(() => { if (!disposed) void refreshAll(); });

    api
      .onTelemetry((evt) => {
        if (disposed || document.hidden) return;
        if (evt.kind === "traffic") {
          pushTrafficWindow(evt.window);
        }
      })
      .then((fn) => {
        if (disposed) fn();
        else unTel = fn;
      })
      .catch(() => {});

    const onVisChange = () => setTrayVisible(!document.hidden);
    document.addEventListener("visibilitychange", onVisChange);

    api
      .onTrayOpened(() => {
        if (disposed) return;
        setTrayVisible(true);
        setErrorMsg(null);
        void refreshEvalStateFromBackend();
        refreshAll();
      })
      .then((fn) => {
        if (disposed) fn();
        else unOpen = fn;
      })
      .catch(() => {});

    const onKeyDown = (e: KeyboardEvent) => {
      if (!e.isComposing && e.keyCode !== 229 && e.key === "Escape") {
        api.hideTrayPopover().catch(() => {});
      }
    };
    window.addEventListener("keydown", onKeyDown);

    return () => {
      disposed = true;
      refreshVersion.current++;
      unSnap?.();
      unTel?.();
      unOpen?.();
      disposeEvalStore();
      document.removeEventListener("visibilitychange", onVisChange);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [refreshAll]);

  const activeProfile = snapshot.active_profile_id
    ? profiles.find(p => p.id === snapshot.active_profile_id)
    : profiles[0];
  const sysProxyActive = snapshot.system_proxy.status === "active";
  const proxyChanged = snapshot.system_proxy.status === "conflict";
  const tunActive = snapshot.tun.status === "active" || snapshot.tun.status === "residual_detected";
  const session = runningSession(snapshot);
  const effectivePort = snapshot.kernel.status === "running" ? snapshot.kernel.mixed_port
    : snapshot.tun.status === "active" ? snapshot.tun.mixed_port ?? defaultPort : defaultPort;

  const runAction = async (fn: () => Promise<unknown>) => {
    setBusy(true);
    setErrorMsg(null);
    try {
      await fn();
    } catch (e) {
      const msg = typeof e === "object" && e && "message" in e ? String((e as { message: string }).message) : String(e);
      setErrorMsg(msg.includes("Tailscale") ? formatError(e) : msg);
    } finally {
      setBusy(false);
    }
  };

  const handleToggleStartStop = () => {
    if (tunActive) {
      handleToggleTun();
    } else if (snapshot.kernel_ready) {
      runAction(async () => {
        const snap = await api.stopKernel();
        setSnapshot(snap);
      });
    } else if (activeProfile && !snapshot.active_kernel_id) {
      api.showMainWindow("kernel-settings").catch(() => {});
    } else if (activeProfile) {
      runAction(async () => {
        const snap = await api.startProfile(activeProfile.id);
        setSnapshot(snap);
      });
    } else {
      api.showMainWindow("subscriptions").catch(() => {});
    }
  };

  const handleMode = (mode: RoutingMode) => {
    runAction(async () => {
      const snap = await api.setRoutingMode(mode);
      setSnapshot(snap);
    });
  };

  const handleToggleSysProxy = () => {
    runAction(async () => {
      if (proxyChanged) {
        await api.showMainWindow("proxy-options");
      } else if (sysProxyActive) {
        const [snap] = await api.disableSystemProxy();
        setSnapshot(snap);
      } else {
        const snap = await api.enableSystemProxy([]);
        setSnapshot(snap);
      }
    });
  };

  const handleToggleTun = () => {
    runAction(async () => {
      const snap = tunActive ? await api.disableTun() : await api.enableTun();
      setSnapshot(snap);
    });
  };

  const handleCopyEnv = async () => {
    try {
      await api.copyProxyEnvVars();
      setCopiedEnv(true);
      window.setTimeout(() => setCopiedEnv(false), 1800);
    } catch (e) {
      setErrorMsg(String(e));
    }
  };

  const handleRefreshAi = (e: React.MouseEvent) => {
    e.stopPropagation();
    void triggerGlobalEval({ silent: true });
  };

  const aiPillars = [
    { id: "claude", label: "Claude", score: evalReport?.claude_score ?? null },
    { id: "openai", label: "GPT", score: evalReport?.gpt_score ?? null },
    { id: "gemini", label: "Gemini", score: evalReport?.gemini_score ?? null },
    { id: "antigravity", label: "Antigravity", score: evalReport?.antigravity_score ?? null },
  ] as const;

  return (
    <div className="flex size-full min-w-0 flex-col overflow-hidden overscroll-none bg-[var(--ds-surface)] p-3 text-[var(--ds-text-primary)] select-none">
      <div className="min-h-0 flex-1 space-y-2.5 overflow-x-hidden overflow-y-auto overscroll-none">
        {/* Top Status Header */}
        <div className="hig-card flex items-center justify-between gap-2 rounded-2xl px-3.5 py-2.5">
          <div className="flex min-w-0 items-center gap-2.5">
            <span
              className={`h-2.5 w-2.5 shrink-0 rounded-full ${
                link.fault
                  ? "bg-[var(--ds-red)] shadow-[0_0_8px_var(--ds-red)]"
                  : snapshot.kernel_ready || tunActive
                    ? snapshot.traffic_routed && !snapshot.tun_issue
                      ? "bg-[var(--ds-green)] shadow-[0_0_8px_var(--ds-green)]"
                      : "bg-[var(--ds-amber)] shadow-[0_0_8px_var(--ds-amber)]"
                    : "bg-[var(--ds-text-secondary)]/50"
              }`}
            />
            <div className="min-w-0">
              <div className="truncate text-[13px] font-semibold tracking-[-0.01em]">
                {runtimeTitle(snapshot)}
              </div>
              <div className="truncate">
                {session ? (
                  <PopoverSpeedStrip />
                ) : (
                  <span className="text-[11px] text-[var(--ds-text-secondary)]">
                    {activeProfile ? activeProfile.name : tr("尚未导入订阅")}
                  </span>
                )}
              </div>
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-1.5">
            <button
              type="button"
              disabled={busy}
              onClick={handleToggleStartStop}
              className={`inline-flex h-7 items-center gap-1 rounded-full px-2.5 text-[11.5px] font-medium transition disabled:opacity-45 ${
                snapshot.kernel_ready || tunActive
                  ? "bg-[var(--ds-red)]/14 text-[var(--ds-red)] hover:bg-[var(--ds-red)]/22"
                  : "bg-[var(--ds-accent)] text-[var(--ds-on-accent)] hover:opacity-90"
              }`}
            >
              {snapshot.kernel_ready || tunActive ? (
                <>
                  <Square className="h-2.5 w-2.5 fill-current" />
                  {tunActive ? tr("关闭 TUN") : tr("停止")}
                </>
              ) : (
                <>
                  <Play className="h-2.5 w-2.5 fill-current" />
                  {!activeProfile ? tr("导入配置") : !snapshot.active_kernel_id ? tr("设置内核") : tr("启动内核")}
                </>
              )}
            </button>
            <button
              type="button"
              onClick={() => api.showMainWindow("overview")}
              title={tr("打开 NodalRoute 主窗口")}
              className="hig-bezel flex h-7 w-7 items-center justify-center rounded-full text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
            >
              <ExternalLink className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        {errorMsg && (
          <div role="alert" className="max-h-20 overflow-y-auto rounded-xl border border-[var(--ds-red)]/35 bg-[var(--ds-red)]/10 px-3 py-1.5 text-[11px] wrap-anywhere text-[var(--ds-red)]">
            {errorMsg}
          </div>
        )}

        {!!snapshot.service_route_count && (
          <p className="px-1 text-[11px] text-[var(--ds-text-secondary)]" role="status">
            {serviceRouteSummary(snapshot)}
          </p>
        )}
        {/* Apple Segmented Routing Mode */}
        <div className="grid grid-cols-3 rounded-xl bg-black/6 p-0.5 text-[11.5px] dark:bg-white/8">
          {routingModes.map(([m, label, hint]) => (
            <button
              key={m}
              title={m === "direct" && snapshot.service_route_count ? tr("直连期间阻止 {0} 项服务", snapshot.service_route_count) : tr(hint)}
              aria-pressed={snapshot.routing_mode === m}
              type="button"
              disabled={busy || (tunActive && !session)}
              onClick={() => handleMode(m)}
              className={`rounded-[9px] py-1.5 font-medium transition ${
                snapshot.routing_mode === m
                  ? "bg-[var(--ds-surface-elevated)] text-[var(--ds-text-primary)] shadow-xs"
                  : "text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
              }`}
            >
              {tr(label)}
            </button>
          ))}
        </div>

        {/* 2-Column Apple Control Center Takeover Tiles */}
        <div className={isWindows ? "grid" : "grid grid-cols-2 gap-2"}>
          <button
            type="button"
            disabled={busy || (!session && !sysProxyActive && !proxyChanged)}
            aria-haspopup={proxyChanged ? "dialog" : undefined}
            onClick={handleToggleSysProxy}
            className="hig-card flex items-center gap-2.5 rounded-2xl px-3 py-2.5 text-left transition hover:bg-[var(--ds-row-hover)] disabled:opacity-45"
          >
            <span
              className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-full transition-colors ${
                sysProxyActive
                  ? "bg-[var(--ds-accent)] text-white"
                  : "bg-black/8 text-[var(--ds-text-secondary)] dark:bg-white/10"
              }`}
            >
              <Globe className="h-3.5 w-3.5" />
            </span>
            <div className="min-w-0">
              <div className="truncate text-[12px] font-semibold">{tr("系统代理")}</div>
              <div className="truncate text-[10.5px] text-[var(--ds-text-secondary)]">
                {proxyChanged ? tr("查看选项…") : sysProxyActive ? tr("已接管") : tr("未接管")}
              </div>
            </div>
          </button>

          {!isWindows && <button
            type="button"
            disabled={busy || (!activeProfile && !tunActive)}
            onClick={handleToggleTun}
            className="hig-card flex items-center gap-2.5 rounded-2xl px-3 py-2.5 text-left transition hover:bg-[var(--ds-row-hover)] disabled:opacity-45"
          >
            <span
              className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-full transition-colors ${
                tunActive
                  ? "bg-[var(--ds-indigo)] text-white"
                  : "bg-black/8 text-[var(--ds-text-secondary)] dark:bg-white/10"
              }`}
            >
              <ShieldCheck className="h-3.5 w-3.5" />
            </span>
            <div className="min-w-0">
              <div className="truncate text-[12px] font-semibold">{tr("TUN 网卡")}</div>
              <div className="truncate text-[10.5px] text-[var(--ds-text-secondary)]">
                {tunActive && snapshot.tun.status === "active"
                  ? snapshot.tun.interface_name
                  : tunActive ? tr("TUN 待清理") : tr("已关闭")}
              </div>
            </div>
          </button>}
        </div>

        {/* Core 5-Pillar Live Score Bento (Network + Claude / GPT / Gemini / Antigravity) */}
        <div className="hig-card overflow-hidden rounded-2xl">
          <div className="hig-row-btn flex items-center justify-between gap-2 px-3.5 py-2.5">
            <button
              type="button"
              onClick={() => api.showMainWindow("diagnostics")}
              className="min-w-0 flex-1 text-left"
            >
              <div className="flex items-center gap-2 text-[12px] font-semibold">
                <span className="truncate">{tr("出口网络综合")}</span>
                <span
                  className="mono shrink-0 text-[12px] font-bold"
                  style={{ color: scoreColor(evalReport?.network_score ?? null) }}
                >
                  {evalReport ? tr("{0}分", evalReport.network_score) : "--"}
                </span>
                {link.showQuality && (
                  <span className="signal-label" data-signal-tone={link.tone} title={link.details}
                    aria-label={tr("链路质量 · {0}", link.label)}>{link.label}</span>
                )}
              </div>
              <div className="mono mt-0.5 truncate text-[10.5px] text-[var(--ds-text-secondary)]">
                {!currentReport && previousReport ? tr("上次结果 · 待更新") : evalReport?.exit_geo
                  ? `${maskIp(evalReport.exit_geo.ip, hideIp)} · ${evalReport.exit_geo.country_code ?? "-"}${detailed && evalReport.cloudflare_colo ? ` · CF ${evalReport.cloudflare_colo}` : ""}`
                  : evaluating
                    ? tr("实测双出口与 AI 就绪度...")
                    : tr("点击刷新核心网络评分")}
              </div>
            </button>
            <button
              type="button"
              onClick={handleRefreshAi}
              disabled={evaluating}
              title={tr("立即刷新核心 AI 评估")}
              className="hig-bezel flex h-6 w-6 shrink-0 items-center justify-center rounded-md text-[var(--ds-text-secondary)] hover:text-[var(--ds-accent)]"
            >
              <RefreshCw className={`h-3 w-3 ${evaluating ? "animate-spin" : ""}`} />
            </button>
          </div>

          <div className="h-px bg-[var(--ds-separator)]" />

          <div className="grid grid-cols-2 gap-px bg-[var(--ds-separator)]">
            {aiPillars.map((p) => {
              const svc = evalReport?.services.find((s) => s.id === p.id);
              return (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => api.showMainWindow("diagnostics")}
                  className="hig-grid-cell flex items-center justify-between px-3 py-2 text-left"
                >
                  <div className="min-w-0">
                    <div className="truncate text-[11.5px] font-medium">{p.label}</div>
                    <div className="truncate text-[10px] text-[var(--ds-text-secondary)]">
                      {svc ? serviceStatus(svc).text : tr("待检测")}
                    </div>
                  </div>
                  <span
                    className="mono ml-2 shrink-0 text-[13px] font-bold"
                    style={{ color: scoreColor(p.score) }}
                  >
                    {p.score === null ? "--" : p.score}
                  </span>
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {/* Essential Footer: Copy Env Vars (Must-Have) + Quick Shortcuts */}
      <div className="mt-2.5 shrink-0 space-y-2 border-t border-[var(--ds-separator)] pt-2.5">
        <button
          type="button"
          onClick={handleCopyEnv}
          className={`flex w-full items-center justify-between rounded-xl px-3 py-2 text-[12px] font-medium transition ${
            copiedEnv
              ? "bg-[var(--ds-green)]/16 text-[var(--ds-green)]"
              : "hig-bezel"
          }`}
        >
          <span className="flex min-w-0 items-center gap-1.5">
            {copiedEnv ? <Check className="h-3.5 w-3.5" /> : <Terminal className="h-3.5 w-3.5 text-[var(--ds-accent)]" />}
            {copiedEnv ? tr("已复制环境变量") : tr("复制环境变量")}
          </span>
          <span className="mono text-[10.5px] opacity-75">127.0.0.1:{effectivePort}</span>
        </button>

        <div className="flex items-center justify-between px-0.5 text-[11px] text-[var(--ds-text-secondary)]">
          <div className="flex items-center gap-3">
            {!isWindows && (
              <button
                type="button"
                onClick={() => api.showMainWindow("local")}
                className="inline-flex items-center gap-1 hover:text-[var(--ds-text-primary)]"
              >
                <Radar className="h-3 w-3" />
                {tr("本地网络")}
              </button>
            )}
            <button
              type="button"
              onClick={() => api.openDataDir().catch(() => {})}
              className="inline-flex items-center gap-1 hover:text-[var(--ds-text-primary)]"
            >
              <FolderOpen className="h-3 w-3" />
              {tr("配置目录")}
            </button>
          </div>
          <button
            type="button"
            onClick={() => api.showMainWindow("overview")}
            className="inline-flex items-center gap-0.5 font-medium text-[var(--ds-accent)] hover:underline"
          >
            {tr("打开主窗口")}
            <ChevronRight className="h-3 w-3" />
          </button>
        </div>
      </div>
    </div>
  );
};

export default TrayPopover;
