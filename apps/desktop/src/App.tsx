import { AccessPrompts } from "./components/LocalAI";
import { isWindows, modifier, primaryKey, shortcut } from "./platform";
import { ConfirmSheet } from "./components/ConfirmSheet";
import { tr, useLanguage } from "./interface";
import { proxyChangeSummary, recoveryMessage, runningSession, runtimeTitle, telemetrySession, useIpPrivacy, useRuntimeSnapshot } from "./runtime";
import React, { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  ArrowDownCircle,
  BarChart3,
  Eye,
  EyeOff,
  FileText,
  Layers,
  LayoutDashboard,
  Network,
  Radar,
  RotateCcw,
  Search,
  Settings,
  ShieldCheck,
  ShieldHalf,
} from "lucide-react";
import { api, formatBytes, formatError } from "./api";
import type {
  KernelVersionRecord,
  LocalNetworkSnapshot,
  LogEntry,
  OverrideLayer,
  ProfileMeta,
  RoutingMode,
  RuntimeSnapshot,
  StealthAuditReport,
  TailscaleStatusReport,
} from "./types";
import {
  appendActivityLogs,
  clearActivityLogs,
  resetActivitySession,
  seedActivityLogs,
  setActivityConnectionCount,
  setActivityConnections,
  sweepActivityLogs,
} from "./activityStore";
import { OverviewPage } from "./pages/OverviewPage";
import { useExitProtection } from "./exitProtection";
import { useAppUpdate } from "./hooks/useAppUpdate";
import { useRouteBuddy } from "./buddies";
import { DesktopLayout } from "./components/DesktopLayout";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { SidebarLogo } from "./components/SidebarLogo";
import { SidebarVersion } from "./components/SidebarVersion";
import type { ActivitySubtab } from "./pages/ActivityPage";
import type { SettingsEntry } from "./pages/SettingsPage";
import type { LocalNetTab } from "./pages/LocalNetworkPage";
import type { ProbeSection } from "./components/NetworkProbePanel";
import type { AiServiceId } from "./components/AiServiceDetailView";
import { CommandPalette, type CommandPaletteItem } from "./components/CommandPalette";
import { NotificationHistoryButton, ToastViewport } from "./components/ToastViewport";
import { recentLogs } from "./logRetention";
import { pushToast } from "./toastStore";
import { disposeEvalStore, initEvalStore, refreshEvalStateFromBackend } from "./evalStore";
import {
  disposeSelfHostedPatrolStore,
  initSelfHostedPatrolStore,
  useSelfHostedAttention,
} from "./selfHostedPatrolStore";
import {
  pushMemorySample,
  pushTrafficSample,
  resetTelemetryStore,
  useTelemetry,
} from "./telemetryStore";

import { AppleSheet } from "./components/AppleSheet";
import { PortConflictSheet } from "./components/PortConflictSheet";
import { ProxyOptionsSheet } from "./components/ProxyOptionsSheet";

const pageScrollClass = "h-full min-w-0 overflow-x-hidden overflow-y-auto overscroll-x-none workspace-scroll pb-6 pt-2";

const ProxiesPage = lazy(() =>
  import("./pages/ProxiesPage").then((m) => ({ default: m.ProxiesPage })),
);
const SubscriptionsPage = lazy(() =>
  import("./pages/SubscriptionsPage").then((m) => ({ default: m.SubscriptionsPage })),
);
const OverridesPage = lazy(() =>
  import("./pages/OverridesPage").then((m) => ({ default: m.OverridesPage })),
);
const DiagnosticsPage = lazy(() =>
  import("./pages/DiagnosticsPage").then((m) => ({ default: m.DiagnosticsPage })),
);
const LocalNetworkPage = lazy(() =>
  import("./pages/LocalNetworkPage").then((m) => ({ default: m.LocalNetworkPage })),
);
const ActivityPage = lazy(() =>
  import("./pages/ActivityPage").then((m) => ({ default: m.ActivityPage })),
);
const TrafficPage = lazy(() =>
  import("./pages/TrafficPage").then((m) => ({ default: m.TrafficPage })),
);
const ExitProtectionPage = lazy(() => import("./pages/ExitProtectionPage"));
const BuddiesPage = lazy(() => import("./pages/BuddiesPage"));
const BuddyIcon = lazy(() => import("./components/BuddyIcon"));
const SettingsPage = lazy(() => import("./pages/SettingsPage"));

const HeaderTelemetryPill: React.FC = React.memo(() => {
  useLanguage();
  const { downPerSec, upPerSec, memoryBytes, stale } = useTelemetry();
  return (
    <span className="mono pointer-events-none text-[11px] text-[var(--ds-text-secondary)]">
      {stale ? tr("等待流量采样") : `↓${formatBytes(downPerSec)}/s · ↑${formatBytes(upPerSec)}/s`}
      {memoryBytes > 0 ? ` · ${formatBytes(memoryBytes)}` : ""}
    </span>
  );
});

const PageLoadingFallback = () => (
  <div className="flex h-40 items-center justify-center text-xs text-[var(--ds-text-secondary)]">
    {tr("加载工作区中...")}
  </div>
);

const mainNavItems = ([
  { key: "overview", label: "全局概览", kbd: "⌘1", icon: <LayoutDashboard className="h-4 w-4" /> },
  { key: "proxies", label: "代理节点", kbd: "⌘2", icon: <Network className="h-4 w-4" /> },
  { key: "subscriptions", label: "订阅服务", kbd: "⌘3", icon: <FileText className="h-4 w-4" /> },
  { key: "overrides", label: "分流覆写", kbd: "⌘4", icon: <Layers className="h-4 w-4" /> },
  { key: "diagnostics", label: "网络检测", kbd: "⌘5", icon: <ShieldCheck className="h-4 w-4" /> },
  { key: "local", label: "本地网络", kbd: "⌘6", icon: <Radar className="h-4 w-4" /> },
  { key: "activity", label: "网络活动", kbd: "⌘7", icon: <Activity className="h-4 w-4" /> },
  { key: "traffic", label: "流量统计", kbd: "⌘0", icon: <BarChart3 className="h-4 w-4" /> },
  { key: "exit", label: "出口保护", kbd: "⌘9", icon: <ShieldHalf className="h-4 w-4" /> },
] as const).filter(item => !isWindows || item.key !== "local");

const buddyTab = { key: "buddies", label: "路由伙伴", kbd: "⌘8" } as const;
const navShortcuts = [...mainNavItems, buddyTab];
type NavKey = typeof navShortcuts[number]["key"];

const MAX_LOGS = 400;

export default function App() {
  const language = useLanguage();
  const { buddy, reveal, choose } = useRouteBuddy();
  const navItems = useMemo(() => buddy ? [...mainNavItems, {
    ...buddyTab,
    icon: (
      <span className="grid size-4 place-content-center">
        <Suspense fallback={null}>
          <BuddyIcon key={buddy.id + buddy.pats} buddy={buddy.id} variant="nav" />
        </Suspense>
      </span>
    ),
  }] : mainNavItems, [buddy]);
  const [nav, setNav] = useState<NavKey>("overview");
  const [visitedTabs, setVisitedTabs] = useState<Record<NavKey, boolean>>({
    overview: true,
    proxies: false,
    subscriptions: false,
    overrides: false,
    diagnostics: false,
    local: false,
    activity: false,
    traffic: false,
    exit: false,
    buddies: false,
  });
  const goTab = useCallback((next: NavKey) => {
    setNav(next);
    setVisitedTabs((prev) => (prev[next] ? prev : { ...prev, [next]: true }));
  }, []);
  const [snapshot, setSnapshot] = useRuntimeSnapshot();
  const portConflict = snapshot.last_error?.port_conflict;
  const [dismissedPort, dismissPort] = useState<string | null>(null);
  const [retryWithProxy, setRetryWithProxy] = useState<string | null>(null);
  const protection = useExitProtection(snapshot, nav === "exit");
  const selfHostedAttention = useSelfHostedAttention();
  const [profiles, setProfiles] = useState<ProfileMeta[]>([]);
  const [overrides, setOverrides] = useState<OverrideLayer[]>([]);
  const [kernels, setKernels] = useState<KernelVersionRecord[]>([]);
  const [inspectTarget, setInspectTarget] = useState<{ id: string } | null>(null);

  const [activityTab, setActivityTab] = useState<ActivitySubtab>("connections");
  const firstLiveLog = useRef<number | null>(null);
  const clearedThrough = useRef(0);
  const logsVisible = useRef(false);
  const logQueue = useRef<LogEntry[]>([]);
  const logGeneration = useRef(0);
  const historyLoaded = useRef(false);

  const [actionBusy, setBusy] = useState(false);
  const waitingPort = snapshot.kernel.status === "waiting_for_port" ? snapshot.kernel.port : null;
  const busy = actionBusy || waitingPort !== null;
  const busyRef = useRef(false);
  busyRef.current = busy;
  const [downloadingKernel, setDownloadingKernel] = useState(false);
  const [cmdOpen, setCmdOpen] = useState(false);
  const cmdOpenRef = useRef(false);
  cmdOpenRef.current = cmdOpen;
  const [settingsEntry, setSettingsEntry] = useState<SettingsEntry | null>(null);
  const update = useAppUpdate();
  const settingsOpen = settingsEntry !== null;
  const settingsOpenRef = useRef(false);
  settingsOpenRef.current = settingsOpen;
  const settingsButton = useRef<HTMLButtonElement>(null);
  const returnFocus = useRef<HTMLElement | null>(null);
  const [panicOpen, setPanicOpen] = useState(false);
  const [tunConfirmation, setTunConfirmation] = useState<string | null>(null);
  const [flushDnsOpen, setFlushDnsOpen] = useState(false);
  const requestDnsFlush = useCallback(() => setFlushDnsOpen(true), []);
  const [proxyOptionsOpen, setProxyOptionsOpen] = useState(false);
  const [resettingNetwork, setResettingNetwork] = useState(false);
  const [resetError, setResetError] = useState<string | null>(null);
  const afterResetRef = useRef<(() => void) | undefined>(undefined);
  const [showKeycaps, setShowKeycaps] = useState(false);
  const [hideIp, toggleHideIp] = useIpPrivacy();
  const [probeSectionReq, setProbeSectionReq] = useState<ProbeSection | undefined>(undefined);
  const [probeServiceReq, setProbeServiceReq] = useState<AiServiceId | null>(null);
  const [localTabReq, setLocalTabReq] = useState<LocalNetTab | undefined>(undefined);
  const [localNavNonce, setLocalNavNonce] = useState(0);
  const [localNetSummary, setLocalNetSummary] = useState<LocalNetworkSnapshot | null>(null);
  const [tailscaleSummary, setTailscaleSummary] = useState<TailscaleStatusReport | null>(null);
  const [stealthSummary, setStealthSummary] = useState<StealthAuditReport | null>(null);
  const [activityNavNonce, setActivityNavNonce] = useState(0);
  const [doctorRequest, requestDoctor] = useState(0);
  const openDoctor = useCallback(() => {
    requestDoctor(n => n + 1);
    goTab("activity");
  }, [goTab]);
  const [windowVisible, setWindowVisible] = useState<boolean>(() => !document.hidden);
  const connectionSession = runningSession(snapshot);
  const telemetryKey = telemetrySession(snapshot);
  const connectionSessionRef = useRef(connectionSession);
  connectionSessionRef.current = connectionSession;
  const pendingConnections = useRef<{ session: string; details: boolean; task: Promise<void> } | null>(null);
  const snapshotRef = useRef<RuntimeSnapshot>(snapshot);
  snapshotRef.current = snapshot;
  const cmdHoldTimer = useRef<number | null>(null);

  const notify = useCallback((msg: string) => {
    pushToast(msg);
  }, []);

  const handleTunError = useCallback((error: unknown) => {
    const e = error as { stage?: string; message?: string };
    if (e?.stage === "MixedPortInUse") return;
    if (e?.stage === "TunStart" && e.message === "重试后仍无法确认 Tailscale 出口状态，TUN 未启动。") {
      setTunConfirmation(formatError(error));
    } else {
      notify(formatError(error));
    }
  }, [notify]);

  const openDiagnostics = useCallback(
    (section: ProbeSection = "ai", serviceId?: AiServiceId) => {
      setProbeSectionReq(section);
      setProbeServiceReq(serviceId ?? null);
      setActivityNavNonce((n) => n + 1);
      goTab("diagnostics");
    },
    [goTab],
  );

  const openLocalNetwork = useCallback(
    (tab: LocalNetTab = "local") => {
      setLocalTabReq(tab);
      setLocalNavNonce((n) => n + 1);
      goTab("local");
    },
    [goTab],
  );

  const showSettings = useCallback((entry: SettingsEntry) => {
    returnFocus.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    setShowKeycaps(false);
    setSettingsEntry(entry);
  }, []);
  const openSettings = useCallback(() => showSettings("general"), [showSettings]);
  const openManualKernel = useCallback(() => showSettings("manual"), [showSettings]);
  const closeSettings = useCallback(() => setSettingsEntry(null), []);
  React.useLayoutEffect(() => {
    if (settingsOpen || !returnFocus.current) return;
    const target = returnFocus.current;
    returnFocus.current = null;
    (target.isConnected && target.tabIndex >= 0 ? target : settingsButton.current)?.focus({ preventScroll: true });
  }, [settingsOpen]);
  const closeCmd = useCallback(() => setCmdOpen(false), []);
  const requestPanicReset = useCallback((afterReset?: () => void) => {
    afterResetRef.current = afterReset;
    setResetError(null);
    setPanicOpen(true);
  }, []);
  const confirmPanicReset = useCallback(() => requestPanicReset(), [requestPanicReset]);
  useEffect(() => {
    if (snapshot.system_proxy.status !== "conflict") setProxyOptionsOpen(false);
  }, [snapshot.system_proxy.status]);
  const goSubscriptions = useCallback(() => goTab("subscriptions"), [goTab]);
  const goOverview = useCallback(() => goTab("overview"), [goTab]);
  const goProxies = useCallback(() => goTab("proxies"), [goTab]);
  const clearDismissedPort = useCallback(() => dismissPort(null), []);
  const openProxyOptions = useCallback(() => setProxyOptionsOpen(true), []);
  const closeSettingsAndGoOverview = useCallback(() => { closeSettings(); goTab("overview"); }, [closeSettings, goTab]);
  const clearLogs = useCallback(() => {
    logGeneration.current++;
    clearedThrough.current = Date.now();
    historyLoaded.current = true;
    logQueue.current = [];
    clearActivityLogs();
  }, []);
  const inspectProfile = useCallback(
    (id: string) => {
      setInspectTarget({ id });
      goTab("overrides");
    },
    [goTab],
  );

  const refreshVersion = useRef(0);
  const refreshData = useCallback(async () => {
    const version = ++refreshVersion.current;
    const [s, p, o, k] = await Promise.allSettled([
      api.getSnapshot(),
      api.listProfiles(),
      api.listOverrides(),
      api.listKernels(),
    ]);
    if (s.status === "fulfilled") setSnapshot(s.value);
    if (version !== refreshVersion.current) return;
    if (p.status === "fulfilled") setProfiles(p.value);
    if (o.status === "fulfilled") setOverrides(o.value);
    if (k.status === "fulfilled") setKernels(k.value);
  }, []);

  // Reload subscription notices on entry, including scheduled pauses and TUN changes.
  useEffect(() => {
    if (nav !== "subscriptions") return;
    void refreshData();
    const timer = window.setInterval(() => { if (!document.hidden) void refreshData(); }, 60000);
    return () => window.clearInterval(timer);
  }, [nav, refreshData]);

  // Startup discovery and background updates can change the selection without a UI action.
  const missingKernel = snapshot.active_kernel_id && !kernels.some(k => k.id === snapshot.active_kernel_id)
    ? snapshot.active_kernel_id : null;
  const missingProfile = snapshot.active_profile_id && !profiles.some(p => p.id === snapshot.active_profile_id)
    ? snapshot.active_profile_id : null;
  useEffect(() => {
    if (missingKernel || missingProfile) void refreshData();
  }, [missingKernel, missingProfile, refreshData]);

  useEffect(() => {
    initEvalStore({ enableGuardToasts: true });
    initSelfHostedPatrolStore();
    let disposed = false;
    let unSnap: (() => void) | undefined;
    let unTel: (() => void) | undefined;
    let unNav: (() => void) | undefined;
    let unTunStartError: (() => void) | undefined;

    let overviewRequest = 0;
    const refreshLocalOverview = () => {
      if (isWindows) return;
      const request = ++overviewRequest;
      api
        .getLocalOverviewBundle()
        .then((bundle) => {
          if (disposed || request !== overviewRequest) return;
          setLocalNetSummary(bundle.local_net);
          setTailscaleSummary(bundle.tailscale);
          setStealthSummary(bundle.stealth);
        })
        .catch(() => {});
    };
    // Single-pass boot hydration for local/Tailscale/stealth bundle (0 duplicate spawns)
    refreshLocalOverview();

    api
      .onSnapshot((snap) => { if (!disposed) setSnapshot(snap); })
      .then((fn) => {
        if (disposed) fn();
        else unSnap = fn;
      })
      .catch(() => {})
      .finally(() => { if (!disposed) void refreshData(); });

    api
      .onTunStartError((error) => { if (!disposed) handleTunError(error); })
      .then((fn) => {
        if (disposed) fn();
        else unTunStartError = fn;
      })
      .catch(() => {});

    api
      .onNavigate((tab) => {
        if (!disposed && tab === "proxy-switch-error") {
          notify(tr("未能确认节点切换，请刷新策略组并检查当前节点。"));
          if (!settingsOpenRef.current && !document.querySelector("dialog:modal")) goTab("proxies");
          return;
        }
        if (!disposed && tab === "dns-scene-review") {
          notify(tr("网络已变化，请在偏好设置中确认内网 DNS 场景。"));
          return;
        }
        if (!disposed && tab === "login-error") {
          notify(tr("无法更改登录项，请检查「系统设置」中的登录项与扩展。"));
          return;
        }
        if (disposed || document.querySelector("dialog:modal")) return;
        if (tab === "panic-confirmation") {
          requestPanicReset();
          return;
        }
        if (settingsOpenRef.current) return;
        if (tab === "kernel-settings") {
          showSettings("kernel");
          return;
        }
        if (tab === "proxy-options") {
          goTab("overview");
          setProxyOptionsOpen(snapshotRef.current.system_proxy.status === "conflict");
          return;
        }
        const target = mainNavItems.find(item => item.key === tab);
        if (target) goTab(target.key);
      })
      .then((fn) => {
        if (disposed) fn();
        else unNav = fn;
      })
      .catch(() => {});

    const onVisChange = () => {
      const visible = !document.hidden;
      setWindowVisible(visible);
      if (visible) {
        refreshLocalOverview();
        void refreshEvalStateFromBackend();
      }
    };
    document.addEventListener("visibilitychange", onVisChange);

    api
      .onTelemetry((evt) => {
        if (disposed) return;
        if (evt.kind === "traffic") {
          // Keep the last 48 samples even when WebKit occludes the window.
          // Only the visible chart and header subscribe to rate changes.
          pushTrafficSample(evt.up, evt.down);
        } else if (evt.kind === "memory" && !document.hidden) {
          pushMemorySample(evt.inuse);
        }
      })
      .then((fn) => {
        if (disposed) fn();
        else unTel = fn;
      })
      .catch(() => {});

    let unLogs: (() => void) | undefined;
    api
      .onCoreLogs((evt) => {
        if (disposed) return;
        const kernel = snapshotRef.current.kernel;
        if (!connectionSessionRef.current || kernel.status !== "running" || kernel.api_addr !== evt.api_addr) return;
        const batch = clearedThrough.current
          ? evt.entries.filter(entry => Date.parse(entry.timestamp) > clearedThrough.current)
          : evt.entries;
        if (!batch.length) return;
        firstLiveLog.current ??= Date.parse(batch[0].timestamp);
        if (logsVisible.current) {
          appendActivityLogs(batch);
        } else {
          const queue = logQueue.current;
          queue.push(...batch);
          if (queue.length > MAX_LOGS) queue.splice(0, queue.length - MAX_LOGS);
        }
      })
      .then((fn) => {
        if (disposed) fn();
        else unLogs = fn;
      })
      .catch(() => {});

    const onKeyDown = (e: KeyboardEvent) => {
      if (settingsOpenRef.current || e.defaultPrevented || e.isComposing || e.keyCode === 229) return;
      // Allow ⌘K to toggle CommandPalette closed even while its modal dialog is open.
      if (cmdOpenRef.current && primaryKey(e) && !e.repeat && !e.altKey && !e.shiftKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCmdOpen(false);
        return;
      }
      if (document.querySelector("dialog:modal")) return;
      if (e.key === "Escape") {
        setCmdOpen(false);
        return;
      }
      if (e.key === modifier && !cmdHoldTimer.current) {
        cmdHoldTimer.current = window.setTimeout(() => setShowKeycaps(true), 120);
      }
      if (!primaryKey(e) || e.repeat || e.altKey || e.shiftKey) return;

      const lower = e.key.toLowerCase();
      const target = navShortcuts.find(item => item.kbd === `⌘${lower}`);
      if (target) {
        e.preventDefault();
        if (target.key === "buddies") reveal();
        goTab(target.key);
      } else if (lower === "k") {
        e.preventDefault();
        setCmdOpen((v) => !v);
      } else if (e.key === ",") {
        e.preventDefault();
        openSettings();
      }
    };

    const clearKeycaps = () => {
      if (cmdHoldTimer.current) {
        clearTimeout(cmdHoldTimer.current);
        cmdHoldTimer.current = null;
      }
      setShowKeycaps(false);
    };

    const onKeyUp = (e: KeyboardEvent) => {
      if (e.key === modifier) clearKeycaps();
    };

    window.addEventListener("keydown", onKeyDown);
    window.addEventListener("keyup", onKeyUp);
    window.addEventListener("blur", clearKeycaps);
    return () => {
      disposed = true;
      unSnap?.();
      unTel?.();
      unLogs?.();
      unNav?.();
      unTunStartError?.();
      disposeEvalStore();
      disposeSelfHostedPatrolStore();
      clearKeycaps();
      document.removeEventListener("visibilitychange", onVisChange);
      window.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("keyup", onKeyUp);
      window.removeEventListener("blur", clearKeycaps);
    };
  }, []);

  const pollConnections = useCallback(() => {
    const session = connectionSessionRef.current;
    if (!session) return Promise.resolve();
    const details = nav === "activity";
    const pending = pendingConnections.current;
    if (pending?.session === session && pending.details === details) return pending.task;

    const task = (details ? api.getConnections() : api.getConnectionCount())
      .then((result) => {
        if (connectionSessionRef.current !== session || pendingConnections.current?.task !== task) return;
        if (typeof result === "number") {
          setActivityConnectionCount(result);
        } else {
          setActivityConnections(result);
        }
      })
      .catch(() => {})
      .finally(() => {
        if (pendingConnections.current?.task === task) pendingConnections.current = null;
      });
    pendingConnections.current = { session, details, task };
    return task;
  }, [nav]);

  useEffect(() => {
    clearLogs();
    clearedThrough.current = 0;
    firstLiveLog.current = null;
    historyLoaded.current = false;
    resetActivitySession();
  }, [connectionSession, clearLogs]);

  useEffect(() => resetTelemetryStore(), [telemetryKey]);

  useEffect(() => {
    if (!connectionSession) return;
    const sweep = () => {
      logQueue.current = recentLogs(logQueue.current);
      sweepActivityLogs();
    };
    const id = window.setInterval(sweep, 60_000);
    return () => window.clearInterval(id);
  }, [connectionSession]);

  useEffect(() => {
    if (settingsOpen || !connectionSession || !windowVisible) return;
    if (nav !== "overview" && !(nav === "activity" && activityTab === "connections")) return;
    void pollConnections();
    const id = setInterval(pollConnections, nav === "activity" ? 1500 : 4000);
    return () => {
      clearInterval(id);
      pendingConnections.current = null;
    };
  }, [connectionSession, nav, activityTab, settingsOpen, windowVisible, pollConnections]);

  useEffect(() => {
    if (settingsOpen || !connectionSession || !windowVisible || nav !== "activity" || activityTab !== "logs") return;
    logsVisible.current = true;
    let cancelled = false;
    const generation = logGeneration.current;
    const batch = recentLogs(logQueue.current);
    logQueue.current = [];
    if (batch.length) appendActivityLogs(batch);
    if (!historyLoaded.current) api.getRecentLogs().then((entries) => {
      if (cancelled || generation !== logGeneration.current || connectionSessionRef.current !== connectionSession) return;
      historyLoaded.current = true;
      // The pipe and WebSocket overlap. Only seed the part before live delivery.
      const first = firstLiveLog.current;
      const seed = recentLogs(first === null ? entries : entries.filter(entry => Date.parse(entry.timestamp) < first));
      seedActivityLogs(seed);
    }).catch(() => {});
    return () => {
      cancelled = true;
      logsVisible.current = false;
    };
  }, [connectionSession, nav, activityTab, settingsOpen, windowVisible]);

  const handleStartProfile = useCallback(
    async (id: string, enableProxy = true) => {
      if (busyRef.current) return;
      if (snapshotRef.current.tun.status === "active" || snapshotRef.current.tun.status === "residual_detected") {
        notify(tr("请先关闭 TUN 再切换配置。"));
        return;
      }
      busyRef.current = true;
      setBusy(true);
      try {
        let snap = await api.startProfile(id);
        setSnapshot(snap);
        if (enableProxy && snap.kernel_ready && !snap.traffic_routed && snap.system_proxy.status === "disabled") {
          try {
            snap = await api.enableSystemProxy([]);
            setSnapshot(snap);
            await refreshData();
            notify(tr("sing-box 已启动并自动接管 macOS 系统代理"));
            return;
          } catch (proxyErr) {
            await refreshData();
            notify(
              tr(isWindows ? "sing-box 已启动，系统代理接管失败。请在「流量接管」中重试。{0}" : "sing-box 内核已启动，但接管系统代理未完成：{0}（可手动开启系统代理或 TUN）", formatError(proxyErr)),
            );
            return;
          }
        }
        await refreshData();
        notify(snap.traffic_routed || !enableProxy ? tr("内核已启动") : snap.system_proxy.status === "conflict"
          ? tr("内核已启动。要切换系统代理，请在「流量接管」中打开「代理选项」。")
          : tr("内核已启动，请检查系统代理状态"));
      } catch (e) {
        if ((e as { stage?: string })?.stage === "MixedPortInUse") {
          const failed = await api.getSnapshot();
          const conflict = failed.last_error?.port_conflict;
          if (enableProxy && conflict?.profile_id === id) setRetryWithProxy(conflict.id);
          setSnapshot(failed);
        } else {
          notify(formatError(e));
        }
        await refreshData();
      } finally {
        busyRef.current = false;
        setBusy(false);
      }
    },
    [notify, refreshData],
  );

  const handleStopKernel = useCallback(async () => {
    if (busyRef.current) return;
    busyRef.current = true;
    setBusy(true);
    try {
      const snap = await api.stopKernel();
      setSnapshot(snap);
      notify(tr("内核已停止，{0}", recoveryMessage(snap)));
    } catch (e) {
      notify(formatError(e));
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  }, [notify]);

  const handleRestartKernel = useCallback(async () => {
    if (busyRef.current) return;
    busyRef.current = true;
    setBusy(true);
    try {
      setSnapshot(await api.restartKernel());
      await refreshData();
      notify(tr("sing-box 内核已重启并重新编译最新设置"));
    } catch (e) {
      if ((e as { stage?: string })?.stage !== "MixedPortInUse") notify(formatError(e));
      await refreshData();
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  }, [notify, refreshData]);

  const handleToggleSystemProxy = useCallback(async () => {
    if (snapshotRef.current.system_proxy.status === "conflict") {
      setProxyOptionsOpen(true);
      return;
    }
    if (busyRef.current) return;
    busyRef.current = true;
    setBusy(true);
    try {
      if (snapshotRef.current.system_proxy.status === "active") {
        const [snap] = await api.disableSystemProxy();
        setSnapshot(snap);
        notify(recoveryMessage(snap));
      } else {
        setSnapshot(await api.enableSystemProxy([]));
        notify(tr("macOS 系统代理已接管"));
      }
    } catch (e) {
      notify(formatError(e));
      await refreshData();
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  }, [notify, refreshData]);

  const handleToggleTun = useCallback(async () => {
    if (busyRef.current) return;
    busyRef.current = true;
    setBusy(true);
    try {
      if (snapshotRef.current.tun.status === "active" || snapshotRef.current.tun.status === "residual_detected") {
        setSnapshot(await api.disableTun());
        notify(tr("TUN 已停止"));
      } else {
        setSnapshot(await api.enableTun());
        notify(tr("TUN 已激活"));
      }
    } catch (e) {
      handleTunError(e);
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  }, [notify, handleTunError]);

  const handleMode = useCallback(
    async (mode: RoutingMode) => {
      try {
        setSnapshot(await api.setRoutingMode(mode));
      } catch (e) {
        notify(formatError(e));
      }
    },
    [notify],
  );
  const handleRuleMode = useCallback(() => handleMode("rule"), [handleMode]);

  const handlePanic = async () => {
    if (resettingNetwork) return;
    setResettingNetwork(true);
    setResetError(null);
    try {
      setSnapshot(await api.panicReset());
      window.dispatchEvent(new Event("nodalroute:protection-updated"));
      setPanicOpen(false);
      afterResetRef.current?.();
      afterResetRef.current = undefined;
      notify(tr("已还原系统网络"));
    } catch (error) {
      setResetError(formatError(error));
    } finally {
      setResettingNetwork(false);
    }
  };

  const applyProxyChoice = async (choice: "keep" | "takeover") => {
    if (snapshotRef.current.system_proxy.status !== "conflict") return;
    const keep = choice === "keep";
    const snap = keep ? await api.abandonSystemProxyConflict() : await api.enableSystemProxy([]);
    setSnapshot(snap);
    setProxyOptionsOpen(false);
    notify(keep ? tr("已保留当前系统代理设置") : tr("NodalRoute 已接管系统代理"));
  };

  const handleDownloadKernel = useCallback(async () => {
    setDownloadingKernel(true);
    notify(tr("正在从 GitHub 下载官方 sing-box 内核，请稍候..."));
    try {
      const rec = await api.downloadLatestKernel(snapshotRef.current.kernel_ready);
      await refreshData();
      notify(tr("官方 sing-box v{0} 下载并校验完成，已自动激活", rec.version));
    } catch (e) {
      notify(formatError(e));
    } finally {
      setDownloadingKernel(false);
    }
  }, [notify, refreshData]);

  const activeNavMeta = navItems.find((i) => i.key === nav) ?? navItems[0];
  const toolbarRef = useRef<HTMLDivElement>(null);

  const handleToolbarKeyDown = useCallback((e: React.KeyboardEvent<HTMLDivElement>) => {
    if ("focusGroup" in HTMLElement.prototype) return;
    const bar = toolbarRef.current;
    if (!bar) return;
    if (!["ArrowRight", "ArrowLeft", "Home", "End"].includes(e.key)) return;
    const items = Array.from(bar.querySelectorAll<HTMLButtonElement>("button:not(:disabled)"));
    if (items.length === 0) return;
    const idx = items.indexOf(document.activeElement as HTMLButtonElement);
    if (idx < 0) return;
    const next =
      e.key === "Home"
        ? 0
        : e.key === "End"
          ? items.length - 1
          : (idx + (e.key === "ArrowRight" ? 1 : -1) + items.length) % items.length;
    e.preventDefault();
    items[next].focus({ preventScroll: true });
  }, []);

  return (
    <DesktopLayout>
      {/* Keep the current workspace mounted across visits to preferences. */}
      {/* Full-Height Apple macOS Sequoia Frosted Sidebar (Continuous Vertical Divider, Zero Horizontal Cut) */}
      <aside className={settingsOpen ? "hidden" : "hig-sidebar flex shrink-0 flex-col border-r hig-hairline"}>
        <SidebarVersion update={update} onOpen={() => showSettings("updates")} />

        <div className="flex min-h-0 flex-1 flex-col justify-between px-2.5 pb-2.5 pt-1">
          <nav className="space-y-0.5">
            {navItems.map((item) => {
              const active = nav === item.key;
              return (
                <button
                  key={item.key}
                  onClick={() => {
                    if (item.key === "buddies" && active && buddy) choose(buddy.id);
                    else goTab(item.key);
                  }}
                  aria-keyshortcuts={`${modifier}+${item.kbd.slice(1)}`}
                  aria-current={active ? "page" : undefined}
                  className={`flex h-8 w-full items-center justify-between rounded-lg px-2.5 text-[13px] font-medium transition ${
                    active
                      ? "bg-[var(--ds-accent-fill)] text-[var(--ds-on-accent)]"
                      : "text-[var(--ds-text-primary)] hover:bg-black/5 dark:hover:bg-white/8"
                  }`}
                >
                  <span className="flex items-center gap-2.5">
                    {item.icon}
                    {tr(item.label)}
                    {item.key === "proxies" && selfHostedAttention && (
                      <span role="img" aria-label={tr("自建服务器存在异常")} className="size-1.5 rounded-full bg-[var(--ds-red)]" />
                    )}
                    {item.key === "exit" && protection.attention && (
                      <span aria-label={tr("出口需要关注")} className="size-1.5 rounded-full bg-[var(--ds-amber)]" />
                    )}
                  </span>
                  <span
                    className={`mono text-[10px] transition-opacity ${
                      showKeycaps ? "opacity-80" : "opacity-0"
                    }`}
                  >
                    {shortcut(item.kbd)}
                  </span>
                </button>
              );
            })}
          </nav>

          <div className="space-y-2">
            {update.availableVersion &&
              <button type="button" onClick={() => showSettings("updates")}
                className="flex h-8 w-full items-center gap-2 rounded-lg px-2.5 text-[12px] font-medium text-[var(--ds-accent)] hover:bg-[var(--ds-row-hover)]">
                <ArrowDownCircle className="size-4 shrink-0" aria-hidden />
                <span className="truncate">{update.status?.phase === "ready"
                  ? tr("安装 {0}", update.availableVersion) : tr("更新 {0}", update.availableVersion)}</span>
              </button>}
            <div className="rounded-xl border hig-hairline bg-[var(--ds-surface)]/55 px-2.5 py-2 text-[11px]">
              <div className="mb-1 flex items-center gap-2">
                <SidebarLogo onReveal={reveal} />
                <span aria-hidden="true" className="text-[13px] font-semibold tracking-[-0.015em]">
                  NodalRoute
                </span>
              </div>
              <div className="flex items-center gap-1.5 font-medium">
                <span
                  className={`h-2 w-2 shrink-0 rounded-full ${
                    snapshot.tun_issue ? "bg-[var(--ds-amber)]" : connectionSession
                      ? "bg-[var(--ds-green)]"
                      : "bg-[var(--ds-text-secondary)]/50"
                  }`}
                />
                <span className="truncate">
                  {snapshot.kernel.status === "running"
                    ? `v${snapshot.kernel.kernel_version.replace(/^sing-box\s+/i, "").replace(/^v/i, "")}`
                    : snapshot.tun.status === "active" ? runtimeTitle(snapshot) : tr("待机")}
                </span>
              </div>
              <div className="mt-1.5 flex items-center gap-1.5 text-[10px]">
                <span
                  className={`rounded px-1.5 py-0.5 ${
                    snapshot.system_proxy.status === "active" && !!connectionSession
                      ? "bg-[var(--ds-green)]/15 text-[var(--ds-green)]"
                      : "bg-black/5 text-[var(--ds-text-secondary)] dark:bg-white/8"
                  }`}
                >
                  {tr("系统代理")}
                </span>
                {!isWindows && <span
                  className={`rounded px-1.5 py-0.5 ${
                    snapshot.tun.status === "active" && !snapshot.tun_issue
                      ? "bg-[var(--ds-green)]/15 text-[var(--ds-green)]"
                      : "bg-black/5 text-[var(--ds-text-secondary)] dark:bg-white/8"
                  }`}
                >
                  TUN
                </span>}
              </div>
            </div>

            <button
              ref={settingsButton}
              onClick={openSettings}
              aria-keyshortcuts={modifier + "+,"}
              className="flex h-8 w-full items-center justify-between rounded-lg px-2.5 text-[13px] font-medium text-[var(--ds-text-secondary)] hover:bg-black/5 hover:text-[var(--ds-text-primary)] dark:hover:bg-white/8"
            >
              <span className="flex items-center gap-2.5">
                <Settings className="h-4 w-4" />
                {tr("偏好设置")}
              </span>
              <span className={`mono text-[10px] ${showKeycaps ? "opacity-80" : "opacity-0"}`}>
                {shortcut("⌘,")}
              </span>
            </button>
          </div>
        </div>
      </aside>

      {/* Right Detail Canvas: Seamless Borderless Toolbar + Keep-Alive Workspaces */}
      <div className={settingsOpen ? "hidden" : "flex min-w-0 flex-1 flex-col"}>
        <header
          data-tauri-drag-region
          className="flex h-[48px] shrink-0 items-center justify-between gap-4 px-6"
        >
          <div data-tauri-drag-region className="flex min-w-0 items-center gap-2.5">
            <span className="pointer-events-none truncate text-[13.5px] font-semibold tracking-[-0.01em] text-[var(--ds-text-primary)]/90">
              {tr(activeNavMeta.label)}
            </span>
            {connectionSession && (
              <>
                <span
                  aria-hidden="true"
                  className="pointer-events-none text-[var(--ds-text-secondary)]/45"
                >
                  ·
                </span>
                {windowVisible && <HeaderTelemetryPill />}
              </>
            )}
          </div>

          <div
            ref={toolbarRef}
            role="toolbar"
            aria-label={tr("窗口工具栏")}
            {...({ focusgroup: "toolbar wrap" } as Record<string, string>)}
            onKeyDown={handleToolbarKeyDown}
            className="flex shrink-0 items-center gap-1"
          >
            <div role="group" aria-label={tr("快捷工具")} className="flex items-center gap-1">
              <button
                type="button"
                onClick={() => setCmdOpen(true)}
                aria-keyshortcuts={modifier + "+K"}
                title={tr("打开命令面板 (⌘K)")}
                className="hig-toolbar-search mr-1"
              >
                <Search aria-hidden="true" className="h-[13px] w-[13px] opacity-80" />
                <span>{tr("搜索")}</span>
                <kbd className="mono ml-1 rounded bg-black/6 px-1 py-0.5 text-[10px] leading-none text-[var(--ds-text-secondary)] dark:bg-white/10">
                  {shortcut("⌘K")}
                </kbd>
              </button>

              <button
                type="button"
                onClick={toggleHideIp}
                aria-pressed={hideIp}
                aria-label={tr("隐藏公网 IP")}
                title={hideIp ? tr("公网 IP 已脱敏（点击恢复显示）") : tr("隐藏公网 IP（截图保护）")}
                className="hig-toolbar-btn"
              >
                {hideIp ? (
                  <EyeOff aria-hidden="true" className="h-[15px] w-[15px]" />
                ) : (
                  <Eye aria-hidden="true" className="h-[15px] w-[15px]" />
                )}
              </button>

              <NotificationHistoryButton />
            </div>

            <span role="separator" aria-orientation="vertical" className="hig-toolbar-sep" />

            <div role="group" aria-label={tr("紧急恢复")} className="flex items-center">
              <button
                type="button"
                onClick={() => requestPanicReset()}
                aria-label={tr("还原系统网络")}
                title={tr("Panic Reset：紧急还原系统代理并清理异常状态")}
                className="hig-toolbar-btn hig-toolbar-btn-danger"
              >
                <RotateCcw aria-hidden="true" className="h-[14px] w-[14px]" />
                <span className="text-[11.5px]">{tr("还原网络")}</span>
              </button>
            </div>
          </div>
        </header>

        {/* Keep-Alive Workspaces */}
        <main className="@container min-h-0 flex-1 overflow-hidden select-text">
          <div className={nav === "overview" ? `overview-scroll ${pageScrollClass}` : "hidden"}>
            <ErrorBoundary scope="overview">
              <OverviewPage
                active={nav === "overview" && !settingsOpen}
                windowVisible={windowVisible}
                snapshot={snapshot}
                profiles={profiles}
                busy={busy}
                downloadingKernel={downloadingKernel}
                hideIp={hideIp}
                onToggleHideIp={toggleHideIp}
                onStartProfile={handleStartProfile}
                onStopKernel={handleStopKernel}
                onRestartKernel={handleRestartKernel}
                onToggleSystemProxy={handleToggleSystemProxy}
                onToggleTun={handleToggleTun}
                onModeChange={handleMode}
                onPanicReset={confirmPanicReset}
                onPortConflict={clearDismissedPort}
                onDownloadKernel={handleDownloadKernel}
                onGoProfiles={goSubscriptions}
                onGoDiagnostics={openDiagnostics}
                onGoDoctor={openDoctor}
                localNetSummary={localNetSummary}
                tailscaleSummary={tailscaleSummary}
                stealthSummary={stealthSummary}
                onGoLocalNetwork={isWindows ? undefined : openLocalNetwork}
              />
            </ErrorBoundary>
          </div>

          <Suspense fallback={<PageLoadingFallback />}>
            {visitedTabs.proxies && (
              <div className={nav === "proxies" ? pageScrollClass : "hidden"}>
                <ErrorBoundary scope="proxies">
                  <ProxiesPage
                    visible={nav === "proxies" && windowVisible && !settingsOpen}
                    waitingPort={waitingPort}
                    kernelReady={!!connectionSession}
                    session={connectionSession}
                    routingMode={snapshot.routing_mode}
                    activeProfileId={snapshot.active_profile_id ?? profiles[0]?.id ?? null}
                    hasKernel={kernels.length > 0}
                    busy={busy}
                    downloadingKernel={downloadingKernel}
                    hideIp={hideIp}
                    onStartProfile={handleStartProfile}
                    onDownloadKernel={handleDownloadKernel}
                    onOpenSettings={openManualKernel}
                    onGoSubscriptions={goSubscriptions}
                    onNotify={notify}
                  />
                </ErrorBoundary>
              </div>
            )}

            {visitedTabs.subscriptions && (
              <div className={nav === "subscriptions" ? pageScrollClass : "hidden"}>
                <ErrorBoundary scope="subscriptions">
                  <SubscriptionsPage
                    hasKernel={kernels.some(k => k.id === snapshot.active_kernel_id)}
                    offerProxy={snapshot.system_proxy.status === "disabled" && !snapshot.traffic_routed}
                    busy={busy}
                    inUse={snapshot.kernel_ready || snapshot.tun.status === "active"}
                    profiles={profiles}
                    activeProfileId={snapshot.active_profile_id}
                    onRefreshData={refreshData}
                    onStartProfile={handleStartProfile}
                    onInspectProfile={inspectProfile}
                    onNotify={notify}
                  />
                </ErrorBoundary>
              </div>
            )}

            {visitedTabs.overrides && (
              <div className={nav === "overrides" ? pageScrollClass : "hidden"}>
                <ErrorBoundary scope="overrides">
                  <OverridesPage
                    visible={nav === "overrides" && windowVisible && !settingsOpen}
                    profiles={profiles}
                    activeProfileId={snapshot.active_profile_id}
                    inspectTarget={inspectTarget}
                    overrides={overrides}
                    onRefreshData={refreshData}
                    onNotify={notify}
                  />
                </ErrorBoundary>
              </div>
            )}

            {visitedTabs.diagnostics && (
              <div className={nav === "diagnostics" ? pageScrollClass : "hidden"}>
                <ErrorBoundary scope="diagnostics">
                  <DiagnosticsPage
                    active={nav === "diagnostics" && !settingsOpen}
                    visible={nav === "diagnostics" && windowVisible && !settingsOpen}
                    hideIp={hideIp}
                    onToggleHideIp={toggleHideIp}
                    activeProfileId={snapshot.active_profile_id ?? profiles[0]?.id ?? null}
                    initialSection={probeSectionReq}
                    initialServiceId={probeServiceReq}
                    navNonce={activityNavNonce}
                    onSnapshotUpdate={setSnapshot}
                    onNotify={notify}
                  />
                </ErrorBoundary>
              </div>
            )}

            {visitedTabs.local && (
              <div className={nav === "local" ? pageScrollClass : "hidden"}>
                <ErrorBoundary scope="local">
                  <LocalNetworkPage
                    onFlushDns={requestDnsFlush}
                    tunActive={snapshot.tun.status !== "disabled"}
                    hideIp={hideIp}
                    initialTab={localTabReq}
                    navNonce={localNavNonce}
                    onSnapshotUpdate={setSnapshot}
                    onNotify={notify}
                  />
                </ErrorBoundary>
              </div>
            )}

            {nav === "exit" && (
              <div className={pageScrollClass}>
                <ErrorBoundary scope="exit">
                  <ExitProtectionPage visible={windowVisible && !settingsOpen} protection={protection} snapshot={snapshot}
                    hideIp={hideIp} onRules={handleRuleMode} onProxies={goProxies}
                    onOverview={goOverview} />
                </ErrorBoundary>
              </div>
            )}

            {visitedTabs.buddies && buddy && (
              <div className={nav === "buddies" ? pageScrollClass : "hidden"}>
                <ErrorBoundary scope="buddies">
                  <BuddiesPage buddy={buddy.id} pats={buddy.pats} onChoose={choose} />
                </ErrorBoundary>
              </div>
            )}

            {visitedTabs.activity && (
              <div className={nav === "activity" ? "h-full min-w-0 px-6 pt-2 pb-4" : "hidden"}>
                <ErrorBoundary scope="activity">
                  <ActivityPage
                    routingMode={snapshot.routing_mode}
                    active={nav === "activity" && !settingsOpen}
                    visible={nav === "activity" && windowVisible && !settingsOpen}
                    session={connectionSession}
                    onSnapshotUpdate={setSnapshot}
                    profiles={profiles}
                    activeProfileId={snapshot.active_profile_id}
                    hideIp={hideIp}
                    onToggleHideIp={toggleHideIp}
                    onRefresh={pollConnections}
                    onTabChange={setActivityTab}
                    requestedSubtab={doctorRequest ? "doctor" : undefined}
                    navNonce={doctorRequest}
                    onClearLogs={clearLogs}
                    onPanicReset={requestPanicReset}
                    onNotify={notify}
                  />
                </ErrorBoundary>
              </div>
            )}

            {visitedTabs.traffic && (
              <div className={nav === "traffic" ? pageScrollClass : "hidden"}>
                <ErrorBoundary scope="traffic">
                  <TrafficPage
                    visible={nav === "traffic" && windowVisible && !settingsOpen}
                    running={!!connectionSession}
                    onNotify={notify}
                  />
                </ErrorBoundary>
              </div>
            )}
          </Suspense>
        </main>
      </div>

      {settingsEntry && (
        <ErrorBoundary scope="settings">
          <Suspense fallback={<PageLoadingFallback />}>
            <SettingsPage
              hideIp={hideIp}
              entry={settingsEntry}
              update={update}
              snapshot={snapshot}
              onProxyOptions={openProxyOptions}
              onOverview={closeSettingsAndGoOverview}
              appBusy={busy || downloadingKernel || resettingNetwork}
              kernels={kernels}
              profiles={profiles}
              activeKernelId={snapshot.active_kernel_id}
              downloadingKernel={downloadingKernel}
              onDownloadKernel={handleDownloadKernel}
              onClose={closeSettings}
              onRefreshData={refreshData}
              onNotify={notify}
            />
          </Suspense>
        </ErrorBoundary>
      )}

      <CommandPalette
        open={cmdOpen}
        onClose={closeCmd}
        items={useMemo<CommandPaletteItem[]>(
          () => [
            ...navItems.map((item) => ({
              id: `nav-${item.key}`,
              section: tr("页面导航"),
              label: tr("前往 {0}", tr(item.label)),
              keywords: item.key,
              shortcut: shortcut(item.kbd),
              icon: item.icon,
              run: () => goTab(item.key),
            })),
            {
              id: "mode-rule",
              section: tr("VPN 快捷控制"),
              label: tr("切换分流模式：规则分流 (Rule)"),
              keywords: tr("vpn mode rule 分流"),
              run: () => handleMode("rule"),
            },
            {
              id: "mode-global",
              section: tr("VPN 快捷控制"),
              label: tr("切换分流模式：全局代理 (Global)"),
              keywords: tr("vpn mode global 全局"),
              run: () => handleMode("global"),
            },
            {
              id: "mode-direct",
              section: tr("VPN 快捷控制"),
              label: tr("切换分流模式：全局直连 (Direct)"),
              keywords: tr("vpn mode direct 直连"),
              run: () => handleMode("direct"),
            },
            {
              id: "toggle-sysproxy",
              section: tr("VPN 快捷控制"),
              label: tr("切换 macOS 系统代理"),
              keywords: tr("system proxy sysproxy 系统代理"),
              run: () => handleToggleSystemProxy(),
            },
            {
              id: "toggle-tun",
              section: tr("VPN 快捷控制"),
              label: tr("切换 TUN 虚拟网卡增强"),
              keywords: tr("tun utun 虚拟网卡"),
              run: () => handleToggleTun(),
            },
            {
              id: "copy-proxy-env",
              section: tr("VPN 快捷控制"),
              label: isWindows ? tr("复制 PowerShell 代理环境变量") : tr("复制终端代理环境变量 (export https_proxy / all_proxy)"),
              keywords: tr("env export proxy clipboard 环境变量 复制"),
              run: () => {
                api
                  .copyProxyEnvVars()
                  .then((cmd) => notify(tr("已复制终端代理环境变量：\n{0}", cmd)))
                  .catch((e) => notify(formatError(e)));
              },
            },
            {
              id: "local-tailscale",
              section: tr("本地网络与 Tailscale"),
              label: tr("打开 Tailscale 组网与 Exit Node 控制"),
              keywords: "tailscale tailnet magicdns exit node",
              run: () => openLocalNetwork("tailscale"),
            },
            {
              id: "local-sockets",
              section: tr("本地网络与 Tailscale"),
              label: tr("查看本机监听端口与进程防火墙"),
              keywords: tr("port lsof socket process firewall 端口 进程"),
              run: () => openLocalNetwork("sockets"),
            },
            {
              id: "local-radar",
              section: tr("本地网络与 Tailscale"),
              label: tr("扫描局域网设备雷达 (ARP / Bonjour)"),
              keywords: tr("lan arp bonjour mdns radar 局域网"),
              run: () => openLocalNetwork("radar"),
            },
            {
              id: "local-stealth",
              section: tr("本地网络与 Tailscale"),
              label: tr("本机隐身体检与链路侦查箱 (TLS / DNS / Traceroute)"),
              keywords: tr("stealth firewall tls dns traceroute 防火墙 隐身"),
              run: () => openLocalNetwork("stealth"),
            },
            {
              id: "cmd-flush-dns",
              section: tr("本地网络与 Tailscale"),
              label: tr("刷新系统 DNS 解析缓存 (Flush DNS)"),
              keywords: tr("flush dns cache dscacheutil ipconfig 刷新缓存"),
              run: requestDnsFlush,
            },
            {
              id: "cmd-init-ai-dev",
              section: tr("本地网络与 Tailscale"),
              label: tr("一键初始化网络：AI 隐私开发栈 (Claude/GPT/Gemini/Antigravity)"),
              keywords: tr("init preset ai dev network claude gpt gemini antigravity 初始化"),
              run: () => {
                api
                  .applyNetworkInitPreset("ai_dev")
                  .then((snap) => {
                    setSnapshot(snap);
                    notify(tr("已保存「{0}」网络预设。", tr("AI 隐私开发栈")));
                  })
                  .catch((e) => notify(formatError(e)));
              },
            },
            {
              id: "diag-ai",
              section: tr("出口与 AI 实证体检"),
              label: tr("查看网络 · Claude · GPT · Gemini · Antigravity 5 层实证评分"),
              keywords: tr("claude gpt openai gemini antigravity agy ai score 评分"),
              run: () => openDiagnostics("ai"),
            },
            {
              id: "diag-exit",
              section: tr("出口与 AI 实证体检"),
              label: tr("出口 IP 与分流验证"),
              keywords: tr("exit ip split tunnel 出口"),
              run: () => openDiagnostics("exit"),
            },
            {
              id: "diag-cf",
              section: tr("出口与 AI 实证体检"),
              label: tr("Cloudflare 边缘节点与带宽测速"),
              keywords: tr("cloudflare speedtest 测速"),
              run: () => openDiagnostics("cloudflare"),
            },
            {
              id: "diag-leaks",
              section: tr("出口与 AI 实证体检"),
              label: tr("DNS 与 UDP/STUN 泄露检测"),
              keywords: tr("dns udp stun leak 泄露"),
              run: () => openDiagnostics("leaks"),
            },
            {
              id: "open-settings",
              section: tr("系统与应急"),
              label: tr("打开偏好设置"),
              keywords: tr("settings preferences 设置"),
              shortcut: shortcut("⌘,"),
              run: openSettings,
            },
            {
              id: "open-app-updates",
              section: tr("系统与应急"),
              label: tr("应用更新"),
              keywords: "NodalRoute updates version 升级 检查更新 版本",
              run: () => showSettings("updates"),
            },
            {
              id: "toggle-hide-ip",
              section: tr("系统与应急"),
              label: hideIp ? tr("显示公网 IP 地址") : tr("隐私脱敏：隐藏公网 IP"),
              keywords: tr("privacy mask hide ip 隐藏"),
              run: toggleHideIp,
            },
            {
              id: "panic-reset",
              section: tr("系统与应急"),
              label: tr("执行 Panic Reset（强力还原系统网络）"),
              keywords: tr("panic reset restore 还原"),
              danger: true,
              run: () => requestPanicReset(),
            },
          ].filter(item => !isWindows || (item.id !== "toggle-tun" && !item.id.startsWith("local-"))),
          [
            language,
            navItems,
            handleMode,
            requestPanicReset,
            requestDnsFlush,
            handleToggleSystemProxy,
            handleToggleTun,
            hideIp,
            openDiagnostics,
            openLocalNetwork,
            openSettings,
            showSettings,
            toggleHideIp,
          ],
        )}
      />

      {portConflict?.profile_id && portConflict.id !== dismissedPort && !busy && !tunConfirmation && (
        <PortConflictSheet key={portConflict.id} conflict={portConflict}
          onClose={() => dismissPort(portConflict.id)}
          onEdit={() => { dismissPort(portConflict.id); showSettings("connection"); }}
          onRetry={() => {
            dismissPort(portConflict.id);
            if (portConflict.tun) void handleToggleTun();
            else if (portConflict.profile_id) void handleStartProfile(portConflict.profile_id, retryWithProxy === portConflict.id);
          }}
        />
      )}

      {tunConfirmation && (
        <ConfirmSheet
          title={tr("仍要启动 TUN？")}
          message={tunConfirmation + " " + tr("请先在 Tailscale 中确认未使用出口节点，否则可能导致网络中断。继续时会重新检查，仅本次允许在状态未知时启动。")}
          action={tr("仅本次继续")}
          onCancel={() => setTunConfirmation(null)}
          onConfirm={async () => {
            try {
              setSnapshot(await api.enableTun(true));
              notify(tr("TUN 已激活"));
            } catch (error) {
              notify(formatError(error));
            }
          }}
        />
      )}

      {flushDnsOpen && (
        <ConfirmSheet
          title={tr("刷新系统 DNS 缓存？")}
          message={tr("这会清除所有应用共用的系统解析缓存。下次连接时可能需要重新解析域名。")}
          action={tr("刷新 DNS 缓存")}
          destructive={false}
          onCancel={() => setFlushDnsOpen(false)}
          onConfirm={async () => {
            const result = await api.flushSystemDnsCache();
            if (!result.ok) throw new Error(result.summary);
            notify(result.summary);
          }}
        />
      )}

      {proxyOptionsOpen && snapshot.system_proxy.status === "conflict" && (
        <ProxyOptionsSheet
          summary={proxyChangeSummary(snapshot.system_proxy.conflicts)}
          kernelReady={!!connectionSession}
          onClose={() => setProxyOptionsOpen(false)}
          onApply={applyProxyChoice}
        />
      )}

      <AppleSheet
        open={panicOpen}
        title={tr("还原系统网络？")}
        dismissOnBackdrop={false}
        onClose={() => { if (!resettingNetwork) setPanicOpen(false); }}
        footer={
          <>
            <button type="button" disabled={resettingNetwork} onClick={() => setPanicOpen(false)}
              className="rounded-lg border hig-hairline px-3.5 py-1.5 text-xs font-medium">
              {tr("取消")}
            </button>
            <button type="button" disabled={resettingNetwork} onClick={handlePanic}
              className="rounded-lg bg-[var(--ds-red)] px-3.5 py-1.5 text-xs font-medium text-white disabled:opacity-50">
              {resettingNetwork ? tr("正在还原…") : tr("还原网络")}
            </button>
          </>
        }
      >
        <p className="text-[13px]">{isWindows ? tr("将关闭 Windows 系统代理，包括其他工具配置的代理。") : tr("关闭 macOS 系统代理并停止 NodalRoute 的 TUN。其他工具配置的系统代理也可能被关闭。")}</p>
        {resetError && <p role="alert" className="mt-3 text-[13px] text-[var(--ds-red)]">{resetError}</p>}
      </AppleSheet>

      <AccessPrompts />
      <ToastViewport />
    </DesktopLayout>
  );
}
