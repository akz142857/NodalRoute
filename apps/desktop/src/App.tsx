import React, { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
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
} from "lucide-react";
import { api, formatBytes, formatError } from "./api";
import type {
  ConnectionsSnapshot,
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
import { OverviewPage } from "./pages/OverviewPage";
import type { LocalNetTab } from "./pages/LocalNetworkPage";
import type { ProbeSection } from "./components/NetworkProbePanel";
import type { AiServiceId } from "./components/AiServiceDetailView";
import { CommandPalette, type CommandPaletteItem } from "./components/CommandPalette";
import { NotificationHistoryButton, ToastViewport } from "./components/ToastViewport";
import { pushToast } from "./toastStore";
import { disposeEvalStore, initEvalStore } from "./evalStore";
import {
  pushMemorySample,
  pushTrafficSample,
  resetTelemetryStore,
  useTelemetry,
} from "./telemetryStore";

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
const SettingsModal = lazy(() =>
  import("./components/SettingsModal").then((m) => ({ default: m.SettingsModal })),
);

const HeaderTelemetryPill: React.FC = React.memo(() => {
  const { downPerSec, upPerSec, memoryBytes } = useTelemetry();
  return (
    <span className="mono pointer-events-none text-[11px] text-[var(--ds-text-secondary)]">
      ↓{formatBytes(downPerSec)}/s · ↑{formatBytes(upPerSec)}/s
      {memoryBytes > 0 ? ` · ${formatBytes(memoryBytes)}` : ""}
    </span>
  );
});

const SidebarMemoryPill: React.FC = React.memo(() => {
  const { memoryBytes } = useTelemetry();
  if (memoryBytes <= 0) return null;
  return (
    <span className="mono text-[10px] text-[var(--ds-text-secondary)]">
      {formatBytes(memoryBytes)}
    </span>
  );
});

const PageLoadingFallback = (
  <div className="flex h-40 items-center justify-center text-xs text-[var(--ds-text-secondary)]">
    加载工作区中...
  </div>
);

type NavKey =
  | "overview"
  | "proxies"
  | "subscriptions"
  | "overrides"
  | "diagnostics"
  | "local"
  | "activity";

const DEFAULT_SNAPSHOT: RuntimeSnapshot = {
  kernel: { status: "stopped" },
  system_proxy: { status: "disabled" },
  tun: { status: "disabled" },
  routing_mode: "rule",
  active_profile_id: null,
  active_kernel_id: null,
  kernel_ready: false,
  traffic_routed: false,
  last_error: null,
  updated_at: "",
};

const MAX_LOGS = 400;

export default function App() {
  const [nav, setNav] = useState<NavKey>("overview");
  const [visitedTabs, setVisitedTabs] = useState<Record<NavKey, boolean>>({
    overview: true,
    proxies: false,
    subscriptions: false,
    overrides: false,
    diagnostics: false,
    local: false,
    activity: false,
  });
  const goTab = useCallback((next: NavKey) => {
    setNav(next);
    setVisitedTabs((prev) => (prev[next] ? prev : { ...prev, [next]: true }));
  }, []);
  const [snapshot, setSnapshot] = useState<RuntimeSnapshot>(DEFAULT_SNAPSHOT);
  const [profiles, setProfiles] = useState<ProfileMeta[]>([]);
  const [overrides, setOverrides] = useState<OverrideLayer[]>([]);
  const [kernels, setKernels] = useState<KernelVersionRecord[]>([]);
  const [inspectTargetId, setInspectTargetId] = useState<string | null>(null);

  const [conns, setConns] = useState<ConnectionsSnapshot>({
    download_total: 0,
    upload_total: 0,
    connections: [],
  });
  const [logs, setLogs] = useState<LogEntry[]>([]);

  const [busy, setBusy] = useState(false);
  const [downloadingKernel, setDownloadingKernel] = useState(false);
  const [cmdOpen, setCmdOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [showKeycaps, setShowKeycaps] = useState(false);
  const [hideIp, setHideIp] = useState<boolean>(() => {
    try {
      return localStorage.getItem("nodalroute_hide_ip") === "1";
    } catch {
      return false;
    }
  });
  const [probeSectionReq, setProbeSectionReq] = useState<ProbeSection | undefined>(undefined);
  const [probeServiceReq, setProbeServiceReq] = useState<AiServiceId | null>(null);
  const [localTabReq, setLocalTabReq] = useState<LocalNetTab | undefined>(undefined);
  const [localNavNonce, setLocalNavNonce] = useState(0);
  const [localNetSummary, setLocalNetSummary] = useState<LocalNetworkSnapshot | null>(null);
  const [tailscaleSummary, setTailscaleSummary] = useState<TailscaleStatusReport | null>(null);
  const [stealthSummary, setStealthSummary] = useState<StealthAuditReport | null>(null);
  const [activityNavNonce, setActivityNavNonce] = useState(0);
  const [windowVisible, setWindowVisible] = useState<boolean>(() => !document.hidden);
  const windowVisibleRef = useRef<boolean>(!document.hidden);
  const snapshotRef = useRef<RuntimeSnapshot>(snapshot);
  snapshotRef.current = snapshot;
  const cmdHoldTimer = useRef<number | null>(null);

  const notify = useCallback((msg: string) => {
    pushToast(msg);
  }, []);

  const toggleHideIp = useCallback(() => {
    setHideIp((prev) => {
      const next = !prev;
      try {
        localStorage.setItem("nodalroute_hide_ip", next ? "1" : "0");
      } catch {
        // ignore storage failures
      }
      return next;
    });
  }, []);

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

  const openSettings = useCallback(() => setSettingsOpen(true), []);
  const closeSettings = useCallback(() => setSettingsOpen(false), []);
  const closeCmd = useCallback(() => setCmdOpen(false), []);
  const goSubscriptions = useCallback(() => goTab("subscriptions"), [goTab]);
  const clearLogs = useCallback(() => setLogs([]), []);
  const inspectProfile = useCallback(
    (id: string) => {
      setInspectTargetId(id);
      goTab("overrides");
    },
    [goTab],
  );

  const refreshData = useCallback(async () => {
    const [s, p, o, k] = await Promise.allSettled([
      api.getSnapshot(),
      api.listProfiles(),
      api.listOverrides(),
      api.listKernels(),
    ]);
    if (s.status === "fulfilled") setSnapshot(s.value);
    if (p.status === "fulfilled") setProfiles(p.value);
    if (o.status === "fulfilled") setOverrides(o.value);
    if (k.status === "fulfilled") setKernels(k.value);
  }, []);

  useEffect(() => {
    refreshData();
    initEvalStore({ enableBootFallback: true });
    let unSnap: (() => void) | undefined;
    let unTel: (() => void) | undefined;
    let unNav: (() => void) | undefined;

    // Single-pass boot hydration for local/Tailscale/stealth bundle (0 duplicate spawns)
    api
      .getLocalOverviewBundle()
      .then((bundle) => {
        setLocalNetSummary(bundle.local_net);
        setTailscaleSummary(bundle.tailscale);
        setStealthSummary(bundle.stealth);
      })
      .catch(() => {});

    api
      .onSnapshot((snap) => setSnapshot(snap))
      .then((fn) => {
        unSnap = fn;
      })
      .catch(() => {});

    api
      .onNavigate((tab) => {
        const valid: NavKey[] = [
          "overview",
          "proxies",
          "subscriptions",
          "overrides",
          "diagnostics",
          "local",
          "activity",
        ];
        if (valid.includes(tab as NavKey)) {
          goTab(tab as NavKey);
        }
      })
      .then((fn) => {
        unNav = fn;
      })
      .catch(() => {});

    const onVisChange = () => {
      const visible = !document.hidden;
      windowVisibleRef.current = visible;
      setWindowVisible(visible);
    };
    document.addEventListener("visibilitychange", onVisChange);

    api
      .onTelemetry((evt) => {
        if (evt.kind === "traffic") {
          if (!windowVisibleRef.current) return;
          pushTrafficSample(evt.up, evt.down);
        } else if (evt.kind === "memory") {
          if (!windowVisibleRef.current) return;
          pushMemorySample(evt.inuse);
        } else if (evt.kind === "log") {
          setLogs((prev) => [...prev.slice(-(MAX_LOGS - 1)), evt.entry]);
        }
      })
      .then((fn) => {
        unTel = fn;
      })
      .catch(() => {});

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.isComposing || e.keyCode === 229) return;
      if (e.key === "Escape") {
        setCmdOpen(false);
        return;
      }
      if (e.key === "Meta" && !cmdHoldTimer.current) {
        cmdHoldTimer.current = window.setTimeout(() => setShowKeycaps(true), 120);
      }
      if (!e.metaKey) return;

      const lower = e.key.toLowerCase();
      if (lower === "1") {
        e.preventDefault();
        goTab("overview");
      } else if (lower === "2") {
        e.preventDefault();
        goTab("proxies");
      } else if (lower === "3") {
        e.preventDefault();
        goTab("subscriptions");
      } else if (lower === "4") {
        e.preventDefault();
        goTab("overrides");
      } else if (lower === "5") {
        e.preventDefault();
        goTab("diagnostics");
      } else if (lower === "6") {
        e.preventDefault();
        goTab("local");
      } else if (lower === "7") {
        e.preventDefault();
        goTab("activity");
      } else if (lower === "k") {
        e.preventDefault();
        setCmdOpen((v) => !v);
      } else if (e.key === ",") {
        e.preventDefault();
        setSettingsOpen((v) => !v);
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
      if (e.key === "Meta") clearKeycaps();
    };

    window.addEventListener("keydown", onKeyDown);
    window.addEventListener("keyup", onKeyUp);
    window.addEventListener("blur", clearKeycaps);
    return () => {
      unSnap?.();
      unTel?.();
      unNav?.();
      disposeEvalStore();
      clearKeycaps();
      document.removeEventListener("visibilitychange", onVisChange);
      window.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("keyup", onKeyUp);
      window.removeEventListener("blur", clearKeycaps);
    };
  }, []);

  const pollConnections = useCallback(async () => {
    if (!snapshotRef.current.kernel_ready) return;
    const cRes = await api.getConnections().catch(() => null);
    if (cRes) setConns(cRes);
  }, []);

  useEffect(() => {
    if (!snapshot.kernel_ready) {
      setConns({ download_total: 0, upload_total: 0, connections: [] });
      resetTelemetryStore();
      return;
    }
    // Pause background polling completely when window is hidden or user is on static config pages
    if (!windowVisible) return;
    if (nav !== "activity" && nav !== "overview") return;

    pollConnections();
    if (nav === "activity") {
      api.getRecentLogs().then(setLogs).catch(() => {});
    }
    const id = setInterval(pollConnections, nav === "activity" ? 1500 : 4000);
    return () => clearInterval(id);
  }, [snapshot.kernel_ready, nav, windowVisible]);

  const handleStartProfile = useCallback(
    async (id: string) => {
      setBusy(true);
      try {
        let snap = await api.startProfile(id);
        setSnapshot(snap);
        if (snap.kernel_ready && !snap.traffic_routed) {
          try {
            snap = await api.enableSystemProxy([]);
            setSnapshot(snap);
            await refreshData();
            notify("sing-box 已启动并自动接管 macOS 系统代理");
            return;
          } catch (proxyErr) {
            await refreshData();
            notify(
              `sing-box 内核已启动，但接管系统代理未完成：${formatError(proxyErr)}（可手动开启系统代理或 TUN）`,
            );
            return;
          }
        }
        await refreshData();
        notify("sing-box 已启动且自适配就绪");
      } catch (e) {
        notify(formatError(e));
        await refreshData();
      } finally {
        setBusy(false);
      }
    },
    [notify, refreshData],
  );

  const handleStopKernel = useCallback(async () => {
    setBusy(true);
    try {
      setSnapshot(await api.stopKernel());
      notify("内核已停止，系统代理已自动恢复");
    } catch (e) {
      notify(formatError(e));
    } finally {
      setBusy(false);
    }
  }, [notify]);

  const handleRestartKernel = useCallback(async () => {
    setBusy(true);
    try {
      setSnapshot(await api.restartKernel());
      await refreshData();
      notify("sing-box 内核已重启并重新编译最新设置");
    } catch (e) {
      notify(formatError(e));
      await refreshData();
    } finally {
      setBusy(false);
    }
  }, [notify, refreshData]);

  const handleToggleSystemProxy = useCallback(async () => {
    setBusy(true);
    try {
      if (snapshotRef.current.system_proxy.status === "active") {
        const [snap] = await api.disableSystemProxy();
        setSnapshot(snap);
        notify("系统代理已恢复原值");
      } else {
        setSnapshot(await api.enableSystemProxy([]));
        notify("macOS 系统代理已接管");
      }
    } catch (e) {
      notify(formatError(e));
      await refreshData();
    } finally {
      setBusy(false);
    }
  }, [notify, refreshData]);

  const handleToggleTun = useCallback(async () => {
    setBusy(true);
    try {
      if (snapshotRef.current.tun.status === "active") {
        setSnapshot(await api.disableTun());
        notify("TUN 已停止");
      } else {
        setSnapshot(await api.enableTun());
        notify("TUN 已激活");
      }
    } catch (e) {
      notify(formatError(e));
    } finally {
      setBusy(false);
    }
  }, [notify]);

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

  const handlePanic = useCallback(async () => {
    try {
      setSnapshot(await api.panicReset());
      notify("已执行 Panic Reset，系统代理与 TUN 状态已清理");
    } catch (e) {
      notify(formatError(e));
    }
  }, [notify]);

  const handleAbandonConflict = useCallback(async () => {
    try {
      setSnapshot(await api.abandonSystemProxyConflict());
      notify("已放弃代理接管，外部 VPN/代理设置保持不变");
    } catch (e) {
      notify(formatError(e));
    }
  }, [notify]);

  const handleDownloadKernel = useCallback(async () => {
    setDownloadingKernel(true);
    notify("正在从 GitHub 下载官方 sing-box 内核，请稍候...");
    try {
      const rec = await api.downloadLatestKernel(snapshotRef.current.kernel_ready);
      await refreshData();
      notify(`官方 sing-box v${rec.version} 下载并校验完成，已自动激活`);
    } catch (e) {
      notify(formatError(e));
    } finally {
      setDownloadingKernel(false);
    }
  }, [notify, refreshData]);

  const navItems: { key: NavKey; label: string; kbd: string; icon: React.ReactNode }[] = [
    { key: "overview", label: "概览", kbd: "⌘1", icon: <LayoutDashboard className="h-4 w-4" /> },
    { key: "proxies", label: "节点", kbd: "⌘2", icon: <Network className="h-4 w-4" /> },
    { key: "subscriptions", label: "订阅", kbd: "⌘3", icon: <FileText className="h-4 w-4" /> },
    { key: "overrides", label: "覆写", kbd: "⌘4", icon: <Layers className="h-4 w-4" /> },
    { key: "diagnostics", label: "检测", kbd: "⌘5", icon: <ShieldCheck className="h-4 w-4" /> },
    { key: "local", label: "本地网络", kbd: "⌘6", icon: <Radar className="h-4 w-4" /> },
    { key: "activity", label: "活动", kbd: "⌘7", icon: <Activity className="h-4 w-4" /> },
  ];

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
    <div className="flex h-screen select-none bg-[var(--ds-surface)] text-[var(--ds-text-primary)]">
      {/* Full-Height Apple macOS Sequoia Frosted Sidebar (Continuous Vertical Divider, Zero Horizontal Cut) */}
      <aside className="hig-sidebar flex w-[208px] shrink-0 flex-col border-r hig-hairline">
        <div
          data-tauri-drag-region
          className="flex h-[48px] shrink-0 items-center gap-2 pl-[84px] pr-3"
        >
          <img
            src="/nodalroute.svg"
            alt=""
            aria-hidden="true"
            className="pointer-events-none h-[17px] w-[17px] shrink-0"
          />
          <span className="pointer-events-none truncate text-[13.5px] font-semibold tracking-[-0.015em]">
            NodalRoute
          </span>
        </div>

        <div className="flex min-h-0 flex-1 flex-col justify-between px-2.5 pb-2.5 pt-1">
          <nav className="space-y-0.5">
            {navItems.map((item) => {
              const active = nav === item.key;
              return (
                <button
                  key={item.key}
                  onClick={() => goTab(item.key)}
                  aria-keyshortcuts={item.kbd}
                  className={`flex h-8 w-full items-center justify-between rounded-lg px-2.5 text-[13px] font-medium transition ${
                    active
                      ? "bg-[var(--ds-accent-fill)] text-[var(--ds-on-accent)]"
                      : "text-[var(--ds-text-primary)] hover:bg-black/5 dark:hover:bg-white/8"
                  }`}
                >
                  <span className="flex items-center gap-2.5">
                    {item.icon}
                    {item.label}
                  </span>
                  <span
                    className={`mono text-[10px] transition-opacity ${
                      showKeycaps ? "opacity-80" : "opacity-0"
                    }`}
                  >
                    {item.kbd}
                  </span>
                </button>
              );
            })}
          </nav>

          <div className="space-y-2">
            {/* Compact Live Status Pill */}
            <div className="rounded-xl border hig-hairline bg-[var(--ds-surface)]/55 px-2.5 py-2 text-[11px]">
              <div className="flex items-center justify-between">
                <span className="flex items-center gap-1.5 font-medium">
                  <span
                    className={`h-2 w-2 rounded-full ${
                      snapshot.kernel_ready
                        ? "bg-[var(--ds-green)]"
                        : "bg-[var(--ds-text-secondary)]/50"
                    }`}
                  />
                  {snapshot.kernel.status === "running"
                    ? `v${snapshot.kernel.kernel_version.replace(/^sing-box\s+/i, "").replace(/^v/i, "")}`
                    : "待机"}
                </span>
                <SidebarMemoryPill />
              </div>
              <div className="mt-1.5 flex items-center gap-1.5 text-[10px]">
                <span
                  className={`rounded px-1.5 py-0.5 ${
                    snapshot.system_proxy.status === "active"
                      ? "bg-[var(--ds-green)]/15 text-[var(--ds-green)]"
                      : "bg-black/5 text-[var(--ds-text-secondary)] dark:bg-white/8"
                  }`}
                >
                  系统代理
                </span>
                <span
                  className={`rounded px-1.5 py-0.5 ${
                    snapshot.tun.status === "active"
                      ? "bg-[var(--ds-green)]/15 text-[var(--ds-green)]"
                      : "bg-black/5 text-[var(--ds-text-secondary)] dark:bg-white/8"
                  }`}
                >
                  TUN
                </span>
              </div>
            </div>

            <button
              onClick={() => setSettingsOpen(true)}
              aria-keyshortcuts="Meta+,"
              className="flex h-8 w-full items-center justify-between rounded-lg px-2.5 text-[13px] font-medium text-[var(--ds-text-secondary)] hover:bg-black/5 hover:text-[var(--ds-text-primary)] dark:hover:bg-white/8"
            >
              <span className="flex items-center gap-2.5">
                <Settings className="h-4 w-4" />
                偏好设置
              </span>
              <span className={`mono text-[10px] ${showKeycaps ? "opacity-80" : "opacity-0"}`}>
                ⌘,
              </span>
            </button>
          </div>
        </div>
      </aside>

      {/* Right Detail Canvas: Seamless Borderless Toolbar + Keep-Alive Workspaces */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header
          data-tauri-drag-region
          className="flex h-[48px] shrink-0 items-center justify-between gap-4 px-6"
        >
          <div data-tauri-drag-region className="flex min-w-0 items-center gap-2.5">
            <span className="pointer-events-none truncate text-[13.5px] font-semibold tracking-[-0.01em] text-[var(--ds-text-primary)]/90">
              {activeNavMeta.label}
            </span>
            {snapshot.kernel_ready && (
              <>
                <span
                  aria-hidden="true"
                  className="pointer-events-none text-[var(--ds-text-secondary)]/45"
                >
                  ·
                </span>
                <HeaderTelemetryPill />
              </>
            )}
          </div>

          <div
            ref={toolbarRef}
            role="toolbar"
            aria-label="窗口工具栏"
            {...({ focusgroup: "toolbar wrap" } as Record<string, string>)}
            onKeyDown={handleToolbarKeyDown}
            className="flex shrink-0 items-center gap-1"
          >
            <div role="group" aria-label="快捷工具" className="flex items-center gap-1">
              <button
                type="button"
                onClick={() => setCmdOpen(true)}
                aria-keyshortcuts="Meta+K"
                title="打开命令面板 (⌘K)"
                className="hig-toolbar-search mr-1"
              >
                <Search aria-hidden="true" className="h-[13px] w-[13px] opacity-80" />
                <span>搜索</span>
                <kbd className="mono ml-1 rounded bg-black/6 px-1 py-0.5 text-[10px] leading-none text-[var(--ds-text-secondary)] dark:bg-white/10">
                  ⌘K
                </kbd>
              </button>

              <button
                type="button"
                onClick={toggleHideIp}
                aria-pressed={hideIp}
                aria-label="隐藏公网 IP"
                title={hideIp ? "公网 IP 已脱敏（点击恢复显示）" : "隐藏公网 IP（截图保护）"}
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

            <div role="group" aria-label="紧急恢复" className="flex items-center">
              <button
                type="button"
                onClick={handlePanic}
                aria-label="还原系统网络"
                title="Panic Reset：紧急还原系统代理并清理异常状态"
                className="hig-toolbar-btn hig-toolbar-btn-danger"
              >
                <RotateCcw aria-hidden="true" className="h-[14px] w-[14px]" />
                <span className="text-[11.5px]">还原网络</span>
              </button>
            </div>
          </div>
        </header>

        {/* Keep-Alive Workspaces */}
        <main className="flex-1 overflow-auto px-6 pb-6 pt-2 select-text">
          <div className={nav === "overview" ? "block" : "hidden"}>
            <OverviewPage
              snapshot={snapshot}
              profiles={profiles}
              kernels={kernels}
              connCount={conns.connections.length}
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
              onPanicReset={handlePanic}
              onAbandonConflict={handleAbandonConflict}
              onDownloadKernel={handleDownloadKernel}
              onOpenSettings={openSettings}
              onGoProfiles={goSubscriptions}
              onGoDiagnostics={openDiagnostics}
              localNetSummary={localNetSummary}
              tailscaleSummary={tailscaleSummary}
              stealthSummary={stealthSummary}
              onGoLocalNetwork={openLocalNetwork}
            />
          </div>

          <Suspense fallback={PageLoadingFallback}>
            {visitedTabs.proxies && (
              <div className={nav === "proxies" ? "block" : "hidden"}>
                <ProxiesPage
                  kernelReady={snapshot.kernel_ready}
                  routingMode={snapshot.routing_mode}
                  activeProfileId={snapshot.active_profile_id ?? profiles[0]?.id ?? null}
                  hasKernel={kernels.length > 0}
                  busy={busy}
                  downloadingKernel={downloadingKernel}
                  onStartProfile={handleStartProfile}
                  onDownloadKernel={handleDownloadKernel}
                  onOpenSettings={openSettings}
                  onGoSubscriptions={goSubscriptions}
                  onNotify={notify}
                />
              </div>
            )}

            {visitedTabs.subscriptions && (
              <div className={nav === "subscriptions" ? "block" : "hidden"}>
                <SubscriptionsPage
                  profiles={profiles}
                  activeProfileId={snapshot.active_profile_id}
                  onRefreshData={refreshData}
                  onStartProfile={handleStartProfile}
                  onInspectProfile={inspectProfile}
                  onNotify={notify}
                />
              </div>
            )}

            {visitedTabs.overrides && (
              <div className={nav === "overrides" ? "block" : "hidden"}>
                <OverridesPage
                  profiles={profiles}
                  activeProfileId={snapshot.active_profile_id}
                  inspectTargetId={inspectTargetId}
                  overrides={overrides}
                  onRefreshData={refreshData}
                  onNotify={notify}
                />
              </div>
            )}

            {visitedTabs.diagnostics && (
              <div className={nav === "diagnostics" ? "block" : "hidden"}>
                <DiagnosticsPage
                  hideIp={hideIp}
                  onToggleHideIp={toggleHideIp}
                  activeProfileId={snapshot.active_profile_id ?? profiles[0]?.id ?? null}
                  initialSection={probeSectionReq}
                  initialServiceId={probeServiceReq}
                  navNonce={activityNavNonce}
                  onSnapshotUpdate={setSnapshot}
                  onNotify={notify}
                />
              </div>
            )}

            {visitedTabs.local && (
              <div className={nav === "local" ? "block" : "hidden"}>
                <LocalNetworkPage
                  hideIp={hideIp}
                  initialTab={localTabReq}
                  navNonce={localNavNonce}
                  onSnapshotUpdate={setSnapshot}
                  onNotify={notify}
                />
              </div>
            )}

            {visitedTabs.activity && (
              <div className={nav === "activity" ? "block" : "hidden"}>
                <ActivityPage
                  conns={conns}
                  logs={logs}
                  profiles={profiles}
                  activeProfileId={snapshot.active_profile_id}
                  hideIp={hideIp}
                  onToggleHideIp={toggleHideIp}
                  onRefresh={pollConnections}
                  onClearLogs={clearLogs}
                  onRefreshSnapshot={refreshData}
                  onNotify={notify}
                />
              </div>
            )}
          </Suspense>
        </main>
      </div>

      {settingsOpen && (
        <Suspense fallback={null}>
          <SettingsModal
            open={settingsOpen}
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
      )}

      <CommandPalette
        open={cmdOpen}
        onClose={closeCmd}
        items={useMemo<CommandPaletteItem[]>(
          () => [
            ...navItems.map((item) => ({
              id: `nav-${item.key}`,
              section: "页面导航",
              label: `前往 ${item.label}`,
              keywords: item.key,
              shortcut: item.kbd,
              icon: item.icon,
              run: () => goTab(item.key),
            })),
            {
              id: "mode-rule",
              section: "VPN 快捷控制",
              label: "切换分流模式：规则分流 (Rule)",
              keywords: "vpn mode rule 分流",
              run: () => handleMode("rule"),
            },
            {
              id: "mode-global",
              section: "VPN 快捷控制",
              label: "切换分流模式：全局代理 (Global)",
              keywords: "vpn mode global 全局",
              run: () => handleMode("global"),
            },
            {
              id: "mode-direct",
              section: "VPN 快捷控制",
              label: "切换分流模式：全局直连 (Direct)",
              keywords: "vpn mode direct 直连",
              run: () => handleMode("direct"),
            },
            {
              id: "toggle-sysproxy",
              section: "VPN 快捷控制",
              label: "切换 macOS 系统代理",
              keywords: "system proxy sysproxy 系统代理",
              run: () => handleToggleSystemProxy(),
            },
            {
              id: "toggle-tun",
              section: "VPN 快捷控制",
              label: "切换 TUN 虚拟网卡增强",
              keywords: "tun utun 虚拟网卡",
              run: () => handleToggleTun(),
            },
            {
              id: "copy-proxy-env",
              section: "VPN 快捷控制",
              label: "复制终端代理环境变量 (export https_proxy / all_proxy)",
              keywords: "env export proxy clipboard 环境变量 复制",
              run: () => {
                api
                  .copyProxyEnvVars()
                  .then((cmd) => notify(`已复制终端代理环境变量：\n${cmd}`))
                  .catch((e) => notify(formatError(e)));
              },
            },
            {
              id: "local-tailscale",
              section: "本地网络与 Tailscale",
              label: "打开 Tailscale 组网与 Exit Node 控制",
              keywords: "tailscale tailnet magicdns exit node",
              run: () => openLocalNetwork("tailscale"),
            },
            {
              id: "local-sockets",
              section: "本地网络与 Tailscale",
              label: "查看本机监听端口与进程防火墙",
              keywords: "port lsof socket process firewall 端口 进程",
              run: () => openLocalNetwork("sockets"),
            },
            {
              id: "local-radar",
              section: "本地网络与 Tailscale",
              label: "扫描局域网设备雷达 (ARP / Bonjour)",
              keywords: "lan arp bonjour mdns radar 局域网",
              run: () => openLocalNetwork("radar"),
            },
            {
              id: "local-stealth",
              section: "本地网络与 Tailscale",
              label: "本机隐身体检与链路侦查箱 (TLS / DNS / Traceroute)",
              keywords: "stealth firewall tls dns traceroute 防火墙 隐身",
              run: () => openLocalNetwork("stealth"),
            },
            {
              id: "cmd-flush-dns",
              section: "本地网络与 Tailscale",
              label: "刷新系统 DNS 解析缓存 (Flush DNS)",
              keywords: "flush dns cache dscacheutil ipconfig 刷新缓存",
              run: () => {
                api
                  .flushSystemDnsCache()
                  .then((res) => notify(res.summary))
                  .catch((e) => notify(formatError(e)));
              },
            },
            {
              id: "cmd-init-ai-dev",
              section: "本地网络与 Tailscale",
              label: "一键初始化网络：AI 隐私开发栈 (Claude/GPT/Gemini/Antigravity)",
              keywords: "init preset ai dev network claude gpt gemini antigravity 初始化",
              run: () => {
                api
                  .applyNetworkInitPreset("ai_dev")
                  .then((snap) => {
                    setSnapshot(snap);
                    notify("已完成「AI 隐私开发栈」网络初始化（含 Claude/GPT/Gemini/Antigravity 核心稳固）并刷新 DNS 缓存");
                  })
                  .catch((e) => notify(formatError(e)));
              },
            },
            {
              id: "diag-ai",
              section: "出口与 AI 实证体检",
              label: "查看网络 · Claude · GPT · Gemini · Antigravity 5 层实证评分",
              keywords: "claude gpt openai gemini antigravity agy ai score 评分",
              run: () => openDiagnostics("ai"),
            },
            {
              id: "diag-exit",
              section: "出口与 AI 实证体检",
              label: "出口 IP 与分流验证",
              keywords: "exit ip split tunnel 出口",
              run: () => openDiagnostics("exit"),
            },
            {
              id: "diag-cf",
              section: "出口与 AI 实证体检",
              label: "Cloudflare 边缘节点与带宽测速",
              keywords: "cloudflare speedtest 测速",
              run: () => openDiagnostics("cloudflare"),
            },
            {
              id: "diag-leaks",
              section: "出口与 AI 实证体检",
              label: "DNS 与 UDP/STUN 泄露检测",
              keywords: "dns udp stun leak 泄露",
              run: () => openDiagnostics("leaks"),
            },
            {
              id: "open-settings",
              section: "系统与应急",
              label: "打开偏好设置",
              keywords: "settings preferences 设置",
              shortcut: "⌘,",
              run: openSettings,
            },
            {
              id: "toggle-hide-ip",
              section: "系统与应急",
              label: hideIp ? "显示公网 IP 地址" : "隐私脱敏：隐藏公网 IP",
              keywords: "privacy mask hide ip 隐藏",
              run: toggleHideIp,
            },
            {
              id: "panic-reset",
              section: "系统与应急",
              label: "执行 Panic Reset（强力还原系统网络）",
              keywords: "panic reset restore 还原",
              danger: true,
              run: () => handlePanic(),
            },
          ],
          [
            handleMode,
            handlePanic,
            handleToggleSystemProxy,
            handleToggleTun,
            hideIp,
            openDiagnostics,
            openLocalNetwork,
            openSettings,
            toggleHideIp,
          ],
        )}
      />

      <ToastViewport />
    </div>
  );
}
