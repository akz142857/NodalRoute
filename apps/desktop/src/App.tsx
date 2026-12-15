import React, { useEffect, useRef, useState } from "react";
import {
  Activity,
  Command,
  FileText,
  Layers,
  LayoutDashboard,
  Network,
  RotateCcw,
  Settings,
} from "lucide-react";
import { api, formatBytes, formatError } from "./api";
import type {
  ConnectionsSnapshot,
  KernelVersionRecord,
  LogEntry,
  OverrideLayer,
  ProfileMeta,
  RoutingMode,
  RuntimeSnapshot,
} from "./types";
import { OverviewPage } from "./pages/OverviewPage";
import { SubscriptionsPage } from "./pages/SubscriptionsPage";
import { OverridesPage } from "./pages/OverridesPage";
import { ProxiesPage } from "./pages/ProxiesPage";
import { ActivityPage } from "./pages/ActivityPage";
import { SettingsModal } from "./components/SettingsModal";

type NavKey = "overview" | "proxies" | "subscriptions" | "overrides" | "activity";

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

const MAX_SPARK = 48;
const MAX_LOGS = 400;

export default function App() {
  const [nav, setNav] = useState<NavKey>("overview");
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
  const [speed, setSpeed] = useState({ upPerSec: 0, downPerSec: 0 });
  const [upHist, setUpHist] = useState<number[]>(() => new Array(MAX_SPARK).fill(0));
  const [downHist, setDownHist] = useState<number[]>(() => new Array(MAX_SPARK).fill(0));

  const [busy, setBusy] = useState(false);
  const [toast, setToast] = useState<string | null>(null);
  const [cmdOpen, setCmdOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [showKeycaps, setShowKeycaps] = useState(false);
  const cmdHoldTimer = useRef<number | null>(null);

  const notify = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast((curr) => (curr === msg ? null : curr)), 4500);
  };

  const refreshData = async () => {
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
  };

  useEffect(() => {
    refreshData();
    let unSnap: (() => void) | undefined;
    let unTel: (() => void) | undefined;

    api
      .onSnapshot((snap) => setSnapshot(snap))
      .then((fn) => {
        unSnap = fn;
      })
      .catch(() => {});

    api
      .onTelemetry((evt) => {
        if (evt.kind === "traffic") {
          setSpeed({ upPerSec: evt.up, downPerSec: evt.down });
          setUpHist((prev) => [...prev.slice(1), evt.up]);
          setDownHist((prev) => [...prev.slice(1), evt.down]);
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
        setNav("overview");
      } else if (lower === "2") {
        e.preventDefault();
        setNav("proxies");
      } else if (lower === "3") {
        e.preventDefault();
        setNav("subscriptions");
      } else if (lower === "4") {
        e.preventDefault();
        setNav("overrides");
      } else if (lower === "5") {
        e.preventDefault();
        setNav("activity");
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
      clearKeycaps();
      window.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("keyup", onKeyUp);
      window.removeEventListener("blur", clearKeycaps);
    };
  }, []);

  const pollConnections = async () => {
    if (!snapshot.kernel_ready) return;
    const cRes = await api.getConnections().catch(() => null);
    if (cRes) setConns(cRes);
  };

  useEffect(() => {
    if (!snapshot.kernel_ready) {
      setConns({ download_total: 0, upload_total: 0, connections: [] });
      setSpeed({ upPerSec: 0, downPerSec: 0 });
      return;
    }
    pollConnections();
    api.getRecentLogs().then(setLogs).catch(() => {});
    const id = setInterval(pollConnections, nav === "activity" ? 1500 : 3000);
    return () => clearInterval(id);
  }, [snapshot.kernel_ready, nav]);

  const handleStartProfile = async (id: string) => {
    setBusy(true);
    try {
      setSnapshot(await api.startProfile(id));
      await refreshData();
      notify("sing-box 已启动且自适配就绪");
    } catch (e) {
      notify(formatError(e));
      await refreshData();
    } finally {
      setBusy(false);
    }
  };

  const handleStopKernel = async () => {
    setBusy(true);
    try {
      setSnapshot(await api.stopKernel());
      notify("内核已停止，系统代理已自动恢复");
    } catch (e) {
      notify(formatError(e));
    } finally {
      setBusy(false);
    }
  };

  const handleToggleSystemProxy = async () => {
    setBusy(true);
    try {
      if (snapshot.system_proxy.status === "active") {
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
  };

  const handleToggleTun = async () => {
    setBusy(true);
    try {
      if (snapshot.tun.status === "active") {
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
  };

  const handleMode = async (mode: RoutingMode) => {
    try {
      setSnapshot(await api.setRoutingMode(mode));
    } catch (e) {
      notify(formatError(e));
    }
  };

  const handlePanic = async () => {
    try {
      setSnapshot(await api.panicReset());
      notify("已执行 Panic Reset，系统代理与 TUN 状态已清理");
    } catch (e) {
      notify(formatError(e));
    }
  };

  const navItems: { key: NavKey; label: string; kbd: string; icon: React.ReactNode }[] = [
    { key: "overview", label: "概览", kbd: "⌘1", icon: <LayoutDashboard className="h-4 w-4" /> },
    { key: "proxies", label: "节点", kbd: "⌘2", icon: <Network className="h-4 w-4" /> },
    { key: "subscriptions", label: "订阅", kbd: "⌘3", icon: <FileText className="h-4 w-4" /> },
    { key: "overrides", label: "覆写", kbd: "⌘4", icon: <Layers className="h-4 w-4" /> },
    { key: "activity", label: "活动", kbd: "⌘5", icon: <Activity className="h-4 w-4" /> },
  ];

  return (
    <div className="flex h-screen flex-col select-none bg-[var(--ds-surface)] text-[var(--ds-text-primary)]">
      {/* Unified macOS Overlay Toolbar */}
      <header
        data-tauri-drag-region
        className="hig-glass flex h-[48px] shrink-0 items-center justify-between border-b hig-hairline pl-[80px] pr-4"
      >
        <div data-tauri-drag-region className="flex flex-1 items-center gap-3 py-2">
          <span className="pointer-events-none text-[13px] font-semibold tracking-tight">NodalRoute</span>
          <span className="pointer-events-none rounded-md bg-black/6 px-1.5 py-0.5 text-[10px] text-[var(--ds-text-secondary)] dark:bg-white/10">
            sing-box
          </span>
          {snapshot.kernel_ready && (
            <span className="mono pointer-events-none text-[11px] text-[var(--ds-text-secondary)]">
              ↓{formatBytes(speed.downPerSec)}/s · ↑{formatBytes(speed.upPerSec)}/s
            </span>
          )}
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() => setCmdOpen(true)}
            className="flex items-center gap-1 rounded-md border hig-hairline px-2 py-1 text-[11px] text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
            aria-keyshortcuts="Meta+K"
          >
            <Command className="h-3 w-3" />K
          </button>
          <button
            onClick={handlePanic}
            className="flex items-center gap-1 rounded-md border hig-hairline px-2 py-1 text-[11px] text-[var(--ds-red)] hover:bg-rose-500/10"
            title="紧急还原所有系统代理并清理状态"
          >
            <RotateCcw className="h-3 w-3" />
            Reset
          </button>
        </div>
      </header>

      <div className="flex min-h-0 flex-1">
        {/* Fixed 208px Apple Frosted Sidebar */}
        <aside className="hig-sidebar flex w-[208px] shrink-0 flex-col justify-between border-r hig-hairline p-2.5">
          <nav className="space-y-0.5">
            {navItems.map((item) => {
              const active = nav === item.key;
              return (
                <button
                  key={item.key}
                  onClick={() => setNav(item.key)}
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
        </aside>

        {/* Keep-Alive Workspaces */}
        <main className="flex-1 overflow-auto p-6 select-text">
          {toast && (
            <div className="mb-4 whitespace-pre-wrap rounded-xl border border-[var(--ds-accent)]/35 bg-[var(--ds-accent)]/10 px-4 py-2.5 text-xs">
              {toast}
            </div>
          )}

          <div className={nav === "overview" ? "block" : "hidden"}>
            <OverviewPage
              snapshot={snapshot}
              profiles={profiles}
              kernels={kernels}
              connCount={conns.connections.length}
              speed={speed}
              upHistory={upHist}
              downHistory={downHist}
              busy={busy}
              onStartProfile={handleStartProfile}
              onStopKernel={handleStopKernel}
              onToggleSystemProxy={handleToggleSystemProxy}
              onToggleTun={handleToggleTun}
              onModeChange={handleMode}
              onPanicReset={handlePanic}
              onOpenSettings={() => setSettingsOpen(true)}
              onGoProfiles={() => setNav("subscriptions")}
            />
          </div>

          <div className={nav === "proxies" ? "block" : "hidden"}>
            <ProxiesPage
              kernelReady={snapshot.kernel_ready}
              routingMode={snapshot.routing_mode}
              onNotify={notify}
            />
          </div>

          <div className={nav === "subscriptions" ? "block" : "hidden"}>
            <SubscriptionsPage
              profiles={profiles}
              activeProfileId={snapshot.active_profile_id}
              onRefreshData={refreshData}
              onStartProfile={handleStartProfile}
              onInspectProfile={(id) => {
                setInspectTargetId(id);
                setNav("overrides");
              }}
              onNotify={notify}
            />
          </div>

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

          <div className={nav === "activity" ? "block" : "hidden"}>
            <ActivityPage
              conns={conns}
              logs={logs}
              profiles={profiles}
              activeProfileId={snapshot.active_profile_id}
              onRefresh={pollConnections}
              onRefreshSnapshot={refreshData}
              onNotify={notify}
            />
          </div>
        </main>
      </div>

      <SettingsModal
        open={settingsOpen}
        kernels={kernels}
        activeKernelId={snapshot.active_kernel_id}
        onClose={() => setSettingsOpen(false)}
        onRefreshData={refreshData}
        onNotify={notify}
      />

      {cmdOpen && (
        <div
          onClick={() => setCmdOpen(false)}
          className="fixed inset-0 z-50 flex items-start justify-center bg-black/40 pt-24 backdrop-blur-xs"
        >
          <div onClick={(e) => e.stopPropagation()} className="hig-menu w-full max-w-md shadow-2xl">
            <div className="px-2.5 py-1.5 text-[11px] font-medium text-[var(--ds-text-secondary)]">
              快速命令面板 (⌘K)
            </div>
            {navItems.map((item) => (
              <button
                key={item.key}
                onClick={() => {
                  setNav(item.key);
                  setCmdOpen(false);
                }}
                className="hig-menu-item"
              >
                <span className="flex items-center gap-2">
                  {item.icon}
                  前往 {item.label}
                </span>
                <span className="mono text-[11px] opacity-60">{item.kbd}</span>
              </button>
            ))}
            <div className="hig-menu-sep" />
            <button
              onClick={() => {
                setCmdOpen(false);
                setSettingsOpen(true);
              }}
              className="hig-menu-item"
            >
              <span>打开偏好设置</span>
              <span className="mono text-[11px] opacity-60">⌘,</span>
            </button>
            <button
              onClick={() => {
                setCmdOpen(false);
                handleToggleSystemProxy();
              }}
              className="hig-menu-item"
            >
              <span>切换 macOS 系统代理</span>
            </button>
            <button
              onClick={() => {
                setCmdOpen(false);
                handlePanic();
              }}
              className="hig-menu-item text-[var(--ds-red)]"
            >
              <span>执行 Panic Reset（强力还原网络）</span>
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
