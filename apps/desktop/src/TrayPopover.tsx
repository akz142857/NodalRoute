import React, { useCallback, useEffect, useMemo, useState } from "react";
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
  SlidersHorizontal,
} from "lucide-react";
import { api, formatBytes, maskIp } from "./api";
import { pushTrafficSample, useTelemetry } from "./telemetryStore";
import {
  disposeEvalStore,
  initEvalStore,
  refreshEvalStateFromBackend,
  triggerGlobalEval,
  useEvalState,
} from "./evalStore";
import type {
  ProfileMeta,
  ProxiesSnapshot,
  RoutingMode,
  RuntimeSnapshot,
} from "./types";

const initialSnapshot: RuntimeSnapshot = {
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

function scoreColor(score: number | null): string {
  if (score === null) return "var(--ds-text-secondary)";
  if (score >= 85) return "var(--ds-green)";
  if (score >= 70) return "var(--ds-accent)";
  if (score >= 50) return "var(--ds-amber)";
  return "var(--ds-red)";
}

const PopoverSpeedStrip: React.FC<{ port: number }> = React.memo(({ port }) => {
  const { downPerSec, upPerSec } = useTelemetry();
  return (
    <span className="mono text-[11px] text-[var(--ds-text-secondary)]">
      :{port} · ↓ {formatBytes(downPerSec)}/s · ↑ {formatBytes(upPerSec)}/s
    </span>
  );
});

export const TrayPopover: React.FC = () => {
  const [snapshot, setSnapshot] = useState<RuntimeSnapshot>(initialSnapshot);
  const [profiles, setProfiles] = useState<ProfileMeta[]>([]);
  const [proxies, setProxies] = useState<ProxiesSnapshot | null>(null);
  const { report: evalReport, running: evaluating } = useEvalState();
  const [defaultPort, setDefaultPort] = useState<number>(7890);
  const [busy, setBusy] = useState(false);
  const [copiedEnv, setCopiedEnv] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const hideIp = useMemo(() => {
    try {
      return localStorage.getItem("nodalroute.hide_ip") === "1";
    } catch {
      return false;
    }
  }, []);

  const refreshAll = useCallback(async () => {
    const [sRes, pRes, cfgRes] = await Promise.allSettled([
      api.getSnapshot(),
      api.listProfiles(),
      api.getSettings(),
    ]);
    void refreshEvalStateFromBackend();
    if (sRes.status === "fulfilled") {
      setSnapshot(sRes.value);
      if (sRes.value.kernel_ready) {
        api
          .getProxies()
          .then(setProxies)
          .catch(() => {});
      } else {
        setProxies(null);
      }
    }
    if (pRes.status === "fulfilled") setProfiles(pRes.value);
    if (cfgRes.status === "fulfilled") setDefaultPort(cfgRes.value.mixed_port || 7890);
  }, []);

  useEffect(() => {
    initEvalStore();
    refreshAll();
    let unSnap: (() => void) | undefined;
    let unTel: (() => void) | undefined;
    let unOpen: (() => void) | undefined;

    api
      .onSnapshot((snap) => {
        setSnapshot(snap);
        if (snap.kernel_ready) {
          api
            .getProxies()
            .then(setProxies)
            .catch(() => {});
        } else {
          setProxies(null);
        }
      })
      .then((fn) => {
        unSnap = fn;
      })
      .catch(() => {});

    api
      .onTelemetry((evt) => {
        if (evt.kind === "traffic") {
          pushTrafficSample(evt.up, evt.down);
        }
      })
      .then((fn) => {
        unTel = fn;
      })
      .catch(() => {});

    api
      .onTrayOpened(() => {
        setErrorMsg(null);
        refreshAll();
      })
      .then((fn) => {
        unOpen = fn;
      })
      .catch(() => {});

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        api.hideTrayPopover().catch(() => {});
      }
    };
    window.addEventListener("keydown", onKeyDown);

    return () => {
      unSnap?.();
      unTel?.();
      unOpen?.();
      disposeEvalStore();
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [refreshAll]);

  const activeProfile = profiles.find((p) => p.id === snapshot.active_profile_id) ?? profiles[0] ?? null;
  const sysProxyActive = snapshot.system_proxy.status === "active";
  const tunActive = snapshot.tun.status === "active";
  const effectivePort =
    snapshot.kernel.status === "running" ? snapshot.kernel.mixed_port : defaultPort;

  const topSelectors = useMemo(() => {
    if (!proxies) return [];
    const list = proxies.groups.filter(
      (g) => g.type.toLowerCase() === "selector" && g.all.length > 0,
    );
    list.sort((a, b) => {
      const rank = (name: string) => {
        const low = name.toLowerCase();
        if (low.includes("ai")) return 0;
        if (low.includes("manual") || low.includes("proxy") || low.includes("节点")) return 1;
        if (low === "global") return 2;
        return 3;
      };
      return rank(a.name) - rank(b.name);
    });
    return list.slice(0, 2);
  }, [proxies]);

  const runAction = async (fn: () => Promise<unknown>) => {
    setBusy(true);
    setErrorMsg(null);
    try {
      await fn();
    } catch (e) {
      const msg = typeof e === "object" && e && "message" in e ? String((e as { message: string }).message) : String(e);
      setErrorMsg(msg);
    } finally {
      setBusy(false);
    }
  };

  const handleToggleStartStop = () => {
    if (snapshot.kernel_ready) {
      runAction(async () => {
        const snap = await api.stopKernel();
        setSnapshot(snap);
      });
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
      if (sysProxyActive) {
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

  const handleSelectNode = (group: string, node: string) => {
    runAction(async () => {
      await api.selectProxy(group, node);
      const next = await api.getProxies();
      setProxies(next);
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
    <div className="flex h-screen w-screen flex-col justify-between overflow-hidden bg-[var(--ds-surface)] p-3 text-[var(--ds-text-primary)] select-none">
      <div className="space-y-2.5 overflow-y-auto">
        {/* Top Status Header */}
        <div className="hig-card flex items-center justify-between gap-2 rounded-2xl px-3.5 py-2.5">
          <div className="flex min-w-0 items-center gap-2.5">
            <span
              className={`h-2.5 w-2.5 shrink-0 rounded-full ${
                snapshot.kernel_ready
                  ? snapshot.traffic_routed
                    ? "bg-[var(--ds-green)] shadow-[0_0_8px_var(--ds-green)]"
                    : "bg-[var(--ds-amber)] shadow-[0_0_8px_var(--ds-amber)]"
                  : "bg-[var(--ds-text-secondary)]/50"
              }`}
            />
            <div className="min-w-0">
              <div className="truncate text-[13px] font-semibold tracking-[-0.01em]">
                {snapshot.kernel_ready
                  ? snapshot.traffic_routed
                    ? "NodalRoute 保护中"
                    : "内核就绪 · 未接管"
                  : "NodalRoute 待机"}
              </div>
              <div className="truncate">
                {snapshot.kernel.status === "running" ? (
                  <PopoverSpeedStrip port={snapshot.kernel.mixed_port} />
                ) : (
                  <span className="text-[11px] text-[var(--ds-text-secondary)]">
                    {activeProfile ? activeProfile.name : "尚未导入订阅"}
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
                snapshot.kernel_ready
                  ? "bg-[var(--ds-red)]/14 text-[var(--ds-red)] hover:bg-[var(--ds-red)]/22"
                  : "bg-[var(--ds-accent)] text-[var(--ds-on-accent)] hover:opacity-90"
              }`}
            >
              {snapshot.kernel_ready ? (
                <>
                  <Square className="h-2.5 w-2.5 fill-current" />
                  停止
                </>
              ) : (
                <>
                  <Play className="h-2.5 w-2.5 fill-current" />
                  启动
                </>
              )}
            </button>
            <button
              type="button"
              onClick={() => api.showMainWindow("overview")}
              title="打开 NodalRoute 主窗口"
              className="hig-bezel flex h-7 w-7 items-center justify-center rounded-full text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
            >
              <ExternalLink className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        {/* Apple Segmented Routing Mode */}
        <div className="grid grid-cols-3 rounded-xl bg-black/6 p-0.5 text-[11.5px] dark:bg-white/8">
          {(
            [
              ["rule", "规则分流"],
              ["global", "全局代理"],
              ["direct", "全局直连"],
            ] as const
          ).map(([m, label]) => (
            <button
              key={m}
              type="button"
              disabled={busy}
              onClick={() => handleMode(m)}
              className={`rounded-[9px] py-1.5 font-medium transition ${
                snapshot.routing_mode === m
                  ? "bg-[var(--ds-surface-elevated)] text-[var(--ds-text-primary)] shadow-xs"
                  : "text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        {/* 2-Column Apple Control Center Takeover Tiles */}
        <div className="grid grid-cols-2 gap-2">
          <button
            type="button"
            disabled={busy || (!snapshot.kernel_ready && !sysProxyActive)}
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
              <div className="truncate text-[12px] font-semibold">系统代理</div>
              <div className="truncate text-[10.5px] text-[var(--ds-text-secondary)]">
                {sysProxyActive ? "已接管" : "已关闭"}
              </div>
            </div>
          </button>

          <button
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
              <div className="truncate text-[12px] font-semibold">TUN 网卡</div>
              <div className="truncate text-[10.5px] text-[var(--ds-text-secondary)]">
                {tunActive && snapshot.tun.status === "active"
                  ? snapshot.tun.interface_name
                  : "已关闭"}
              </div>
            </div>
          </button>
        </div>

        {/* Core 5-Pillar Live Score Bento (Network + Claude / GPT / Gemini / Antigravity) */}
        <div className="hig-card overflow-hidden rounded-2xl">
          <div
            role="button"
            tabIndex={0}
            onClick={() => api.showMainWindow("diagnostics")}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") api.showMainWindow("diagnostics");
            }}
            className="hig-row-btn flex items-center justify-between gap-2 px-3.5 py-2.5"
          >
            <div className="min-w-0">
              <div className="flex items-center gap-2 text-[12px] font-semibold">
                <span>出口网络综合</span>
                <span
                  className="mono text-[12px] font-bold"
                  style={{ color: scoreColor(evalReport?.network_score ?? null) }}
                >
                  {evalReport ? `${evalReport.network_score}分` : "--"}
                </span>
              </div>
              <div className="mono mt-0.5 truncate text-[10.5px] text-[var(--ds-text-secondary)]">
                {evalReport?.exit_geo
                  ? `${maskIp(evalReport.exit_geo.ip, hideIp)} · ${evalReport.exit_geo.country_code ?? "-"}${evalReport.cloudflare_colo ? ` · CF ${evalReport.cloudflare_colo}` : ""}`
                  : evaluating
                    ? "实测双出口与 AI 就绪度..."
                    : "点击刷新核心网络评分"}
              </div>
            </div>
            <button
              type="button"
              onClick={handleRefreshAi}
              disabled={evaluating}
              title="立即刷新核心 AI 评估"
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
                      {!svc
                        ? "待检测"
                        : !svc.region_supported
                          ? "区域受限"
                          : svc.cf_challenged
                            ? "WAF 挑战"
                            : "已放行"}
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

        {/* Quick Node Selector (visible when kernel is running and selector groups exist) */}
        {topSelectors.length > 0 && (
          <div className="hig-card space-y-1.5 rounded-2xl px-3.5 py-2.5">
            <div className="flex items-center justify-between text-[11px] font-semibold text-[var(--ds-text-secondary)]">
              <span className="flex items-center gap-1.5">
                <SlidersHorizontal className="h-3 w-3" />
                快捷切换节点
              </span>
              <button
                type="button"
                onClick={() => api.showMainWindow("proxies")}
                className="text-[var(--ds-accent)] hover:underline"
              >
                全部节点 ›
              </button>
            </div>
            {topSelectors.map((grp) => (
              <div key={grp.name} className="flex items-center justify-between gap-2 text-[11.5px]">
                <span className="max-w-[105px] truncate font-medium text-[var(--ds-text-secondary)]">
                  {grp.name}
                </span>
                <select
                  aria-label={`切换 ${grp.name} 节点`}
                  value={grp.now ?? ""}
                  disabled={busy}
                  onChange={(e) => handleSelectNode(grp.name, e.target.value)}
                  className="hig-bezel h-6 min-w-0 flex-1 truncate rounded-md px-2 text-[11px]"
                >
                  {grp.all.map((node) => {
                    const delay = proxies?.nodes[node]?.delay_ms;
                    return (
                      <option key={node} value={node}>
                        {delay ? `${node} (${delay}ms)` : node}
                      </option>
                    );
                  })}
                </select>
              </div>
            ))}
          </div>
        )}

        {errorMsg && (
          <div className="rounded-xl border border-[var(--ds-red)]/35 bg-[var(--ds-red)]/10 px-3 py-1.5 text-[11px] text-[var(--ds-red)]">
            {errorMsg}
          </div>
        )}
      </div>

      {/* Essential Footer: Copy Env Vars (Must-Have) + Quick Shortcuts */}
      <div className="mt-2.5 space-y-2 border-t border-[var(--ds-separator)] pt-2.5">
        <button
          type="button"
          onClick={handleCopyEnv}
          className={`flex w-full items-center justify-between rounded-xl px-3 py-2 text-[12px] font-medium transition ${
            copiedEnv
              ? "bg-[var(--ds-green)]/16 text-[var(--ds-green)]"
              : "hig-bezel"
          }`}
        >
          <span className="flex items-center gap-2">
            {copiedEnv ? <Check className="h-3.5 w-3.5" /> : <Terminal className="h-3.5 w-3.5 text-[var(--ds-accent)]" />}
            {copiedEnv ? "已复制终端代理环境变量" : "复制环境变量"}
          </span>
          <span className="mono text-[10.5px] opacity-75">127.0.0.1:{effectivePort}</span>
        </button>

        <div className="flex items-center justify-between px-0.5 text-[11px] text-[var(--ds-text-secondary)]">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => api.showMainWindow("local")}
              className="inline-flex items-center gap-1 hover:text-[var(--ds-text-primary)]"
            >
              <Radar className="h-3 w-3" />
              本地网络
            </button>
            <button
              type="button"
              onClick={() => api.openDataDir().catch(() => {})}
              className="inline-flex items-center gap-1 hover:text-[var(--ds-text-primary)]"
            >
              <FolderOpen className="h-3 w-3" />
              配置目录
            </button>
          </div>
          <button
            type="button"
            onClick={() => api.showMainWindow("overview")}
            className="inline-flex items-center gap-0.5 font-medium text-[var(--ds-accent)] hover:underline"
          >
            打开主窗口
            <ChevronRight className="h-3 w-3" />
          </button>
        </div>
      </div>
    </div>
  );
};

export default TrayPopover;
