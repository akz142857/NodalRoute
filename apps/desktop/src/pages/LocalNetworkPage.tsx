import { isWindows, UNSEEN_APPS } from "../platform";
import { EmbeddedCheck } from "../components/EmbeddedCheck";
import { tr, useLanguage, statusLabel } from "../interface";
import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  Cpu,
  Globe,
  Laptop,
  Lock,
  Network,
  Radar,
  RefreshCw,
  Route,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Wifi,
  XCircle,
  Zap,
} from "lucide-react";
import { api, formatBytes, maskIp } from "../api";
import { scrubIpAddresses } from "../ipPrivacy";
import { tailscaleStateLabel } from "../runtime";
import { useAsyncTasks } from "../hooks/useAsyncTasks";
import { maskMacAddress } from "../utils/clipboard";
import type {
  AppRouteAction,
  AppSettings,
  DnsCompareReport,
  LanRadarReport,
  LocalNetworkSnapshot,
  NetworkInitPreset,
  NetworkToolchainReport,
  RuntimeSnapshot,
  SocketsSnapshot,
  StealthAuditReport,
  TailscalePingResult,
  TailscaleStatusReport,
  TlsInspectReport,
  TracerouteReport,
} from "../types";

export type LocalNetTab = "local" | "tailscale" | "sockets" | "radar" | "stealth";

interface Props {
  hideIp: boolean;
  tunActive?: boolean;
  bundledKernel?: boolean;
  onFlushDns: () => void;
  initialTab?: LocalNetTab;
  navNonce?: number;
  onSnapshotUpdate: (snap: RuntimeSnapshot) => void;
  onNotify: (msg: string) => void;
}

const TABS: { id: LocalNetTab; label: string; icon: React.ReactNode }[] = [
  { id: "local", get label() { return tr("本机与路由"); }, icon: <Wifi className="h-3.5 w-3.5" /> },
  { id: "tailscale", get label() { return tr("Tailscale 组网"); }, icon: <Network className="h-3.5 w-3.5" /> },
  { id: "sockets", get label() { return tr("进程与端口"); }, icon: <Cpu className="h-3.5 w-3.5" /> },
  { id: "radar", get label() { return tr("局域网雷达"); }, icon: <Radar className="h-3.5 w-3.5" /> },
  { id: "stealth", get label() { return tr("隐身与侦查箱"); }, icon: <Shield className="h-3.5 w-3.5" /> },
];

export const LocalNetworkPage: React.FC<Props> = React.memo(({
  hideIp,
  tunActive = false,
  bundledKernel = true,
  onFlushDns,
  initialTab,
  navNonce,
  onSnapshotUpdate,
  onNotify,
}) => {
  useLanguage();
  const [tab, setTab] = useState<LocalNetTab>(initialTab ?? "local");
  const { loading, runTask } = useAsyncTasks(onNotify);
  const autoLoadedRef = useRef<Set<string>>(new Set());
  const killReloadTimerRef = useRef<number | null>(null);

  const [localSnap, setLocalSnap] = useState<LocalNetworkSnapshot | null>(null);
  const [tsReport, storeTsReport] = useState<TailscaleStatusReport | null>(null);
  const [tsPings, setTsPings] = useState<Record<string, TailscalePingResult>>({});
  const tsGeneration = useRef(0);
  function setTsReport(report: TailscaleStatusReport) {
    tsGeneration.current++;
    setTsPings({});
    storeTsReport(report);
  }
  const [socketsSnap, setSocketsSnap] = useState<SocketsSnapshot | null>(null);
  const [socketFilter, setSocketFilter] = useState("");
  const [exposedOnly, setExposedOnly] = useState(false);
  const [confirmKillPid, setConfirmKillPid] = useState<number | null>(null);
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [radarReport, setRadarReport] = useState<LanRadarReport | null>(null);
  const [stealthReport, setStealthReport] = useState<StealthAuditReport | null>(null);
  const [toolchainReport, setToolchainReport] = useState<NetworkToolchainReport | null>(null);

  // Toolbox state
  const [reconHost, setReconHost] = useState("claude.ai");
  const [traceReport, setTraceReport] = useState<TracerouteReport | null>(null);
  const [tlsReport, setTlsReport] = useState<TlsInspectReport | null>(null);
  const [dnsReport, setDnsReport] = useState<DnsCompareReport | null>(null);

  useEffect(() => {
    return () => {
      if (killReloadTimerRef.current !== null) {
        window.clearTimeout(killReloadTimerRef.current);
      }
    };
  }, []);

  const loadLocal = (force = false) =>
    runTask("local", () => api.inspectLocalNetwork(force), setLocalSnap);
  const loadTailscale = (force = false) => {
    const generation = ++tsGeneration.current;
    setTsPings({});
    return runTask("tailscale", () => api.inspectTailscale(force), report => {
      if (tsGeneration.current === generation) setTsReport(report);
    });
  };
  const pingPeer = (peerIp: string) => {
    const generation = tsGeneration.current;
    return runTask(`ping-${peerIp}`, () => api.tailscalePingPeer(peerIp), result => {
      if (tsGeneration.current === generation) setTsPings(prev => ({ ...prev, [peerIp]: result }));
    });
  };
  const loadSockets = (force = false) => {
    runTask("sockets", () => api.inspectLocalSockets(force), setSocketsSnap);
    api.getSettings().then(setSettings).catch(() => {});
  };
  const loadRadar = () => runTask("radar", () => api.scanLanDevices(), setRadarReport);
  const loadStealth = (force = false) => {
    runTask("stealth", () => api.auditLocalStealth(force), setStealthReport);
    runTask("toolchain", () => api.inspectNetworkToolchain(), setToolchainReport);
    api.getSettings().then(setSettings).catch(() => {});
  };

  const applyInitPreset = (preset: NetworkInitPreset, label: string) => {
    runTask(
      `preset-${preset}`,
      () => api.applyNetworkInitPreset(preset),
      (snap) => {
        onSnapshotUpdate(snap);
        loadStealth(true);
        onNotify(tr("已保存「{0}」网络预设。", label) + (tunActive ? tr("请重新开启 TUN 以应用新参数。") : ""));
      },
    );
  };

  useEffect(() => {
    if (initialTab) setTab(initialTab);
  }, [initialTab, navNonce]);

  // Link observations belong only to the network and TUN state where they were taken.
  useEffect(() => {
    if (tab !== "tailscale") return;
    const refresh = () => { void loadTailscale(true); };
    refresh();
    window.addEventListener("online", refresh);
    return () => {
      tsGeneration.current++;
      window.removeEventListener("online", refresh);
    };
  }, [tab, tunActive, navNonce]);

  // Lazy auto-load each tab on first visit
  useEffect(() => {
    if (autoLoadedRef.current.has(tab)) return;
    autoLoadedRef.current.add(tab);
    if (tab === "local") loadLocal();
    else if (tab === "sockets") loadSockets();
    else if (tab === "radar") loadRadar();
    else if (tab === "stealth") loadStealth();
  }, [tab]);

  const handleSetAppRule = async (processName: string, action: AppRouteAction) => {
    const label = action === "proxy" ? tr("强制走代理") : action === "direct" ? tr("直连") : tr("阻断拦截");
    runTask(
      `rule-${processName}`,
      () => api.upsertAppRouteRule(processName, action, null),
      (snap) => {
        onSnapshotUpdate(snap);
        api.getSettings().then(setSettings).catch(() => {});
        onNotify(tr("已为进程 {0} 添加「{1}」规则并热重载 sing-box（TUN 模式下对全系统生效）", processName, label));
      },
    );
  };

  const handleDeleteAppRule = async (ruleId: string) => {
    runTask(
      `del-${ruleId}`,
      () => api.deleteAppRouteRule(ruleId),
      (snap) => {
        onSnapshotUpdate(snap);
        api.getSettings().then(setSettings).catch(() => {});
        onNotify(tr("已移除进程出站规则并热重载内核"));
      },
    );
  };

  const handleKillPid = async (pid: number, name: string) => {
    setConfirmKillPid(null);
    runTask(
      `kill-${pid}`,
      () => api.killLocalProcess(pid, name),
      () => {
        onNotify(tr("已向进程 {0} (PID {1}) 发送终止信号", name, pid));
        if (killReloadTimerRef.current !== null) {
          window.clearTimeout(killReloadTimerRef.current);
        }
        killReloadTimerRef.current = window.setTimeout(() => {
          killReloadTimerRef.current = null;
          void loadSockets(true);
        }, 400);
      },
    );
  };

  useEffect(() => {
    if (confirmKillPid === null) return;
    const t = window.setTimeout(() => setConfirmKillPid(null), 4000);
    return () => clearTimeout(t);
  }, [confirmKillPid]);

  const renderStatusIcon = (status: "ok" | "warning" | "error") => {
    if (status === "ok") return <CheckCircle2 className="h-4 w-4 text-[var(--ds-green)]" />;
    if (status === "warning") return <AlertTriangle className="h-4 w-4 text-[var(--ds-amber)]" />;
    return <XCircle className="h-4 w-4 text-[var(--ds-red)]" />;
  };

  const filteredListening = useMemo(
    () =>
      (socketsSnap?.listening ?? []).filter((s) => {
        if (exposedOnly && !s.exposed_lan) return false;
        const q = socketFilter.trim().toLowerCase();
        if (!q) return true;
        return (
          s.process_name.toLowerCase().includes(q) ||
          String(s.local_port).includes(q) ||
          s.local_addr.toLowerCase().includes(q)
        );
      }),
    [socketsSnap, exposedOnly, socketFilter],
  );

  const filteredProcesses = useMemo(
    () =>
      (socketsSnap?.processes ?? []).filter((p) => {
        const q = socketFilter.trim().toLowerCase();
        if (!q) return true;
        return (
          p.process_name.toLowerCase().includes(q) ||
          String(p.pid).includes(q) ||
          p.remote_hosts.some((h) => h.toLowerCase().includes(q))
        );
      }),
    [socketsSnap, socketFilter],
  );

  return (
    <div className="hig-bento-scope space-y-5 pb-4">
      <div>
        <h1 className="text-[20px] font-semibold tracking-tight">{tr("本地网络与安全工作台")}</h1>
        <p className="mt-0.5 text-[12px] text-[var(--ds-text-secondary)]">
          {tr("看清本机接口、进程端口、局域网设备与 Tailscale 组网态势，并与 NodalRoute 代理内核安全联动")}
        </p>
      </div>

      {/* Apple macOS Segmented Tab Bar */}
      <div
        role="tablist"
        aria-label={tr("本地网络工作台")}
        className="inline-flex flex-wrap gap-0.5 rounded-xl bg-black/6 p-1 dark:bg-white/8"
      >
        {TABS.map((t) => (
          <button
            key={t.id}
            type="button"
            role="tab"
            aria-selected={tab === t.id}
            onClick={() => setTab(t.id)}
            className={`flex items-center gap-1.5 rounded-[9px] px-3 py-1.5 text-[12px] font-medium transition ${
              tab === t.id
                ? "bg-[var(--ds-surface-elevated)] text-[var(--ds-text-primary)] shadow-2xs"
                : "text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
            }`}
          >
            <span className={tab === t.id ? "text-[var(--ds-accent)]" : "opacity-75"}>
              {t.icon}
            </span>
            {t.label}
            {t.id === "tailscale" && tsReport?.running && (
              <span className="h-1.5 w-1.5 rounded-full bg-[var(--ds-green)]" />
            )}
            {t.id === "sockets" && (socketsSnap?.exposed_lan_count ?? 0) > 0 && (
              <span className="mono rounded-full bg-[var(--ds-amber)]/18 px-1.5 py-0.2 text-[10px] font-medium text-[var(--ds-amber)]">
                {socketsSnap?.exposed_lan_count}
              </span>
            )}
          </button>
        ))}
      </div>

      {/* TAB 1: Local Interfaces, Gateway, Routing & ARP MITM Check */}
      {tab === "local" && (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-2 px-0.5">
            <span className="text-[12px] text-[var(--ds-text-secondary)]">
              {tr("实时解析物理网卡、虚拟网卡、默认网关、DNS 栈与网关 ARP 防中间人基线")}
            </span>
            <button
              type="button"
              disabled={loading.local}
              onClick={() => loadLocal(true)}
              className="inline-flex h-7 items-center gap-1.5 rounded-full bg-[var(--ds-accent)] px-3.5 text-[11.5px] font-medium text-[var(--ds-on-accent)] transition hover:opacity-90 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading.local ? "animate-spin" : ""}`} />
              {tr("刷新本机状态")}
            </button>
          </div>

          {localSnap && (
            <>
              {/* Unified Apple 3-Column Metric Strip */}
              <div className="hig-card overflow-hidden rounded-2xl">
                <div className="hig-local-grid gap-px bg-[var(--ds-separator)]">
                  <div className="hig-grid-cell p-4 text-[12px]">
                    <div className="flex items-center justify-between text-[11px] text-[var(--ds-text-secondary)]">
                      <span className="font-medium">{tr("主出口网卡与 Wi-Fi")}</span>
                      <span className="mono rounded-full bg-black/6 px-2 py-0.5 text-[10px] dark:bg-white/10">
                        {localSnap.primary_interface ?? "-"}
                      </span>
                    </div>
                    <div className="mt-2 truncate text-[14.5px] font-semibold tracking-tight">
                      {localSnap.wifi?.ssid ?? localSnap.hostname}
                    </div>
                    <div className="mono mt-1 truncate text-[11px] text-[var(--ds-text-secondary)]">
                      {localSnap.wifi?.security ? `${localSnap.wifi.security} · ` : ""}
                      {maskIp(localSnap.interfaces.find((i) => i.is_primary)?.ipv4[0], hideIp)}
                    </div>
                  </div>

                  <div className="hig-grid-cell p-4 text-[12px]">
                    <div className="flex items-center justify-between text-[11px] text-[var(--ds-text-secondary)]">
                      <span className="font-medium">{tr("默认网关 (Gateway)")}</span>
                      <span className="mono rounded-full bg-black/6 px-2 py-0.5 text-[10px] dark:bg-white/10">
                        {localSnap.gateway?.interface ?? "-"}
                      </span>
                    </div>
                    <div className="mono mt-2 text-[14.5px] font-semibold tracking-tight">
                      {localSnap.gateway?.ip ? maskIp(localSnap.gateway.ip, hideIp) : tr("未检测到网关")}
                    </div>
                    <div className="mono mt-1 truncate text-[11px] text-[var(--ds-text-secondary)]">
                      {hideIp ? "**:**:**:**:**:**" : localSnap.gateway?.mac_address ?? "-"}
                      {localSnap.gateway?.vendor ? ` · ${localSnap.gateway.vendor}` : ""}
                    </div>
                  </div>

                  <div className="hig-grid-cell p-4 text-[12px]">
                    <div className="flex items-center justify-between text-[11px] text-[var(--ds-text-secondary)]">
                      <span className="font-medium">{tr("系统 DNS 解析器")}</span>
                      <span className="rounded-full bg-black/6 px-2 py-0.5 text-[10px] tabular-nums dark:bg-white/10">
                        {localSnap.dns_servers.length}{tr(" 个")}
                      </span>
                    </div>
                    <div className="mono mt-2 truncate text-[14.5px] font-semibold tracking-tight">
                      {localSnap.dns_servers[0] ? maskIp(localSnap.dns_servers[0], hideIp) : "-"}
                    </div>
                    <div className="mono mt-1 truncate text-[11px] text-[var(--ds-text-secondary)]">
                      {localSnap.dns_servers.slice(1, 4).map(ip => maskIp(ip, hideIp)).join(", ") || tr("单一解析器")}
                    </div>
                  </div>
                </div>
              </div>

              {/* Gateway ARP MITM Security Banner */}
              <div
                className={`flex items-center gap-3 rounded-2xl border px-4 py-3 text-[12px] ${
                  localSnap.mitm_check.status === "error"
                    ? "border-[var(--ds-red)]/40 bg-[var(--ds-red)]/10"
                    : localSnap.mitm_check.status === "warning"
                      ? "border-[var(--ds-amber)]/40 bg-[var(--ds-amber)]/10"
                      : "hig-card"
                }`}
              >
                <div
                  className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-[8px] ${
                    localSnap.mitm_check.status === "error"
                      ? "bg-[var(--ds-red)]/15"
                      : localSnap.mitm_check.status === "warning"
                        ? "bg-[var(--ds-amber)]/15"
                        : "bg-[var(--ds-green)]/14"
                  }`}
                >
                  {renderStatusIcon(localSnap.mitm_check.status)}
                </div>
                <div className="min-w-0 flex-1">
                  <div className="text-[13px] font-semibold">{tr("网关 ARP 防中间人 (MITM) 校验")}</div>
                  <div className="mt-0.5 text-[11.5px] text-[var(--ds-text-secondary)]">
                    {scrubIpAddresses(localSnap.mitm_check.summary, hideIp)}
                  </div>
                </div>
              </div>

              {/* Interfaces table */}
              <section>
                <div className="mb-2 px-1">
                  <h2 className="hig-section-header tabular-nums">
                    {tr("本机活跃网络接口 (")}{localSnap.interfaces.length})
                  </h2>
                </div>
                <div className="hig-card overflow-auto rounded-2xl">
                  <table className="w-full text-left text-[12px]">
                    <thead className="border-b border-[var(--ds-separator)] text-[11px] text-[var(--ds-text-secondary)]">
                      <tr>
                        <th className="px-4 py-2.5 font-medium">{tr("接口")}</th>
                        <th className="px-4 py-2.5 font-medium">{tr("类型")}</th>
                        <th className="px-4 py-2.5 font-medium">IPv4 / IPv6</th>
                        <th className="px-4 py-2.5 font-medium">MAC / MTU</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--ds-separator)]">
                      {localSnap.interfaces.map((iface) => (
                        <tr key={iface.name} className="transition-colors hover:bg-[var(--ds-row-hover)]">
                          <td className="mono px-4 py-2.5 font-medium">
                            {iface.name}
                            {iface.is_primary && (
                              <span className="ml-1.5 rounded-full bg-[var(--ds-accent)]/14 px-2 py-0.5 text-[10px] font-medium text-[var(--ds-accent)]">
                                {tr("主接口")}
                              </span>
                            )}
                          </td>
                          <td className="px-4 py-2.5 text-[var(--ds-text-secondary)]">
                            {iface.display_name ?? iface.kind}
                          </td>
                          <td className="mono px-4 py-2.5">
                            <div>{iface.ipv4.map(ip => maskIp(ip, hideIp)).join(", ") || "-"}</div>
                            {iface.ipv6.length > 0 && (
                              <div className="truncate text-[10.5px] text-[var(--ds-text-secondary)]">
                                {maskIp(iface.ipv6[0], hideIp)}
                              </div>
                            )}
                          </td>
                          <td className="mono px-4 py-2.5 text-[11px] text-[var(--ds-text-secondary)]">
                            {maskMacAddress(iface.mac_address, hideIp)}
                            {iface.mtu ? ` · MTU ${iface.mtu}` : ""}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>

              {/* Routing table */}
              <section>
                <div className="mb-2 px-1">
                  <h2 className="hig-section-header tabular-nums">
                    {tr("IPv4 核心路由表（前 ")}{localSnap.routes.length}{tr(" 条）")}
                  </h2>
                </div>
                <div className="hig-card overflow-hidden rounded-2xl">
                  <div className="max-h-60 overflow-auto">
                    <table className="w-full text-left text-[12px]">
                      <thead className="sticky top-0 border-b border-[var(--ds-separator)] bg-[var(--ds-card-cell)] text-[11px] text-[var(--ds-text-secondary)]">
                        <tr>
                          <th className="px-4 py-2 font-medium">{tr("目标网段")}</th>
                          <th className="px-4 py-2 font-medium">{tr("下一跳 Gateway")}</th>
                          <th className="px-4 py-2 font-medium">Flags</th>
                          <th className="px-4 py-2 font-medium">{tr("出口网卡")}</th>
                        </tr>
                      </thead>
                      <tbody className="mono divide-y divide-[var(--ds-separator)] text-[11px]">
                        {localSnap.routes.map((r, i) => (
                          <tr
                            key={`${r.destination}-${r.interface}-${i}`}
                            className="transition-colors hover:bg-[var(--ds-row-hover)]"
                          >
                            <td className="px-4 py-1.5">
                              {r.destination === "default" ? r.destination : maskIp(r.destination, hideIp)}
                            </td>
                            <td className="px-4 py-1.5 text-[var(--ds-text-secondary)]">{maskIp(r.gateway, hideIp)}</td>
                            <td className="px-4 py-1.5 text-[var(--ds-text-secondary)]">{r.flags}</td>
                            <td className="px-4 py-1.5 font-medium text-[var(--ds-accent)]">{r.interface}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              </section>
            </>
          )}
        </div>
      )}

      {/* TAB 2: Priority Tailscale Native Integration */}
      {tab === "tailscale" && (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-2 px-0.5">
            <span className="text-[12px] text-[var(--ds-text-secondary)]">
              {tr("查看连接路径、出口节点和路由兼容设置。")}
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={loading.tsCoexist || tunActive || !tsReport?.running || !tsReport.addresses_checked || tsReport.address_conflict}
                onClick={() =>
                  runTask(
                    "tsCoexist",
                    () => api.applyTailscaleCoexistence(tsReport?.magic_dns_suffix ?? null),
                    (snap) => {
                      onSnapshotUpdate(snap);
                      loadTailscale(true);
                      onNotify(tr("已更新 Tailscale 兼容设置。请验证私网服务和公网出口。"));
                    },
                  )
                }
                className="hig-bezel inline-flex h-7 items-center gap-1.5 rounded-lg px-2.5 text-[11.5px] font-medium text-[var(--ds-accent)] disabled:opacity-50"
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                {tr("应用兼容设置")}
              </button>
              <button
                type="button"
                disabled={loading.tailscale}
                onClick={() => loadTailscale(true)}
                className="inline-flex h-7 items-center gap-1.5 rounded-full bg-[var(--ds-accent)] px-3.5 text-[11.5px] font-medium text-[var(--ds-on-accent)] transition hover:opacity-90 disabled:opacity-50"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${loading.tailscale ? "animate-spin" : ""}`} />
                {tr("刷新 Tailscale")}
              </button>
            </div>
          </div>

          {tsReport && !tsReport.installed && (
            <div className="hig-card flex items-start gap-3.5 rounded-2xl p-5 text-[12px]">
              <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-[10px] bg-[var(--ds-green)]/14 text-[var(--ds-green)]">
                <Network className="h-5 w-5" />
              </div>
              <div>
                <div className="text-[14px] font-semibold">{tr("未检测到本机安装 Tailscale")}</div>
                <p className="mt-1 leading-relaxed text-[var(--ds-text-secondary)]">
                  {tr("安装并登录外部 Tailscale 客户端后，可在这里查看设备和测试连接。")}
                </p>
              </div>
            </div>
          )}

          {tsReport && tsReport.installed && (
            <>
              {/* Self + Tailnet Status Hero */}
              <div className="hig-card rounded-2xl p-4 text-[12px]">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex min-w-0 items-center gap-3 wrap-anywhere">
                    <div
                      className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-[10px] ${
                        tsReport.running
                          ? "bg-[var(--ds-green)]/15 text-[var(--ds-green)]"
                          : "bg-[var(--ds-amber)]/15 text-[var(--ds-amber)]"
                      }`}
                    >
                      <Network className="h-5 w-5" />
                    </div>
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-[14.5px] font-semibold tracking-tight">
                          {tsReport.tailnet_name ?? "Tailscale"}
                        </span>
                        <span
                          className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
                            tsReport.running
                              ? "bg-[var(--ds-green)]/14 text-[var(--ds-green)]"
                              : "bg-black/6 text-[var(--ds-text-secondary)] dark:bg-white/10"
                          }`}
                        >
                          {tailscaleStateLabel(tsReport)}
                        </span>
                        {tsReport.version && (
                          <span className="mono text-[10.5px] text-[var(--ds-text-secondary)]">
                            v{tsReport.version}
                          </span>
                        )}
                      </div>
                      <div className="mono mt-0.5 text-[11px] text-[var(--ds-text-secondary)]">
                        {tr("本机：")}{tsReport.self_hostname ?? "-"}
                        {tsReport.self_ips[0] ? ` · ${maskIp(tsReport.self_ips[0], hideIp)}` : ""}
                        {tsReport.magic_dns_suffix ? ` · MagicDNS ${tsReport.magic_dns_suffix}` : ""}
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    {tsReport.active_exit_node_id && (
                      <button
                        type="button"
                        disabled={loading.tsExit}
                        onClick={() =>
                          runTask("tsExit", () => api.tailscaleSetExitNode(null), (r) => {
                            setTsReport(r);
                            onNotify(tr("已取消 Tailscale Exit Node"));
                          })
                        }
                        className="rounded-full border border-[var(--ds-amber)]/40 bg-[var(--ds-amber)]/12 px-3 py-1 text-[11.5px] font-medium text-[var(--ds-amber)]"
                      >
                        {tr("退出 Exit Node (")}{tsReport.active_exit_node_name ?? tr("状态未知")})
                      </button>
                    )}
                    <button
                      type="button"
                      disabled={loading.tsConn || (tunActive && !tsReport.running)}
                      onClick={() =>
                        runTask(
                          "tsConn",
                          () => api.tailscaleSetConnected(!tsReport.running),
                          (r) => {
                            setTsReport(r);
                            onNotify(r.running ? tr("Tailscale 已连接") : tr("Tailscale 已断开"));
                          },
                        )
                      }
                      className="hig-bezel rounded-full px-3.5 py-1 text-[11.5px] font-medium"
                    >
                      {tsReport.running ? tr("断开 Tailscale") : tr("连接 Tailscale")}
                    </button>
                  </div>
                </div>

                {tsReport.error ? (
                  <div className="mt-3 rounded-xl bg-[var(--ds-red)]/10 px-3 py-2 text-[11.5px] text-[var(--ds-red)]">
                    {statusLabel(tsReport.error)}
                  </div>
                ) : tsReport.backend_state === "Stopped" ? (
                  <p className="mt-3 text-[11.5px] text-[var(--ds-text-secondary)]">
                    {tr("Tailscale 已停止，当前未使用出口节点。")}
                  </p>
                ) : tsReport.conflict_warnings.length > 0 ? (
                  <div className="mt-3 space-y-1 rounded-xl border border-[var(--ds-amber)]/35 bg-[var(--ds-amber)]/10 p-3 text-[11.5px]">
                    <div className="font-medium text-[var(--ds-amber)]">{tr("协同冲突提示：")}</div>
                    {tsReport.conflict_warnings.map((w, i) => (
                      <div key={i}>• {statusLabel(w)}</div>
                    ))}
                  </div>
                ) : (
                  <p className="mt-3 text-[11.5px] text-[var(--ds-text-secondary)]">
                    {tsReport.coexistence_ready
                      ? tr("兼容配置检查通过。系统路由、DNS 和实际服务尚未验证。")
                      : tr("当前信息不足，尚未确认兼容性。")}
                  </p>
                )}
                {tsReport.running && !tsReport.addresses_checked && <p className="mt-2 text-[11.5px] text-[var(--ds-text-secondary)]" role="status">
                  {tr("无法核对本机与组网地址，请检查当前网络后刷新。")}
                </p>}
                {tunActive && <p className="mt-2 text-[11.5px] text-[var(--ds-text-secondary)]">
                  {tr("请先关闭 TUN，再修改兼容设置或选择出口节点。")}
                </p>}
                {!!tsReport.primary_routes?.length && <p className="mt-2 text-[11.5px] text-[var(--ds-text-secondary)]">
                  {tr("节点报告了 {0} 条子网路由。未自动添加到绕过列表。", tsReport.primary_routes.length)}
                </p>}
              </div>

              {/* Peers Table */}
              <section>
                <div className="mb-2 flex flex-wrap items-center justify-between gap-2 px-1">
                  <h2 className="hig-section-header tabular-nums">
                    {tr("Tailnet 节点列表（在线 ")}{tsReport.online_peer_count} / {tsReport.peers.length}）
                  </h2>
                  <span className="text-[11px] text-[var(--ds-text-secondary)]">
                    {tr("Ping 采集 3 次样本，显示连接变化及最后一次响应。")}
                  </span>
                </div>
                <div className="hig-card overflow-auto rounded-2xl">
                  <table className="w-full text-left text-[12px]">
                    <thead className="border-b border-[var(--ds-separator)] text-[11px] text-[var(--ds-text-secondary)]">
                      <tr>
                        <th className="px-4 py-2.5 font-medium">{tr("设备 / OS")}</th>
                        <th className="px-4 py-2.5 font-medium">Tailscale IP / DNS</th>
                        <th className="px-4 py-2.5 font-medium">{tr("连接链路")}</th>
                        <th className="px-4 py-2.5 text-right font-medium">{tr("操作")}</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--ds-separator)]">
                      {tsReport.peers.map((peer) => {
                        const peerIp = peer.tailscale_ips[0] ?? peer.hostname;
                        const ping = tsPings[peerIp];
                        return (
                          <tr key={peer.id} className="transition-colors hover:bg-[var(--ds-row-hover)]">
                            <td className="px-4 py-2.5">
                              <div className="flex items-center gap-2 font-medium">
                                <span
                                  className={`h-2 w-2 rounded-full ${
                                    peer.online ? "bg-[var(--ds-green)]" : "bg-black/20 dark:bg-white/20"
                                  }`}
                                />
                                <span>{peer.hostname}</span>
                                {peer.is_exit_node && (
                                  <span className="rounded-full bg-[var(--ds-accent)]/14 px-2 py-0.5 text-[10px] font-medium text-[var(--ds-accent)]">
                                    {tr("当前 Exit Node")}
                                  </span>
                                )}
                              </div>
                              <div className="mt-0.5 text-[10.5px] text-[var(--ds-text-secondary)] tabular-nums">
                                {peer.os ?? "-"}
                                {peer.rx_bytes + peer.tx_bytes > 0
                                  ? ` · ↓${formatBytes(peer.rx_bytes)} ↑${formatBytes(peer.tx_bytes)}`
                                  : ""}
                              </div>
                            </td>
                            <td className="mono px-4 py-2.5">
                              <div>{maskIp(peerIp, hideIp)}</div>
                              {peer.dns_name && (
                                <div className="truncate text-[10.5px] text-[var(--ds-text-secondary)]">
                                  {peer.dns_name}
                                </div>
                              )}
                            </td>
                            <td className="px-4 py-2.5 text-[11px]">
                              {ping?.reachable ? <>
                                <div className="font-medium">{ping.via.replaceAll("Unknown", tr("状态未知"))}</div>
                                <div className="mono mt-1 text-[10.5px] text-[var(--ds-text-secondary)]">
                                  {tr("{0} 次响应", ping.sample_count ?? 1)}
                                  {ping.latency_ms !== null ? ` · ${ping.latency_ms.toFixed(1)} ms` : ""}
                                </div>
                              </> : <span className="text-[var(--ds-text-secondary)]">
                                {ping ? (ping.via === "Unknown" ? tr("状态未知") : tr("Ping 超时")) : tr("尚未探测")}
                              </span>}
                            </td>
                            <td className="px-4 py-2.5 text-right">
                              <div className="flex justify-end gap-1.5">
                                <button
                                  type="button"
                                  disabled={loading[`ping-${peerIp}`] || !peer.online || !tsReport.running || loading.tailscale}
                                  onClick={() => pingPeer(peerIp)}
                                  className="hig-bezel rounded-lg px-2.5 py-1 text-[11px] font-medium disabled:opacity-40"
                                >
                                  {loading[`ping-${peerIp}`] ? "Ping…" : "Ping"}
                                </button>
                                {peer.exit_node_option && (
                                  <button
                                    type="button"
                                    disabled={loading.tsExit || (!peer.is_exit_node && (tunActive || !peer.online || !tsReport.running))}
                                    onClick={() =>
                                      runTask(
                                        "tsExit",
                                        () =>
                                          api.tailscaleSetExitNode(peer.is_exit_node ? null : peerIp),
                                        (r) => {
                                          setTsReport(r);
                                          onNotify(
                                            peer.is_exit_node
                                              ? tr("已取消 Tailscale Exit Node")
                                              : tr("已切换 Tailscale Exit Node 为 {0}", peer.hostname),
                                          );
                                        },
                                      )
                                    }
                                    className={`rounded-lg px-2.5 py-1 text-[11px] font-medium ${
                                      peer.is_exit_node
                                        ? "bg-[var(--ds-amber)]/15 text-[var(--ds-amber)]"
                                        : "bg-[var(--ds-accent)] text-[var(--ds-on-accent)]"
                                    }`}
                                  >
                                    {peer.is_exit_node ? tr("取消出口") : tr("设为出口")}
                                  </button>
                                )}
                              </div>
                            </td>
                          </tr>
                        );
                      })}
                      {tsReport.peers.length === 0 && (
                        <tr>
                          <td colSpan={4} className="p-6 text-center text-[var(--ds-text-secondary)]">
                            {tr("当前 Tailnet 下暂无其他节点")}
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </section>
            </>
          )}
          <EmbeddedCheck />
        </div>
      )}

      {/* TAB 3: Local Processes, Listening Ports & VPN App Firewall Linkage */}
      {tab === "sockets" && (
        <div className="space-y-5">
          <div className="hig-card flex flex-wrap items-center justify-between gap-2 rounded-2xl p-2 pl-3">
            <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
              <Search className="h-4 w-4 shrink-0 text-[var(--ds-text-secondary)]" />
              <input
                value={socketFilter}
                onChange={(e) => setSocketFilter(e.target.value)}
                placeholder={tr("过滤进程名、端口号或目标 IP...")}
                className="min-w-[160px] flex-1 bg-transparent py-1 text-[12.5px] focus:outline-none"
              />
              <button
                type="button"
                role="switch"
                aria-checked={exposedOnly}
                onClick={() => setExposedOnly((v) => !v)}
                className={`inline-flex h-7 items-center gap-1.5 rounded-lg border px-2.5 text-[11px] font-medium transition ${
                  exposedOnly
                    ? "border-[var(--ds-amber)]/45 bg-[var(--ds-amber)]/14 text-[var(--ds-amber)]"
                    : "border-[var(--ds-separator)] bg-[var(--ds-control-bg)] text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
                }`}
              >
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    exposedOnly ? "bg-[var(--ds-amber)]" : "bg-[var(--ds-text-secondary)]/45"
                  }`}
                />
                {tr("仅看局域网暴露 (0.0.0.0)")}
              </button>
            </div>
            <div className="flex shrink-0 items-center gap-1.5">
              <button
                type="button"
                disabled={loading.aiPreset}
                onClick={() =>
                  runTask(
                    "aiPreset",
                    () => api.applyAiAppsProxyPreset(),
                    (snap) => {
                      onSnapshotUpdate(snap);
                      api.getSettings().then(setSettings).catch(() => {});
                      onNotify(
                        tr("已为 Claude / ChatGPT / Codex / Gemini / Antigravity / Cursor 添加核心代理规则并热重载内核"),
                      );
                    },
                  )
                }
                className="hig-bezel inline-flex h-7 items-center gap-1 rounded-lg px-2.5 text-[11.5px] font-medium text-[var(--ds-accent)] disabled:opacity-50"
              >
                <Zap className="h-3.5 w-3.5" />
                {tr("AI 应用预设")}
              </button>
              <button
                type="button"
                disabled={loading.sockets}
                onClick={() => loadSockets(true)}
                className="inline-flex h-7 items-center gap-1.5 rounded-full bg-[var(--ds-accent)] px-3.5 text-[11.5px] font-medium text-[var(--ds-on-accent)] transition hover:opacity-90 disabled:opacity-50"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${loading.sockets ? "animate-spin" : ""}`} />
                {tr("重新扫描")}
              </button>
            </div>
          </div>

          {/* Active VPN per-process rules */}
          {settings && settings.app_route_rules && settings.app_route_rules.length > 0 && (
            <section>
              <div className="mb-2 flex items-center justify-between px-1">
                <h2 className="hig-section-header">{tr("已配置的 VPN 应用级出站规则")}</h2>
                <span className="text-[11px] text-[var(--ds-text-secondary)]">
                  {tr("开启 TUN 模式时对全部应用与终端进程生效")}
                </span>
              </div>
              {!bundledKernel && !isWindows && settings.app_route_rules.some((r) => r.enabled) && (
                <p role="alert" className="mb-2 px-1 text-[11.5px] text-[var(--ds-amber)]">{tr(UNSEEN_APPS)}</p>
              )}
              <div className="hig-card flex flex-wrap gap-2 rounded-2xl p-3.5">
                {settings.app_route_rules.map((r) => (
                  <div
                    key={r.id}
                    className="flex items-center gap-1.5 rounded-full border border-[var(--ds-separator)] bg-[var(--ds-surface)] px-2.5 py-1 text-[11.5px]"
                  >
                    <span className="mono font-medium">{r.process_name}</span>
                    <span
                      className={`rounded-full px-1.5 py-0.2 text-[10px] font-medium ${
                        r.action === "block"
                          ? "bg-[var(--ds-red)]/14 text-[var(--ds-red)]"
                          : r.action === "proxy"
                            ? "bg-[var(--ds-accent)]/14 text-[var(--ds-accent)]"
                            : "bg-[var(--ds-green)]/14 text-[var(--ds-green)]"
                      }`}
                    >
                      {r.action === "block" ? tr("阻断拦截") : r.action === "proxy" ? tr("走代理") : tr("直连")}
                    </span>
                    <button
                      type="button"
                      onClick={() => handleDeleteAppRule(r.id)}
                      className="text-[var(--ds-text-secondary)] hover:text-[var(--ds-red)]"
                      title={tr("删除规则")}
                    >
                      <Trash2 className="h-3 w-3" />
                    </button>
                  </div>
                ))}
              </div>
            </section>
          )}

          {/* Listening ports table */}
          <section>
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2 px-1">
              <h2 className="hig-section-header tabular-nums">
                {tr("本机监听端口 (")}{filteredListening.length}{tr("，局域网暴露 ")}{socketsSnap?.exposed_lan_count ?? 0}{tr(" 个)")}
              </h2>
              <span className="text-[11px] text-[var(--ds-text-secondary)]">
                {tr("绑定 0.0.0.0 / * 的端口可被同一 Wi-Fi 下其他设备访问")}
              </span>
            </div>
            <div className="hig-card overflow-hidden rounded-2xl">
              <div className="max-h-72 overflow-auto">
                <table className="w-full text-left text-[12px]">
                  <thead className="sticky top-0 border-b border-[var(--ds-separator)] bg-[var(--ds-card-cell)] text-[11px] text-[var(--ds-text-secondary)]">
                    <tr>
                      <th className="px-4 py-2 font-medium">{tr("进程 / PID")}</th>
                      <th className="px-4 py-2 font-medium">{tr("监听地址:端口")}</th>
                      <th className="px-4 py-2 font-medium">{tr("暴露风险评估")}</th>
                      <th className="px-4 py-2 text-right font-medium">{tr("操作")}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--ds-separator)]">
                    {filteredListening.map((s, idx) => (
                      <tr
                        key={`${s.pid}-${s.local_port}-${idx}`}
                        className="transition-colors hover:bg-[var(--ds-row-hover)]"
                      >
                        <td className="px-4 py-2.5">
                          <div className="font-medium">{s.process_name}</div>
                          <div className="mono text-[10.5px] text-[var(--ds-text-secondary)]">
                            PID {s.pid} · {s.user} · {s.protocol}
                          </div>
                        </td>
                        <td className="mono px-4 py-2.5">
                          <span className={s.exposed_lan ? "font-semibold text-[var(--ds-amber)]" : ""}>
                            {maskIp(s.local_addr, hideIp)}:{s.local_port}
                          </span>
                        </td>
                        <td className="px-4 py-2.5 text-[11.5px]">
                          {s.exposed_lan ? (
                            <span className="rounded-full bg-[var(--ds-amber)]/14 px-2 py-0.5 text-[10.5px] font-medium text-[var(--ds-amber)]">
                              {s.risk_note ?? tr("局域网可访问")}
                            </span>
                          ) : (
                            <span className="text-[var(--ds-green)]">{tr("仅本机回环 (安全)")}</span>
                          )}
                        </td>
                        <td className="px-4 py-2.5 text-right">
                          {confirmKillPid === s.pid ? (
                            <div className="inline-flex items-center gap-1">
                              <button
                                type="button"
                                onClick={() => handleKillPid(s.pid, s.process_name)}
                                className="rounded-lg bg-[var(--ds-red)] px-2.5 py-0.5 text-[10.5px] font-medium text-white"
                              >
                                {tr("确认终止")}
                              </button>
                              <button
                                type="button"
                                onClick={() => setConfirmKillPid(null)}
                                className="hig-bezel rounded-lg px-2 py-0.5 text-[10.5px]"
                              >
                                {tr("取消")}
                              </button>
                            </div>
                          ) : (
                            <button
                              type="button"
                              onClick={() => setConfirmKillPid(s.pid)}
                              className="hig-bezel rounded-lg px-2.5 py-0.5 text-[10.5px] text-[var(--ds-red)] hover:bg-[var(--ds-red)]/12"
                              title={tr("二次确认后终止该进程以释放端口")}
                            >
                              {tr("释放端口")}
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                    {filteredListening.length === 0 && (
                      <tr>
                        <td colSpan={4} className="p-6 text-center text-[var(--ds-text-secondary)]">
                          {loading.sockets ? tr("扫描本机监听端口中...") : tr("无匹配的监听端口")}
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </section>

          {/* Active processes with VPN linkage */}
          <section>
            <div className="mb-2 flex items-center justify-between px-1">
              <h2 className="hig-section-header tabular-nums">
                {tr("本机联网进程汇总 (")}{filteredProcesses.length})
              </h2>
              <span className="text-[11px] text-[var(--ds-text-secondary)]">
                {tr("一键联动 VPN 分流或阻断")}
              </span>
            </div>
            <div className="hig-card overflow-hidden rounded-2xl">
              <div className="max-h-72 overflow-auto">
                <table className="w-full text-left text-[12px]">
                  <thead className="sticky top-0 border-b border-[var(--ds-separator)] bg-[var(--ds-card-cell)] text-[11px] text-[var(--ds-text-secondary)]">
                    <tr>
                      <th className="px-4 py-2 font-medium">{tr("进程")}</th>
                      <th className="px-4 py-2 font-medium">{tr("活跃外连 / 监听")}</th>
                      <th className="px-4 py-2 font-medium">{tr("近期连接目标")}</th>
                      <th className="px-4 py-2 text-right font-medium">{tr("VPN 策略联动")}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--ds-separator)]">
                    {filteredProcesses.slice(0, 40).map((p) => (
                      <tr
                        key={`${p.pid}-${p.process_name}`}
                        className="transition-colors hover:bg-[var(--ds-row-hover)]"
                      >
                        <td className="px-4 py-2.5">
                          <div className="font-medium">{p.process_name}</div>
                          <div className="mono text-[10.5px] text-[var(--ds-text-secondary)]">
                            PID {p.pid}
                          </div>
                        </td>
                        <td className="mono px-4 py-2.5 text-[11px]">
                          {tr("外连 ")}{p.outbound_count}{tr(" · 监听 ")}{p.listen_count}
                        </td>
                        <td className="mono max-w-[220px] truncate px-4 py-2.5 text-[10.5px] text-[var(--ds-text-secondary)]">
                          {p.remote_hosts.slice(0, 3).map((h) => maskIp(h, hideIp)).join(", ") || "-"}
                        </td>
                        <td className="px-4 py-2.5 text-right">
                          <div className="flex justify-end gap-1">
                            <button
                              type="button"
                              onClick={() => handleSetAppRule(p.process_name, "proxy")}
                              className="rounded-full bg-[var(--ds-accent)]/14 px-2.5 py-0.5 text-[10.5px] font-medium text-[var(--ds-accent)] hover:bg-[var(--ds-accent)]/22"
                            >
                              {tr("走代理")}
                            </button>
                            <button
                              type="button"
                              onClick={() => handleSetAppRule(p.process_name, "direct")}
                              className="rounded-full bg-[var(--ds-green)]/14 px-2.5 py-0.5 text-[10.5px] font-medium text-[var(--ds-green)] hover:bg-[var(--ds-green)]/22"
                            >
                              {tr("直连")}
                            </button>
                            <button
                              type="button"
                              onClick={() => handleSetAppRule(p.process_name, "block")}
                              className="inline-flex items-center gap-0.5 rounded-full bg-[var(--ds-red)]/14 px-2.5 py-0.5 text-[10.5px] font-medium text-[var(--ds-red)] hover:bg-[var(--ds-red)]/22"
                            >
                              <Ban className="h-2.5 w-2.5" />
                              {tr("拦截")}
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </section>
        </div>
      )}

      {/* TAB 4: LAN Device Radar & Bonjour Discovery */}
      {tab === "radar" && (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-2 px-0.5">
            <span className="text-[12px] text-[var(--ds-text-secondary)]">
              {tr("扫描当前子网 ")}{scrubIpAddresses(radarReport?.subnet_cidr ?? "", hideIp)}{tr(" 活跃设备、识别硬件厂商、发现 Bonjour 服务并标记新设备")}
            </span>
            <button
              type="button"
              disabled={loading.radar}
              onClick={loadRadar}
              className="inline-flex h-7 items-center gap-1.5 rounded-full bg-[var(--ds-accent)] px-3.5 text-[11.5px] font-medium text-[var(--ds-on-accent)] transition hover:opacity-90 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading.radar ? "animate-spin" : ""}`} />
              {loading.radar ? tr("扫描子网中...") : tr("重新扫描局域网")}
            </button>
          </div>

          {radarReport && (
            <>
              <section>
                <div className="mb-2 flex items-center justify-between px-1">
                  <h2 className="hig-section-header tabular-nums">
                    {tr("发现局域网设备 (")}{radarReport.devices.length}{tr(" 台)")}
                  </h2>
                  {radarReport.new_device_count > 0 && (
                    <span className="rounded-full bg-[var(--ds-amber)]/15 px-2.5 py-0.5 text-[11px] font-medium text-[var(--ds-amber)]">
                      {tr("本次新发现 ")}{radarReport.new_device_count}{tr(" 台设备")}
                    </span>
                  )}
                </div>
                <div className="hig-card overflow-auto rounded-2xl">
                  <table className="w-full text-left text-[12px]">
                    <thead className="border-b border-[var(--ds-separator)] text-[11px] text-[var(--ds-text-secondary)]">
                      <tr>
                        <th className="px-4 py-2.5 font-medium">{tr("IP 地址")}</th>
                        <th className="px-4 py-2.5 font-medium">{tr("MAC / 硬件厂商")}</th>
                        <th className="px-4 py-2.5 font-medium">{tr("角色与主机名")}</th>
                        <th className="px-4 py-2.5 font-medium">{tr("开放服务端口")}</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--ds-separator)]">
                      {radarReport.devices.map((d) => (
                        <tr key={`${d.ip}-${d.mac}`} className="transition-colors hover:bg-[var(--ds-row-hover)]">
                          <td className="mono px-4 py-2.5 font-medium">{maskIp(d.ip, hideIp)}</td>
                          <td className="px-4 py-2.5">
                            <div className="mono text-[11px]">{maskMacAddress(d.mac, hideIp)}</div>
                            <div className="text-[10.5px] text-[var(--ds-text-secondary)]">
                              {d.vendor ?? tr("未知厂商")}
                            </div>
                          </td>
                          <td className="px-4 py-2.5">
                            <div className="flex flex-wrap items-center gap-1.5">
                              {d.is_gateway && (
                                <span className="rounded-full bg-[var(--ds-accent)]/14 px-2 py-0.5 text-[10px] font-medium text-[var(--ds-accent)]">
                                  {tr("网关路由器")}
                                </span>
                              )}
                              {d.is_self && (
                                <span className="rounded-full bg-[var(--ds-green)]/14 px-2 py-0.5 text-[10px] font-medium text-[var(--ds-green)]">
                                  {tr("本机")}
                                </span>
                              )}
                              {d.is_new && (
                                <span className="rounded-full bg-[var(--ds-amber)]/15 px-2 py-0.5 text-[10px] font-medium text-[var(--ds-amber)]">
                                  {tr("新设备")}
                                </span>
                              )}
                              {d.hostname && <span className="text-[11.5px]">{d.hostname}</span>}
                            </div>
                          </td>
                          <td className="mono px-4 py-2.5 text-[11px] text-[var(--ds-text-secondary)]">
                            {d.open_hint_ports.length > 0
                              ? d.open_hint_ports.map((p) => `:${p}`).join(" ")
                              : "-"}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>

              {radarReport.bonjour_services.length > 0 && (
                <section>
                  <div className="mb-2 px-1">
                    <h2 className="hig-section-header tabular-nums">
                      {tr("Bonjour / mDNS 局域网广播服务 (")}{radarReport.bonjour_services.length})
                    </h2>
                  </div>
                  <div className="hig-card flex flex-wrap gap-2 rounded-2xl p-4">
                    {radarReport.bonjour_services.map((svc, idx) => (
                      <div
                        key={`${svc.name}-${svc.service_type}-${idx}`}
                        className="flex items-center gap-1.5 rounded-full border border-[var(--ds-separator)] bg-[var(--ds-surface)] px-3 py-1 text-[11.5px]"
                      >
                        <Laptop className="h-3 w-3 text-[var(--ds-accent)]" />
                        <span className="font-medium">{svc.name}</span>
                        <span className="mono text-[10px] text-[var(--ds-text-secondary)]">
                          {svc.service_type}
                        </span>
                      </div>
                    ))}
                  </div>
                </section>
              )}
            </>
          )}
        </div>
      )}

      {/* TAB 5: Stealth Shield Audit & On-Demand Recon Toolbox */}
      {tab === "stealth" && (
        <div className="space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-2 px-0.5">
            <span className="text-[12px] text-[var(--ds-text-secondary)]">
              {tr("本机安全隐身体检（防火墙、隐身模式、暴露面、公共 Wi-Fi 加固）与链路侦查工具箱")}
            </span>
            <button
              type="button"
              disabled={loading.stealth}
              onClick={() => loadStealth(true)}
              className="inline-flex h-7 items-center gap-1.5 rounded-full bg-[var(--ds-accent)] px-3.5 text-[11.5px] font-medium text-[var(--ds-on-accent)] transition hover:opacity-90 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading.stealth ? "animate-spin" : ""}`} />
              {tr("重新体检")}
            </button>
          </div>

          {stealthReport && (
            <div className="hig-card overflow-hidden rounded-2xl text-[12px]">
              <div className="flex flex-wrap items-center justify-between gap-4 px-5 py-4">
                <div>
                  <div className="text-[11.5px] font-medium text-[var(--ds-text-secondary)]">
                    {tr("本机网络隐身与安全评分")}
                  </div>
                  <div className="mt-1 flex items-baseline gap-2">
                    <span
                      className={`mono text-3xl font-bold tracking-tight ${
                        stealthReport.score >= 85
                          ? "text-[var(--ds-green)]"
                          : stealthReport.score >= 65
                            ? "text-[var(--ds-amber)]"
                            : "text-[var(--ds-red)]"
                      }`}
                    >
                      {stealthReport.score}
                    </span>
                    <span className="text-[12px] text-[var(--ds-text-secondary)]">
                      / 100 · {stealthReport.grade}
                    </span>
                  </div>
                </div>
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    disabled={loading.fw}
                    onClick={() =>
                      runTask(
                        "fw",
                        () => api.setMacosStealthFirewall(true, true),
                        () => {
                          onNotify(tr("已开启 macOS 应用防火墙 + 隐身模式 (Stealth Mode)"));
                          loadStealth(true);
                        },
                      )
                    }
                    className="inline-flex h-7 items-center gap-1.5 rounded-full bg-[var(--ds-accent)] px-3.5 text-[11.5px] font-medium text-[var(--ds-on-accent)] disabled:opacity-50"
                  >
                    <Lock className="h-3.5 w-3.5" />
                    {tr("防火墙 + 隐身模式")}
                  </button>
                  <button
                    type="button"
                    disabled={loading.wifiShield}
                    onClick={() =>
                      runTask(
                        "wifiShield",
                        () => api.applyPublicWifiShield(),
                        (snap) => {
                          onSnapshotUpdate(snap);
                          onNotify(tr("已启用公共 Wi-Fi 隐身加固（关闭 LAN 共享、禁 IPv6、托管 DoH、阻断 QUIC + 广告遥测 + TFO）"));
                          loadStealth(true);
                        },
                      )
                    }
                    className="hig-bezel inline-flex h-7 items-center gap-1.5 rounded-lg px-2.5 text-[11.5px] font-medium text-[var(--ds-green)] disabled:opacity-50"
                  >
                    <Zap className="h-3.5 w-3.5" />
                    {tr("公共 Wi-Fi 加固")}
                  </button>
                  <button
                    type="button"
                    onClick={onFlushDns}
                    className="hig-bezel inline-flex h-7 items-center gap-1.5 rounded-lg px-2.5 text-[11.5px] font-medium disabled:opacity-50"
                  >
                    <RefreshCw className="h-3.5 w-3.5" />
                    {tr("刷新 DNS 缓存")}
                  </button>
                  <button
                    type="button"
                    disabled={loading.adShield}
                    onClick={() => {
                      const next = !(settings?.block_ads_telemetry ?? false);
                      runTask(
                        "adShield",
                        () => api.setAdsTelemetryShield(next),
                        (snap) => {
                          onSnapshotUpdate(snap);
                          api.getSettings().then(setSettings).catch(() => {});
                          onNotify(next ? tr("已开启广告与后台遥测域名拦截并热重载") : tr("已关闭广告与后台遥测拦截"));
                        },
                      );
                    }}
                    className={`inline-flex h-7 items-center gap-1.5 rounded-lg border px-2.5 text-[11.5px] font-medium disabled:opacity-50 ${
                      settings?.block_ads_telemetry
                        ? "border-[var(--ds-accent)]/45 bg-[var(--ds-accent)]/12 text-[var(--ds-accent)]"
                        : "hig-bezel text-[var(--ds-text-secondary)]"
                    }`}
                  >
                    <ShieldCheck className="h-3.5 w-3.5" />
                    {settings?.block_ads_telemetry ? tr("广告/遥测拦截：已开") : tr("广告/遥测拦截")}
                  </button>
                </div>
              </div>

              <div className="h-px bg-[var(--ds-separator)]" />

              <div className="hig-ai-grid gap-px bg-[var(--ds-separator)]">
                {stealthReport.checks.map((c) => (
                  <div key={c.id} className="hig-grid-cell flex items-start gap-2.5 px-4 py-3">
                    <span className="mt-0.5 shrink-0">{renderStatusIcon(c.status)}</span>
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5 font-medium">
                        <span>{c.title}</span>
                        <span className="rounded-full bg-black/6 px-1.5 py-0.2 text-[9.5px] text-[var(--ds-text-secondary)] dark:bg-white/10">
                          {c.category}
                        </span>
                      </div>
                      <div className="mt-0.5 text-[11px] text-[var(--ds-text-secondary)]">{c.detail}</div>
                      {c.action_hint && (
                        <div className="mt-0.5 text-[10.5px] text-[var(--ds-accent)]">→ {c.action_hint}</div>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Network Stack Initializer Presets + OS-Native & Extension Toolchain Audit */}
          <section>
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2 px-1">
              <h2 className="hig-section-header">{tr("一键网络初始化预设与系统命令箱")}</h2>
              <span className="text-[11px] text-[var(--ds-text-secondary)]">
                {tr("优先调用系统内置工具，兼容终端 ")}<code className="mono">nodalroute local</code>
              </span>
            </div>

            <div className="hig-card overflow-hidden rounded-2xl text-[12px]">
              <div className="hig-local-grid gap-px bg-[var(--ds-separator)]">
                <button
                  type="button"
                  disabled={loading["preset-ai_dev"]}
                  onClick={() => applyInitPreset("ai_dev", tr("AI 隐私开发栈"))}
                  className="hig-grid-cell p-4 text-left disabled:opacity-50"
                >
                  <div className="flex items-center justify-between gap-2 font-semibold">
                    <span>{tr("AI 隐私开发栈")}</span>
                    <span className="rounded-full bg-[var(--ds-accent)]/14 px-2 py-0.5 text-[10px] font-medium text-[var(--ds-accent)]">
                      {tr("推荐")}
                    </span>
                  </div>
                  <div className="mt-1.5 text-[11px] leading-relaxed text-[var(--ds-text-secondary)]">
                    {tr("托管 DoH · 禁 IPv6 · 阻断 QUIC + TFO · Tailscale 共存 · 四大 AI 稳定护航 · 广告拦截")}
                  </div>
                </button>
                <button
                  type="button"
                  disabled={loading["preset-fast_dev"]}
                  onClick={() => applyInitPreset("fast_dev", tr("极速日常开发栈"))}
                  className="hig-grid-cell p-4 text-left disabled:opacity-50"
                >
                  <div className="font-semibold">{tr("极速日常开发栈")}</div>
                  <div className="mt-1.5 text-[11px] leading-relaxed text-[var(--ds-text-secondary)]">
                    {tr("托管 DoH · 禁 IPv6 · 阻断 QUIC · 开启 TFO · 不拦截广告")}
                  </div>
                </button>
                <button
                  type="button"
                  disabled={loading["preset-public_wifi"]}
                  onClick={() => applyInitPreset("public_wifi", tr("公共 Wi-Fi 强隐身栈"))}
                  className="hig-grid-cell p-4 text-left disabled:opacity-50"
                >
                  <div className="font-semibold">{tr("公共 Wi-Fi 强隐身栈")}</div>
                  <div className="mt-1.5 text-[11px] leading-relaxed text-[var(--ds-text-secondary)]">
                    {tr("关闭 LAN 代理共享 · 禁 IPv6 · 托管 DoH · 阻断 QUIC + 广告遥测")}
                  </div>
                </button>
              </div>

              {toolchainReport && (
                <div className="border-t border-[var(--ds-separator)] p-4">
                  <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2 text-[11.5px]">
                    <span className="font-medium tabular-nums">
                      {tr("本机网络工具链（")}{toolchainReport.platform}{tr("）：系统内置")}{" "}
                      <strong className="text-[var(--ds-green)]">
                        {toolchainReport.builtin_ready}/{toolchainReport.builtin_total}
                      </strong>{" "}
                      {tr("· 可选扩展")}{" "}
                      <strong className="text-[var(--ds-accent)]">
                        {toolchainReport.extension_ready}/{toolchainReport.extension_total}
                      </strong>
                    </span>
                    <span className="text-[10.5px] text-[var(--ds-text-secondary)]">
                      {tr("优先使用系统自带能力，扩展工具按需安装")}
                    </span>
                  </div>
                  <div className="hig-ai-grid gap-1.5">
                    {toolchainReport.tools.map((t) => (
                      <div
                        key={t.name}
                        className="flex items-center justify-between gap-2 rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/75 px-3 py-2 text-[11px]"
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5">
                            <span
                              className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                                t.available ? "bg-[var(--ds-green)]" : "bg-black/20 dark:bg-white/25"
                              }`}
                            />
                            <span className="mono font-medium">{t.name}</span>
                            <span className="rounded-full bg-black/6 px-1.5 py-0.2 text-[9.5px] text-[var(--ds-text-secondary)] dark:bg-white/10">
                              {t.category === "builtin" ? tr("系统内置") : tr("扩展")}
                            </span>
                          </div>
                          <div className="mt-0.5 truncate text-[10.5px] text-[var(--ds-text-secondary)]">
                            {t.role}
                          </div>
                        </div>
                        <div className="mono shrink-0 text-[10.5px] text-[var(--ds-text-secondary)]">
                          {t.available ? tr("就绪") : t.install_hint ?? tr("未安装")}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </section>

          {/* On-Demand Recon Toolbox: Traceroute / TLS Cert / Multi-DNS Poisoning Check */}
          <section>
            <div className="mb-2 px-1">
              <h2 className="hig-section-header">{tr("链路侦查工具箱（DNS 污染 · TLS 审计 · Traceroute）")}</h2>
            </div>
            <div className="hig-card space-y-3 rounded-2xl p-4 text-[12px]">
              <div className="flex flex-wrap items-center gap-2">
                <input
                  value={reconHost}
                  onChange={(e) => setReconHost(e.target.value)}
                  placeholder={tr("输入域名或 IP，例如 claude.ai / github.com / 1.1.1.1")}
                  className="hig-input mono min-w-0 flex-1 rounded-xl px-3 py-1.5 text-[12px]"
                />
                <button
                  type="button"
                  disabled={loading.dns}
                  onClick={() => runTask("dns", () => api.compareDnsResolvers(reconHost), setDnsReport)}
                  className="hig-bezel inline-flex h-8 items-center gap-1.5 rounded-xl px-3 text-[11.5px] font-medium disabled:opacity-50"
                >
                  <Globe className="h-3.5 w-3.5 text-[var(--ds-accent)]" />
                  {loading.dns ? tr("比对中...") : tr("DNS 污染比对")}
                </button>
                <button
                  type="button"
                  disabled={loading.tls}
                  onClick={() => runTask("tls", () => api.inspectTlsCert(reconHost, 443), setTlsReport)}
                  className="hig-bezel inline-flex h-8 items-center gap-1.5 rounded-xl px-3 text-[11.5px] font-medium disabled:opacity-50"
                >
                  <ShieldAlert className="h-3.5 w-3.5 text-[var(--ds-green)]" />
                  {loading.tls ? tr("审计中...") : tr("TLS 证书透视")}
                </button>
                <button
                  type="button"
                  disabled={loading.trace}
                  onClick={() => runTask("trace", () => api.runTraceroute(reconHost), setTraceReport)}
                  className="hig-bezel inline-flex h-8 items-center gap-1.5 rounded-xl px-3 text-[11.5px] font-medium disabled:opacity-50"
                >
                  <Route className="h-3.5 w-3.5 text-[var(--ds-amber)]" />
                  {loading.trace ? tr("追踪中...") : "Traceroute"}
                </button>
              </div>

              {dnsReport && (
                <div className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/75 p-3">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold">{tr("多源 DNS 解析比对：")}{dnsReport.domain}</span>
                    <span
                      className={`text-[11px] font-medium ${
                        dnsReport.consistent ? "text-[var(--ds-green)]" : "text-[var(--ds-amber)]"
                      }`}
                    >
                      {dnsReport.verdict}
                    </span>
                  </div>
                  <div className="hig-local-grid mt-2.5 gap-2">
                    {dnsReport.entries.map((e) => (
                      <div
                        key={e.resolver_name}
                        className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-card-cell)] p-2.5"
                      >
                        <div className="flex items-center justify-between text-[11px] font-medium">
                          <span>{e.resolver_name}</span>
                          <span className="mono text-[10px] text-[var(--ds-text-secondary)]">{e.latency_ms} ms</span>
                        </div>
                        <div className="mono mt-1 break-all text-[10.5px] text-[var(--ds-text-secondary)]">
                          {e.ok ? e.ips.map(ip => maskIp(ip, hideIp)).join(", ") || tr("无 A 记录") : e.error ?? tr("失败")}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {tlsReport && (
                <div className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/75 p-3">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold">
                      {tr("TLS 证书审计：")}{scrubIpAddresses(tlsReport.host, hideIp)}:{tlsReport.port}
                    </span>
                    <span
                      className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
                        tlsReport.verify_ok
                          ? "bg-[var(--ds-green)]/14 text-[var(--ds-green)]"
                          : "bg-[var(--ds-red)]/14 text-[var(--ds-red)]"
                      }`}
                    >
                      {tlsReport.verify_ok ? tr("证书链校验通过") : tlsReport.verify_message}
                    </span>
                  </div>
                  <div className="mono mt-2 grid grid-cols-1 gap-1 text-[11px] text-[var(--ds-text-secondary)] @min-[560px]:grid-cols-2">
                    <div>{tr("协议 / 套件：")}{tlsReport.tls_version ?? "-"} · {tlsReport.cipher ?? "-"}</div>
                    <div>{tr("握手耗时：")}{tlsReport.latency_ms} ms</div>
                    <div className="truncate">{tr("主体：")}{tlsReport.subject ?? "-"}</div>
                    <div className="truncate">{tr("颁发机构：")}{tlsReport.issuer ?? "-"}</div>
                    <div>{tr("生效时间：")}{tlsReport.not_before ?? "-"}</div>
                    <div>{tr("到期时间：")}{tlsReport.not_after ?? "-"}</div>
                  </div>
                  {tlsReport.san_domains.length > 0 && (
                    <div className="mono mt-1.5 truncate text-[10.5px] text-[var(--ds-text-secondary)]">
                      SAN: {tlsReport.san_domains.join(", ")}
                    </div>
                  )}
                </div>
              )}

              {traceReport && (
                <div className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/75 p-3">
                  <div className="mb-2 flex items-center justify-between">
                    <span className="font-semibold">{tr("Traceroute 路由路径：")}{scrubIpAddresses(traceReport.target, hideIp)}</span>
                    <span className="mono text-[10.5px] text-[var(--ds-text-secondary)]">
                      {tr("共 ")}{new Set(traceReport.hops.map(h => h.hop)).size}{tr(" 跳")}
                    </span>
                  </div>
                  {traceReport.raw_error && (
                    <div className="mb-2 text-[11px] text-[var(--ds-amber)]">{statusLabel(traceReport.raw_error)}</div>
                  )}
                  <div className="max-h-48 divide-y divide-[var(--ds-separator)] overflow-auto rounded-lg border border-[var(--ds-separator)] bg-[var(--ds-card-cell)] font-mono text-[11px]">
                    {traceReport.hops.map((h) => (
                      <div key={`${h.hop}-${h.ip}`} className="flex items-center justify-between px-3 py-1.5">
                        <span>
                          <span className="inline-block w-6 text-[var(--ds-text-secondary)]">#{h.hop}</span>
                          {h.timed_out ? (
                            <span className="text-[var(--ds-text-secondary)]">{tr("* * (路由未响应)")}</span>
                          ) : (
                            <span>{maskIp(h.ip, hideIp)}</span>
                          )}
                        </span>
                        <span className="text-[var(--ds-text-secondary)]">
                          {h.rtt_ms.length > 0 ? h.rtt_ms.map((v) => `${v} ms`).join(" / ") : "-"}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </section>
        </div>
      )}
    </div>
  );
});
