import React, { useEffect, useState } from "react";
import {
  X,
  FlaskConical,
  ArrowRight,
  Stethoscope,
  RotateCcw,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  Search,
  Radio,
  ShieldAlert,
} from "lucide-react";
import type {
  ConnectionsSnapshot,
  DoctorReport,
  LogEntry,
  NetworkServiceProxy,
  ProfileMeta,
  RuleLabInput,
  RuleLabLiveProbe,
  RuleLabTrace,
  RuleProvenance,
} from "../types";
import { api, formatBytes, formatError, maskIp } from "../api";
import { ContextMenu, type ContextMenuItem } from "../components/ContextMenu";
import { NetworkProbePanel, type ProbeSection } from "../components/NetworkProbePanel";

export type ActivitySubtab = "connections" | "rules" | "logs" | "rulelab" | "doctor" | "probe";

interface Props {
  conns: ConnectionsSnapshot;
  logs: LogEntry[];
  profiles: ProfileMeta[];
  activeProfileId: string | null;
  hideIp: boolean;
  onToggleHideIp: () => void;
  requestedSubtab?: ActivitySubtab;
  requestedProbeSection?: ProbeSection;
  navNonce?: number;
  onRefresh: () => void;
  onClearLogs: () => void;
  onRefreshSnapshot: () => Promise<void>;
  onNotify: (msg: string) => void;
}

export const ActivityPage: React.FC<Props> = React.memo(({
  conns,
  logs,
  profiles,
  activeProfileId,
  hideIp,
  onToggleHideIp,
  requestedSubtab,
  requestedProbeSection,
  navNonce,
  onRefresh,
  onClearLogs,
  onRefreshSnapshot,
  onNotify,
}) => {
  const [subtab, setSubtab] = useState<ActivitySubtab>(requestedSubtab ?? "connections");
  const [probeSection, setProbeSection] = useState<ProbeSection>(requestedProbeSection ?? "exit");
  const [probeIntelQuery, setProbeIntelQuery] = useState<string | null>(null);
  const [probeJumpNonce, setProbeJumpNonce] = useState<number>(0);
  const [query, setQuery] = useState("");
  const [logLevel, setLogLevel] = useState<"all" | "info" | "warn" | "error">("all");
  const [menu, setMenu] = useState<{ x: number; y: number; items: ContextMenuItem[] } | null>(null);

  // Rule Lab state
  const [profileId, setProfileId] = useState(activeProfileId ?? profiles[0]?.id ?? "");
  const [target, setTarget] = useState("claude.ai");
  const [port, setPort] = useState("443");
  const [network, setNetwork] = useState<"tcp" | "udp">("tcp");
  const [processName, setProcessName] = useState("");
  const [trace, setTrace] = useState<RuleLabTrace | null>(null);
  const [liveProbe, setLiveProbe] = useState<RuleLabLiveProbe | null>(null);
  const [liveLoading, setLiveLoading] = useState(false);

  useEffect(() => {
    if (requestedSubtab) setSubtab(requestedSubtab);
    if (requestedProbeSection) {
      setProbeSection(requestedProbeSection);
      setProbeJumpNonce((n) => n + 1);
    }
  }, [requestedSubtab, requestedProbeSection, navNonce]);

  useEffect(() => {
    if (!profileId && (activeProfileId || profiles[0]?.id)) {
      setProfileId(activeProfileId ?? profiles[0]?.id ?? "");
    }
  }, [activeProfileId, profiles, profileId]);

  // Doctor state
  const [doctor, setDoctor] = useState<DoctorReport | null>(null);
  const [services, setServices] = useState<NetworkServiceProxy[]>([]);
  const [activeRules, setActiveRules] = useState<RuleProvenance[]>([]);
  const [rulesLoading, setRulesLoading] = useState(false);

  const loadActiveRules = async () => {
    const pid = profileId || activeProfileId || profiles[0]?.id;
    if (!pid) {
      setActiveRules([]);
      return;
    }
    setRulesLoading(true);
    try {
      const out = await api.previewCompile(pid);
      setActiveRules(out.provenance);
    } catch (e) {
      onNotify(formatError(e));
    } finally {
      setRulesLoading(false);
    }
  };

  const loadDoctor = async () => {
    try {
      const [doc, svcs] = await Promise.all([api.runDoctor(), api.listNetworkServices()]);
      setDoctor(doc);
      setServices(svcs);
    } catch (e) {
      onNotify(formatError(e));
    }
  };

  useEffect(() => {
    if (subtab === "doctor") loadDoctor();
    if (subtab === "rules") loadActiveRules();
  }, [subtab, profileId, activeProfileId]);

  const runSimulation = async (q?: RuleLabInput) => {
    const pid = profileId || activeProfileId || profiles[0]?.id;
    if (!pid) {
      onNotify("请先导入并选择一个配置");
      return;
    }
    const payload: RuleLabInput = q ?? {
      target: target.trim(),
      port: port ? Number(port) : null,
      network,
      process_name: processName.trim() || null,
    };
    try {
      setTrace(await api.simulateRuleLab(pid, payload));
    } catch (e) {
      onNotify(formatError(e));
    }
  };

  const runLiveVerification = async () => {
    const t = target.trim();
    if (!t) {
      onNotify("请输入需要实测的域名或 IP");
      return;
    }
    setLiveLoading(true);
    try {
      const p = port ? Number(port) : null;
      setLiveProbe(await api.verifyRuleLabLive(t, Number.isFinite(p) ? p : null));
    } catch (e) {
      onNotify(formatError(e));
    } finally {
      setLiveLoading(false);
    }
  };

  const inspectIpInProbe = (ipOrHost: string) => {
    setProbeIntelQuery(ipOrHost);
    setProbeSection("intel");
    setProbeJumpNonce((n) => n + 1);
    setSubtab("probe");
  };

  const inspectConnectionInLab = (q: RuleLabInput) => {
    setTarget(q.target);
    setPort(q.port ? String(q.port) : "");
    setNetwork(q.network.toLowerCase() === "udp" ? "udp" : "tcp");
    setProcessName(q.process_name ?? "");
    setSubtab("rulelab");
    runSimulation(q);
  };

  const qLower = query.toLowerCase();
  const filteredConns = conns.connections.filter(
    (c) =>
      c.host.toLowerCase().includes(qLower) ||
      (c.process ?? "").toLowerCase().includes(qLower) ||
      c.rule.toLowerCase().includes(qLower),
  );
  const filteredLogs = logs.filter((l) => {
    if (logLevel !== "all" && l.level.toLowerCase() !== logLevel) return false;
    return l.message.toLowerCase().includes(qLower);
  });
  const filteredRules = activeRules.filter(
    (r) =>
      r.summary.toLowerCase().includes(qLower) ||
      r.section.toLowerCase().includes(qLower) ||
      r.origin.origin.toLowerCase().includes(qLower),
  );

  return (
    <div className="mx-auto max-w-4xl space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex rounded-lg bg-black/6 p-0.5 text-xs dark:bg-white/8">
          {(
            [
              ["connections", `实时连接 (${conns.connections.length})`],
              ["rules", `生效规则 (${activeRules.length})`],
              ["logs", `内核日志 (${logs.length})`],
              ["rulelab", "分流推演"],
              ["doctor", "网络医生"],
              ["probe", "网络体检"],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              onClick={() => setSubtab(id)}
              className={`rounded-md px-3 py-1 font-medium transition ${
                subtab === id
                  ? "bg-[var(--ds-surface)] text-[var(--ds-text-primary)] shadow-xs"
                  : "text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        {(subtab === "connections" || subtab === "logs" || subtab === "rules") && (
          <div className="flex items-center gap-2">
            {subtab === "rules" && (
        <div className="space-y-3">
          <div className="flex items-center justify-between text-xs text-[var(--ds-text-secondary)]">
            <span>
              当前配置共生效 <strong className="text-[var(--ds-text-primary)]">{activeRules.length}</strong> 条路由规则
              {qLower ? `（匹配 ${filteredRules.length} 条）` : ""}
            </span>
            <button
              onClick={loadActiveRules}
              disabled={rulesLoading}
              className="rounded-lg border hig-hairline bg-[var(--ds-surface-elevated)] px-2.5 py-1 text-xs text-[var(--ds-text-primary)] hover:border-[var(--ds-accent)] disabled:opacity-40"
            >
              {rulesLoading ? "刷新中..." : "重新编译刷新"}
            </button>
          </div>
          <div className="max-h-[32rem] divide-y divide-[var(--ds-separator)] overflow-auto rounded-2xl border hig-hairline bg-[var(--ds-surface-elevated)]/65 text-xs">
            {filteredRules.map((r) => (
              <div
                key={r.index}
                className="flex items-center justify-between gap-3 px-3.5 py-2 hover:bg-black/3 dark:hover:bg-white/4"
              >
                <div className="mono min-w-0 flex-1 truncate">
                  <span className="mr-2 text-[var(--ds-text-secondary)]">#{r.index}</span>
                  <span>{r.summary}</span>
                </div>
                <span className="shrink-0 rounded-md bg-[var(--ds-accent)]/12 px-2 py-0.5 text-[10px] font-medium text-[var(--ds-accent)]">
                  {r.origin.origin}
                  {"name" in r.origin ? `: ${r.origin.name}` : ""}
                </span>
              </div>
            ))}
            {filteredRules.length === 0 && (
              <div className="p-10 text-center text-[var(--ds-text-secondary)]">
                {rulesLoading ? "正在加载生效规则..." : "暂无匹配的生效规则"}
              </div>
            )}
          </div>
        </div>
      )}

      {subtab === "logs" && (
              <select
                value={logLevel}
                onChange={(e) => setLogLevel(e.target.value as "all" | "info" | "warn" | "error")}
                className="rounded-lg border hig-hairline bg-[var(--ds-surface-elevated)] px-2.5 py-1.5 text-xs"
              >
                <option value="all">全部级别</option>
                <option value="info">Info</option>
                <option value="warn">Warn</option>
                <option value="error">Error</option>
              </select>
            )}
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="过滤域名 / 进程 / 规则..."
              className="rounded-lg border hig-hairline bg-[var(--ds-surface-elevated)] px-3 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-[var(--ds-accent)]"
            />
            {subtab === "connections" && conns.connections.length > 0 && (
              <button
                onClick={async () => {
                  try {
                    await api.closeAllConnections();
                    onRefresh();
                    onNotify("已断开全部活跃连接");
                  } catch (e) {
                    onNotify(formatError(e));
                  }
                }}
                className="rounded-lg border hig-hairline bg-[var(--ds-red)]/10 px-2.5 py-1.5 text-xs font-medium text-[var(--ds-red)] hover:bg-[var(--ds-red)]/20"
              >
                全部断开
              </button>
            )}
            {subtab === "logs" && logs.length > 0 && (
              <button
                onClick={onClearLogs}
                className="rounded-lg border hig-hairline bg-[var(--ds-surface-elevated)] px-2.5 py-1.5 text-xs text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
              >
                清空
              </button>
            )}
          </div>
        )}
      </div>

      {subtab === "connections" && (
        <div className="overflow-auto rounded-2xl border hig-hairline bg-[var(--ds-surface-elevated)]/65">
          <table className="w-full text-left text-xs">
            <thead className="border-b hig-hairline text-[var(--ds-text-secondary)]">
              <tr>
                <th className="p-3 font-medium">目标</th>
                <th className="p-3 font-medium">进程</th>
                <th className="p-3 font-medium">命中规则</th>
                <th className="p-3 font-medium">策略链</th>
                <th className="p-3 font-medium">流量</th>
                <th className="p-3 text-right font-medium">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--ds-separator)]">
              {filteredConns.map((c) => (
                <tr
                  key={c.id}
                  onContextMenu={(e) => {
                    e.preventDefault();
                    setMenu({
                      x: e.clientX,
                      y: e.clientY,
                      items: [
                        {
                          id: "lab",
                          label: "在分流推演中调试此连接",
                          onSelect: () =>
                            inspectConnectionInLab({
                              target: c.host,
                              port: c.destination_port ? Number(c.destination_port) : null,
                              network: c.network || "tcp",
                              process_name: c.process,
                            }),
                        },
                        {
                          id: "intel",
                          label: "查询目标 IP 情报 / DNSBL",
                          onSelect: () => inspectIpInProbe(c.destination_ip || c.host),
                        },
                        {
                          id: "copy",
                          label: "复制目标地址",
                          onSelect: () => {
                            navigator.clipboard.writeText(`${c.host}:${c.destination_port}`);
                            onNotify("已复制目标地址");
                          },
                        },
                        {
                          id: "close",
                          label: "断开此连接",
                          danger: true,
                          separatorBefore: true,
                          onSelect: () => api.closeConnection(c.id).then(onRefresh),
                        },
                      ],
                    });
                  }}
                  className="hover:bg-black/4 dark:hover:bg-white/4"
                >
                  <td className="mono p-3 font-medium">
                    {c.host}:{c.destination_port}
                  </td>
                  <td className="p-3 text-[var(--ds-text-secondary)]">{c.process ?? "-"}</td>
                  <td className="mono p-3 text-[var(--ds-accent)]">
                    {c.rule} {c.rule_payload}
                  </td>
                  <td className="p-3 text-[var(--ds-green)]">{c.chains.join(" → ")}</td>
                  <td className="mono p-3 text-[var(--ds-text-secondary)]">
                    ↑{formatBytes(c.upload)} ↓{formatBytes(c.download)}
                  </td>
                  <td className="p-3 text-right">
                    <div className="inline-flex gap-1">
                      <button
                        onClick={() =>
                          inspectConnectionInLab({
                            target: c.host,
                            port: c.destination_port ? Number(c.destination_port) : null,
                            network: c.network || "tcp",
                            process_name: c.process,
                          })
                        }
                        className="rounded p-1 text-[var(--ds-text-secondary)] hover:text-[var(--ds-accent)]"
                        title="在分流推演中调试"
                      >
                        <FlaskConical className="h-3.5 w-3.5" />
                      </button>
                      <button
                        onClick={() => inspectIpInProbe(c.destination_ip || c.host)}
                        className="rounded p-1 text-[var(--ds-text-secondary)] hover:text-[var(--ds-accent)]"
                        title="查询目标 IP 情报"
                      >
                        <Search className="h-3.5 w-3.5" />
                      </button>
                      <button
                        onClick={() => api.closeConnection(c.id).then(onRefresh)}
                        className="rounded p-1 text-[var(--ds-text-secondary)] hover:text-[var(--ds-red)]"
                        title="断开"
                      >
                        <X className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
              {filteredConns.length === 0 && (
                <tr>
                  <td colSpan={6} className="p-10 text-center text-[var(--ds-text-secondary)]">
                    暂无活跃连接
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {subtab === "rules" && (
        <div className="space-y-3">
          <div className="flex items-center justify-between text-xs text-[var(--ds-text-secondary)]">
            <span>
              当前配置共生效 <strong className="text-[var(--ds-text-primary)]">{activeRules.length}</strong> 条路由规则
              {qLower ? `（匹配 ${filteredRules.length} 条）` : ""}
            </span>
            <button
              onClick={loadActiveRules}
              disabled={rulesLoading}
              className="rounded-lg border hig-hairline bg-[var(--ds-surface-elevated)] px-2.5 py-1 text-xs text-[var(--ds-text-primary)] hover:border-[var(--ds-accent)] disabled:opacity-40"
            >
              {rulesLoading ? "刷新中..." : "重新编译刷新"}
            </button>
          </div>
          <div className="max-h-[32rem] divide-y divide-[var(--ds-separator)] overflow-auto rounded-2xl border hig-hairline bg-[var(--ds-surface-elevated)]/65 text-xs">
            {filteredRules.map((r) => (
              <div
                key={r.index}
                className="flex items-center justify-between gap-3 px-3.5 py-2 hover:bg-black/3 dark:hover:bg-white/4"
              >
                <div className="mono min-w-0 flex-1 truncate">
                  <span className="mr-2 text-[var(--ds-text-secondary)]">#{r.index}</span>
                  <span>{r.summary}</span>
                </div>
                <span className="shrink-0 rounded-md bg-[var(--ds-accent)]/12 px-2 py-0.5 text-[10px] font-medium text-[var(--ds-accent)]">
                  {r.origin.origin}
                  {"name" in r.origin ? `: ${r.origin.name}` : ""}
                </span>
              </div>
            ))}
            {filteredRules.length === 0 && (
              <div className="p-10 text-center text-[var(--ds-text-secondary)]">
                {rulesLoading ? "正在加载生效规则..." : "暂无匹配的生效规则"}
              </div>
            )}
          </div>
        </div>
      )}

      {subtab === "logs" && (
        <div className="mono max-h-[32rem] space-y-1 overflow-auto rounded-2xl border hig-hairline bg-[var(--ds-surface-elevated)]/65 p-3 text-xs">
          {filteredLogs.map((l, idx) => (
            <div
              key={idx}
              className={
                l.level === "error"
                  ? "text-[var(--ds-red)]"
                  : l.level === "warn"
                    ? "text-[var(--ds-amber)]"
                    : "text-[var(--ds-text-secondary)]"
              }
            >
              [{l.level}] {l.message}
            </div>
          ))}
          {filteredLogs.length === 0 && (
            <div className="p-6 text-center text-[var(--ds-text-secondary)]">
              暂无内核日志（启动 sing-box 后 WebSocket 实时推送）
            </div>
          )}
        </div>
      )}

      {subtab === "rulelab" && (
        <div className="space-y-4">
          <div className="rounded-2xl border hig-hairline bg-[var(--ds-surface-elevated)]/65 p-4 space-y-3">
            <div className="grid grid-cols-1 gap-2.5 md:grid-cols-5">
              <select
                value={profileId || activeProfileId || profiles[0]?.id || ""}
                onChange={(e) => setProfileId(e.target.value)}
                className="rounded-lg border hig-hairline bg-[var(--ds-surface)] px-3 py-1.5 text-xs"
              >
                {profiles.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
              <input
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder="域名或 IP (claude.ai)"
                className="rounded-lg border hig-hairline bg-[var(--ds-surface)] px-3 py-1.5 text-xs"
              />
              <input
                value={port}
                onChange={(e) => setPort(e.target.value)}
                placeholder="端口 (443)"
                className="rounded-lg border hig-hairline bg-[var(--ds-surface)] px-3 py-1.5 text-xs"
              />
              <select
                value={network}
                onChange={(e) => setNetwork(e.target.value as "tcp" | "udp")}
                className="rounded-lg border hig-hairline bg-[var(--ds-surface)] px-3 py-1.5 text-xs"
              >
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
              </select>
              <input
                value={processName}
                onChange={(e) => setProcessName(e.target.value)}
                placeholder="进程名 (可选)"
                className="rounded-lg border hig-hairline bg-[var(--ds-surface)] px-3 py-1.5 text-xs"
              />
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                onClick={() => runSimulation()}
                className="flex items-center gap-1.5 rounded-lg bg-[var(--ds-accent)] px-4 py-1.5 text-xs font-medium text-[var(--ds-on-accent)]"
              >
                <FlaskConical className="h-3.5 w-3.5" />
                推演分流与 DNS 路径
              </button>
              <button
                disabled={liveLoading}
                onClick={runLiveVerification}
                className="flex items-center gap-1.5 rounded-lg border hig-hairline bg-[var(--ds-surface)] px-3.5 py-1.5 text-xs font-medium hover:border-[var(--ds-accent)] disabled:opacity-50"
              >
                <Radio className="h-3.5 w-3.5 text-[var(--ds-green)]" />
                {liveLoading ? "实测中..." : "实测直连 vs 代理对比"}
              </button>
            </div>
          </div>

          {liveProbe && (
            <div className="rounded-2xl border hig-hairline bg-[var(--ds-surface-elevated)]/65 p-4 space-y-2.5 text-xs">
              <div className="flex items-center justify-between">
                <span className="font-semibold">
                  实测网络对比 · <span className="mono">{liveProbe.target}:{liveProbe.port}</span>
                </span>
                {liveProbe.proxy_exit_ip && (
                  <span className="mono text-[11px] text-[var(--ds-text-secondary)]">
                    当前代理出口：{maskIp(liveProbe.proxy_exit_ip, hideIp)}
                    {liveProbe.proxy_exit_country ? ` (${liveProbe.proxy_exit_country})` : ""}
                  </span>
                )}
              </div>
              <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
                <div className="rounded-xl bg-[var(--ds-surface)] p-3">
                  <div className="text-[var(--ds-text-secondary)]">直连路径 (Direct / no_proxy)</div>
                  <div
                    className={`mono mt-1 font-medium ${
                      liveProbe.direct_reachable ? "text-[var(--ds-green)]" : "text-[var(--ds-red)]"
                    }`}
                  >
                    {liveProbe.direct_reachable
                      ? `可达 · HTTP ${liveProbe.direct_status_code ?? "-"} · ${liveProbe.direct_latency_ms} ms`
                      : `不可达 · ${liveProbe.direct_error ?? "超时"}`}
                  </div>
                </div>
                <div className="rounded-xl bg-[var(--ds-surface)] p-3">
                  <div className="text-[var(--ds-text-secondary)]">代理路径 (sing-box Proxy)</div>
                  <div
                    className={`mono mt-1 font-medium ${
                      !liveProbe.proxy_running
                        ? "text-[var(--ds-text-secondary)]"
                        : liveProbe.proxy_reachable
                          ? "text-[var(--ds-green)]"
                          : "text-[var(--ds-red)]"
                    }`}
                  >
                    {!liveProbe.proxy_running
                      ? "sing-box 内核未启动"
                      : liveProbe.proxy_reachable
                        ? `可达 · HTTP ${liveProbe.proxy_status_code ?? "-"} · ${liveProbe.proxy_latency_ms} ms`
                        : `不可达 · ${liveProbe.proxy_error ?? "超时"}`}
                  </div>
                </div>
              </div>
            </div>
          )}

          {trace && (
            <div className="rounded-2xl border hig-hairline bg-[var(--ds-surface-elevated)]/65 p-4 space-y-3">
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="text-[var(--ds-text-secondary)]">解析链：</span>
                {trace.resolution_chain.map((step, i) => (
                  <React.Fragment key={i}>
                    <span className="rounded-md bg-[var(--ds-green)]/15 px-2.5 py-1 font-medium text-[var(--ds-green)]">
                      {step}
                    </span>
                    {i < trace.resolution_chain.length - 1 && (
                      <ArrowRight className="h-3.5 w-3.5 text-[var(--ds-text-secondary)]" />
                    )}
                  </React.Fragment>
                ))}
              </div>
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2 text-xs">
                <div className="rounded-xl bg-[var(--ds-surface)] p-3">
                  <div className="text-[var(--ds-text-secondary)]">DNS 解析器</div>
                  <div className="mono mt-1 text-[var(--ds-accent)]">
                    {trace.dns_server ?? "default"}
                  </div>
                  <div className="mono mt-1 text-[var(--ds-text-secondary)]">
                    规则：{trace.matched_dns_rule ?? "final"}
                  </div>
                </div>
                <div className="rounded-xl bg-[var(--ds-surface)] p-3">
                  <div className="text-[var(--ds-text-secondary)]">路由命中与覆写来源</div>
                  <div className="mono mt-1">{trace.matched_route_rule ?? "route.final"}</div>
                  <div className="mt-1 text-[var(--ds-text-secondary)]">
                    来源：
                    {trace.rule_origin
                      ? `${trace.rule_origin.origin}${
                          "name" in trace.rule_origin ? ` (${trace.rule_origin.name})` : ""
                        }`
                      : "route.final"}
                  </div>
                </div>
              </div>
              {trace.notes.length > 0 && (
                <div className="rounded-xl bg-[var(--ds-amber)]/10 p-2.5 text-[11px] text-[var(--ds-text-secondary)]">
                  {trace.notes.map((n, i) => (
                    <div key={i}>• {n}</div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {subtab === "doctor" && (
        <div className="space-y-4">
          <div className="flex justify-end gap-2">
            <button
              onClick={() => {
                setProbeSection("leaks");
                setProbeJumpNonce((n) => n + 1);
                setSubtab("probe");
              }}
              className="flex items-center gap-1.5 rounded-lg border hig-hairline bg-[var(--ds-surface-elevated)] px-3 py-1.5 text-xs font-medium hover:border-[var(--ds-accent)]"
            >
              <ShieldAlert className="h-3.5 w-3.5 text-[var(--ds-accent)]" />
              主动 DNS/UDP 泄露检测
            </button>
            <button
              onClick={loadDoctor}
              className="flex items-center gap-1.5 rounded-lg border hig-hairline bg-[var(--ds-surface-elevated)] px-3 py-1.5 text-xs font-medium"
            >
              <Stethoscope className="h-3.5 w-3.5 text-[var(--ds-accent)]" />
              重新对账
            </button>
            <button
              onClick={async () => {
                await api.panicReset();
                await onRefreshSnapshot();
                await loadDoctor();
                onNotify("Panic Reset 完成：系统代理与 TUN 状态已强制清理");
              }}
              className="flex items-center gap-1.5 rounded-lg bg-[var(--ds-red)]/15 px-3 py-1.5 text-xs font-medium text-[var(--ds-red)]"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Panic Reset
            </button>
          </div>

          <div className="divide-y divide-[var(--ds-separator)] overflow-hidden rounded-2xl border hig-hairline bg-[var(--ds-surface-elevated)]/65">
            {doctor?.checks.map((c) => (
              <div key={c.id} className="flex items-start gap-3 p-4 text-xs">
                {c.status === "ok" && <CheckCircle2 className="mt-0.5 h-4 w-4 text-[var(--ds-green)]" />}
                {c.status === "warning" && (
                  <AlertTriangle className="mt-0.5 h-4 w-4 text-[var(--ds-amber)]" />
                )}
                {c.status === "error" && <XCircle className="mt-0.5 h-4 w-4 text-[var(--ds-red)]" />}
                <div className="flex-1">
                  <div className="text-[13px] font-medium">{c.title}</div>
                  <div className="mt-0.5 text-[var(--ds-text-secondary)]">
                    预期：<span className="mono">{c.expected}</span> · 实际：
                    <span className="mono">{c.actual}</span>
                  </div>
                  {c.fix_hint && <div className="mt-1 text-[var(--ds-amber)]">{c.fix_hint}</div>}
                </div>
              </div>
            ))}
          </div>

          <div className="rounded-2xl border hig-hairline bg-[var(--ds-surface-elevated)]/65 p-4 text-xs">
            <div className="mb-2 font-medium">macOS SystemConfiguration 服务快照</div>
            <div className="space-y-1.5">
              {services.map((s) => (
                <div
                  key={s.service_id}
                  className="mono flex items-center justify-between rounded-lg bg-[var(--ds-surface)] px-3 py-2 text-[11px]"
                >
                  <span>
                    {s.service_name} ({s.interface_name ?? "-"}) {s.is_active ? "●" : "○"}
                  </span>
                  <span className="text-[var(--ds-text-secondary)]">
                    HTTP:{s.http_enabled ? `${s.http_host}:${s.http_port}` : "off"} · SOCKS:
                    {s.socks_enabled ? `${s.socks_host}:${s.socks_port}` : "off"} · PAC:
                    {s.pac_enabled ? s.pac_url : "off"}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {subtab === "probe" && (
        <NetworkProbePanel
          hideIp={hideIp}
          onToggleHideIp={onToggleHideIp}
          initialSection={probeSection}
          initialIntelQuery={probeIntelQuery}
          navNonce={probeJumpNonce}
          onNotify={onNotify}
        />
      )}

      {menu && <ContextMenu x={menu.x} y={menu.y} items={menu.items} onClose={() => setMenu(null)} />}
    </div>
  );
});
