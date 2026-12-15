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
} from "lucide-react";
import type {
  ConnectionsSnapshot,
  DoctorReport,
  LogEntry,
  NetworkServiceProxy,
  ProfileMeta,
  RuleLabInput,
  RuleLabTrace,
} from "../types";
import { api, formatBytes, formatError } from "../api";
import { ContextMenu, type ContextMenuItem } from "../components/ContextMenu";

interface Props {
  conns: ConnectionsSnapshot;
  logs: LogEntry[];
  profiles: ProfileMeta[];
  activeProfileId: string | null;
  onRefresh: () => void;
  onRefreshSnapshot: () => Promise<void>;
  onNotify: (msg: string) => void;
}

export const ActivityPage: React.FC<Props> = ({
  conns,
  logs,
  profiles,
  activeProfileId,
  onRefresh,
  onRefreshSnapshot,
  onNotify,
}) => {
  const [subtab, setSubtab] = useState<"connections" | "logs" | "rulelab" | "doctor">("connections");
  const [query, setQuery] = useState("");
  const [menu, setMenu] = useState<{ x: number; y: number; items: ContextMenuItem[] } | null>(null);

  // Rule Lab state
  const [profileId, setProfileId] = useState(activeProfileId ?? profiles[0]?.id ?? "");
  const [target, setTarget] = useState("claude.ai");
  const [port, setPort] = useState("443");
  const [processName, setProcessName] = useState("");
  const [trace, setTrace] = useState<RuleLabTrace | null>(null);

  // Doctor state
  const [doctor, setDoctor] = useState<DoctorReport | null>(null);
  const [services, setServices] = useState<NetworkServiceProxy[]>([]);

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
  }, [subtab]);

  const runSimulation = async (q?: RuleLabInput) => {
    const pid = profileId || activeProfileId || profiles[0]?.id;
    if (!pid) {
      onNotify("请先导入并选择一个配置");
      return;
    }
    const payload: RuleLabInput = q ?? {
      target: target.trim(),
      port: port ? Number(port) : null,
      network: "tcp",
      process_name: processName.trim() || null,
    };
    try {
      setTrace(await api.simulateRuleLab(pid, payload));
    } catch (e) {
      onNotify(formatError(e));
    }
  };

  const inspectConnectionInLab = (q: RuleLabInput) => {
    setTarget(q.target);
    setPort(q.port ? String(q.port) : "");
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
  const filteredLogs = logs.filter((l) => l.message.toLowerCase().includes(qLower));

  return (
    <div className="mx-auto max-w-4xl space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex rounded-lg bg-black/6 p-0.5 text-xs dark:bg-white/8">
          {(
            [
              ["connections", `实时连接 (${conns.connections.length})`],
              ["logs", `内核日志 (${logs.length})`],
              ["rulelab", "分流推演"],
              ["doctor", "网络医生"],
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

        {(subtab === "connections" || subtab === "logs") && (
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="过滤域名 / 进程 / 规则..."
            className="rounded-lg border hig-hairline bg-[var(--ds-surface-elevated)] px-3 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-[var(--ds-accent)]"
          />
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
            <div className="grid grid-cols-1 gap-2.5 md:grid-cols-4">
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
              <input
                value={processName}
                onChange={(e) => setProcessName(e.target.value)}
                placeholder="进程名 (可选)"
                className="rounded-lg border hig-hairline bg-[var(--ds-surface)] px-3 py-1.5 text-xs"
              />
            </div>
            <button
              onClick={() => runSimulation()}
              className="flex items-center gap-1.5 rounded-lg bg-[var(--ds-accent)] px-4 py-1.5 text-xs font-medium text-[var(--ds-on-accent)]"
            >
              <FlaskConical className="h-3.5 w-3.5" />
              推演分流与 DNS 路径
            </button>
          </div>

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
            </div>
          )}
        </div>
      )}

      {subtab === "doctor" && (
        <div className="space-y-4">
          <div className="flex justify-end gap-2">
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

      {menu && <ContextMenu x={menu.x} y={menu.y} items={menu.items} onClose={() => setMenu(null)} />}
    </div>
  );
};
