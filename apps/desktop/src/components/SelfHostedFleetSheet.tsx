import React, { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowUpCircle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Crosshair,
  History,
  RefreshCw,
  Server,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  WifiOff,
} from "lucide-react";
import { api, formatError, formatRelativeTime } from "../api";
import { tr, useLanguage } from "../interface";
import {
  formatNextCheckCountdown,
  groupFleetNodesByServer,
  PATROL_INTERVAL_OPTIONS_MINS,
  summarizeFleetOverview,
} from "../selfHosted";
import {
  refreshSelfHostedFleet,
  useSelfHostedFleet,
} from "../selfHostedPatrolStore";
import type {
  PatrolHealthStatus,
  RemoteVersionComparison,
  SelfHostedFleetNodeItem,
  SelfHostedPatrolAllReport,
} from "../types";
import { AppleSheet } from "./AppleSheet";
import type { SelfHostedSheetTab } from "./SelfHostedNodeSheet";

interface Props {
  open: boolean;
  onClose: () => void;
  onLocateNode: (profileId: string, nodeTag: string) => void;
  onOpenNodeManage: (
    profileId: string,
    nodeTag: string,
    tab?: SelfHostedSheetTab,
  ) => void;
  onNotify: (msg: string) => void;
}

type FleetFilter = "all" | "attention" | "patrol_enabled";

function healthMeta(health: PatrolHealthStatus): {
  label: string;
  badgeClass: string;
} {
  switch (health) {
    case "healthy":
      return {
        label: tr("正常"),
        badgeClass: "border-[var(--ds-green)]/35 bg-[var(--ds-green)]/12 text-[var(--ds-green)]",
      };
    case "warning":
      return {
        label: tr("需留意"),
        badgeClass: "border-[var(--ds-amber)]/40 bg-[var(--ds-amber)]/14 text-[var(--ds-amber)]",
      };
    case "critical":
      return {
        label: tr("高风险"),
        badgeClass: "border-[var(--ds-red)]/35 bg-[var(--ds-red)]/12 text-[var(--ds-red)]",
      };
    case "offline":
      return {
        label: tr("离线/失败"),
        badgeClass: "border-[var(--ds-red)]/35 bg-[var(--ds-red)]/12 text-[var(--ds-red)]",
      };
    default:
      return {
        label: tr("未巡检"),
        badgeClass:
          "border-[var(--ds-separator)] bg-[var(--ds-control-bg)] text-[var(--ds-text-secondary)]",
      };
  }
}

function disabledReasonLabel(reason: string | null): string {
  switch (reason) {
    case "ssh_rebound":
      return tr("SSH 绑定已变更，定期巡检已自动停用");
    case "subscription_node_changed":
      return tr("订阅节点或端点已变动，定期巡检已自动停用");
    case "subscription_source_changed":
      return tr("订阅来源已更改或取消，定期巡检已自动停用");
    case "ssh_unbound":
      return tr("SSH 绑定已移除，定期巡检已自动停用");
    case "binding_changed":
    case "binding_removed":
      return tr("节点绑定状态已变动，定期巡检已自动停用");
    case "protocol_unsupported":
      return tr("当前协议不支持定期安全巡检，已自动停用");
    default:
      return reason ? tr("定期巡检已安全停用（{0}）", reason) : "";
  }
}

function intervalLabel(mins: number): string {
  if (mins < 60) return tr("每 {0} 分钟", mins);
  const hours = Math.round(mins / 60);
  return tr("每 {0} 小时", hours);
}

function versionPillClass(cmp: RemoteVersionComparison): string {
  switch (cmp) {
    case "matches_baseline":
      return "bg-[var(--ds-green)]/12 text-[var(--ds-green)]";
    case "behind_baseline":
      return "bg-[var(--ds-amber)]/14 text-[var(--ds-amber)]";
    case "ahead_of_baseline":
      return "bg-[var(--ds-red)]/12 text-[var(--ds-red)]";
    case "prerelease_or_custom":
      return "bg-[var(--ds-indigo)]/12 text-[var(--ds-indigo)]";
    default:
      return "bg-[var(--ds-control-bg)] text-[var(--ds-text-secondary)]";
  }
}

export const SelfHostedFleetSheet: React.FC<Props> = ({
  open,
  onClose,
  onLocateNode,
  onOpenNodeManage,
  onNotify,
}) => {
  const language = useLanguage();
  const { overview, loading, error: storeError } = useSelfHostedFleet();

  const [filter, setFilter] = useState<FleetFilter>("all");
  const [patrollingAll, setPatrollingAll] = useState(false);
  const [batchReport, setBatchReport] = useState<SelfHostedPatrolAllReport | null>(null);
  const [busyBindings, setBusyBindings] = useState<Record<string, boolean>>({});
  const [savingPolicy, setSavingPolicy] = useState<Record<string, boolean>>({});
  const [expandedHistory, setExpandedHistory] = useState<Record<string, boolean>>({});
  const [actionError, setActionError] = useState("");
  const [nowTick, setNowTick] = useState(() => Date.now());

  useEffect(() => {
    if (!open) return;
    setActionError("");
    void refreshSelfHostedFleet();
    const timer = window.setInterval(() => setNowTick(Date.now()), 30_000);
    return () => window.clearInterval(timer);
  }, [open]);

  const summary = useMemo(
    () => summarizeFleetOverview(overview.items),
    [overview.items],
  );

  const filteredItems = useMemo(() => {
    if (filter === "attention") {
      return overview.items.filter(
        (i) =>
          i.patrol_state.active_anomalies.length > 0 ||
          i.patrol_state.health === "critical" ||
          i.patrol_state.health === "offline" ||
          i.patrol_state.health === "warning" ||
          Boolean(i.patrol_policy.disabled_reason) ||
          !i.endpoint_present_in_profile,
      );
    }
    if (filter === "patrol_enabled") {
      return overview.items.filter((i) => i.patrol_policy.enabled);
    }
    return overview.items;
  }, [overview.items, filter]);

  const groups = useMemo(
    () => groupFleetNodesByServer(filteredItems),
    [filteredItems],
  );

  const handlePatrolOne = async (item: SelfHostedFleetNodeItem) => {
    const bid = item.binding.id;
    if (busyBindings[bid] || item.patrol_state.in_progress) return;
    setActionError("");
    setBusyBindings((prev) => ({ ...prev, [bid]: true }));
    try {
      const updated = await api.patrolSelfHostedNode(bid);
      await refreshSelfHostedFleet();
      const tag = updated.current_node_tag ?? updated.binding.last_node_tag;
      if (updated.patrol_state.health === "offline") {
        onNotify(
          tr(
            "只读巡检完成：{0} 离线或 SSH 失败（{1}）",
            tag,
            updated.patrol_state.last_error ?? tr("请检查主机状态"),
          ),
        );
      } else {
        onNotify(tr("已完成 {0} 的只读安全巡检。", tag));
      }
    } catch (e) {
      setActionError(formatError(e));
    } finally {
      setBusyBindings((prev) => {
        const next = { ...prev };
        delete next[bid];
        return next;
      });
    }
  };

  const handlePatrolAll = async () => {
    if (patrollingAll || overview.patrol_all_in_progress) return;
    setActionError("");
    setPatrollingAll(true);
    setBatchReport(null);
    try {
      const report = await api.patrolAllSelfHostedNodes();
      setBatchReport(report);
      await refreshSelfHostedFleet();
      if (report.failed > 0) {
        onNotify(
          tr(
            "批量只读巡检结束：成功 {0}、失败 {1}、跳过 {2}。",
            report.succeeded,
            report.failed,
            report.skipped,
          ),
        );
      } else {
        onNotify(
          tr(
            "批量只读巡检完成：共成功 {0} 个节点（跳过 {1} 个）。",
            report.succeeded,
            report.skipped,
          ),
        );
      }
    } catch (e) {
      setActionError(formatError(e));
    } finally {
      setPatrollingAll(false);
    }
  };

  const handleTogglePatrol = async (
    item: SelfHostedFleetNodeItem,
    nextEnabled: boolean,
    nextIntervalMins: number,
  ) => {
    const bid = item.binding.id;
    if (savingPolicy[bid]) return;
    setActionError("");
    setSavingPolicy((prev) => ({ ...prev, [bid]: true }));
    try {
      await api.setSelfHostedPatrolPolicy(bid, nextEnabled, nextIntervalMins);
      await refreshSelfHostedFleet();
      const tag = item.current_node_tag ?? item.binding.last_node_tag;
      onNotify(
        nextEnabled
          ? tr("已为 {0} 开启定期只读巡检（{1}）。", tag, intervalLabel(nextIntervalMins))
          : tr("已关闭 {0} 的定期只读巡检。", tag),
      );
    } catch (e) {
      setActionError(formatError(e));
    } finally {
      setSavingPolicy((prev) => {
        const next = { ...prev };
        delete next[bid];
        return next;
      });
    }
  };

  const isAllBusy = patrollingAll || overview.patrol_all_in_progress;

  return (
    <AppleSheet
      open={open}
      title={tr("自建服务器集中管理")}
      subtitle={tr(
        "按 SSH 端点分组展示全部已绑定自建节点 · 定期只读安全巡检默认关闭 · 锁定基线 v{0}",
        overview.project_locked_singbox_version,
      )}
      maxWidthClass="w-[min(920px,calc(100vw-2rem))]"
      onClose={onClose}
      footer={
        <div className="flex w-full flex-wrap items-center justify-between gap-2">
          <span className="text-[11px] text-[var(--ds-text-secondary)]">
            {tr("巡检纯只读（仅复用安全体检与必要状态监控），绝不自动写服务器、加固、切节点或触发大模型测试；数据仅存本机不同步。")}
          </span>
          <button
            type="button"
            onClick={onClose}
            className="hig-bezel rounded-lg px-4 py-1.5 text-xs font-medium"
          >
            {tr("关闭窗口")}
          </button>
        </div>
      }
    >
      <div className="space-y-4 text-[12px]">
        {/* Top Action & Summary Strip */}
        <div className="flex flex-wrap items-center justify-between gap-2.5 rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-control-bg)]/70 px-3.5 py-2.5">
          <div className="flex flex-wrap items-center gap-3 text-[11.5px] tabular-nums">
            <span>
              <strong className="text-[var(--ds-text-primary)]">{summary.serverCount}</strong>{" "}
              <span className="text-[var(--ds-text-secondary)]">{tr("台服务器")}</span>
            </span>
            <span className="text-[var(--ds-separator)]">·</span>
            <span>
              <strong className="text-[var(--ds-text-primary)]">{summary.totalNodes}</strong>{" "}
              <span className="text-[var(--ds-text-secondary)]">{tr("个绑定节点")}</span>
            </span>
            <span className="text-[var(--ds-separator)]">·</span>
            <span>
              <strong className="text-[var(--ds-accent)]">{summary.patrolEnabledCount}</strong>{" "}
              <span className="text-[var(--ds-text-secondary)]">{tr("已启用定期巡检")}</span>
            </span>
            {summary.criticalOrOfflineCount > 0 && (
              <>
                <span className="text-[var(--ds-separator)]">·</span>
                <span className="font-medium text-[var(--ds-red)]">
                  {tr("{0} 异常/离线", summary.criticalOrOfflineCount)}
                </span>
              </>
            )}
            {summary.behindBaselineCount > 0 && (
              <>
                <span className="text-[var(--ds-separator)]">·</span>
                <span className="text-[var(--ds-amber)]">
                  {tr("{0} 低于 v{1}", summary.behindBaselineCount, overview.project_locked_singbox_version)}
                </span>
              </>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              disabled={loading}
              onClick={() => void refreshSelfHostedFleet()}
              className="hig-bezel inline-flex h-7 items-center gap-1.5 rounded-lg px-2.5 text-[11.5px] font-medium disabled:opacity-40"
            >
              <RefreshCw className={`h-3 w-3 text-[var(--ds-accent)] ${loading ? "animate-spin" : ""}`} />
              {tr("刷新")}
            </button>

            <button
              type="button"
              disabled={isAllBusy || summary.sshBoundCount === 0}
              onClick={() => void handlePatrolAll()}
              className="inline-flex h-7 items-center gap-1.5 rounded-lg bg-[var(--ds-accent)] px-3 text-[11.5px] font-medium text-[var(--ds-on-accent)] transition hover:opacity-90 disabled:opacity-40"
            >
              <ShieldCheck className={`h-3.5 w-3.5 ${isAllBusy ? "animate-pulse" : ""}`} />
              {isAllBusy ? tr("全部巡检中…") : tr("巡检全部")}
            </button>
          </div>
        </div>

        {/* Filter Tabs */}
        {overview.items.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5">
            {(
              [
                { id: "all", label: tr("全部节点 ({0})", overview.items.length) },
                {
                  id: "attention",
                  label: tr(
                    "异常与提示 ({0})",
                    summary.criticalOrOfflineCount + summary.warningCount,
                  ),
                },
                {
                  id: "patrol_enabled",
                  label: tr("定期巡检已开 ({0})", summary.patrolEnabledCount),
                },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setFilter(tab.id)}
                className={`rounded-lg px-2.5 py-1 text-[11px] font-medium transition ${
                  filter === tab.id
                    ? "bg-[var(--ds-accent)]/15 text-[var(--ds-accent)]"
                    : "bg-[var(--ds-control-bg)] text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
        )}

        {/* Partial Failure / Batch Patrol Result Banner */}
        {batchReport && (
          <div
            className={`rounded-xl border px-3.5 py-2.5 text-[11.5px] space-y-1.5 ${
              batchReport.failed > 0
                ? "border-[var(--ds-amber)]/40 bg-[var(--ds-amber)]/10"
                : "border-[var(--ds-green)]/35 bg-[var(--ds-green)]/8"
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2 font-medium">
              <span>
                {batchReport.failed > 0
                  ? tr(
                      "批量巡检部分失败：成功 {0} · 失败 {1} · 跳过 {2}",
                      batchReport.succeeded,
                      batchReport.failed,
                      batchReport.skipped,
                    )
                  : tr(
                      "批量只读巡检完成：成功 {0} · 跳过 {1}",
                      batchReport.succeeded,
                      batchReport.skipped,
                    )}
              </span>
              <span className="text-[10.5px] text-[var(--ds-text-secondary)] tabular-nums">
                {new Date(batchReport.finished_at).toLocaleTimeString(language)}
              </span>
            </div>
            {batchReport.results.some((r) => r.outcome !== "succeeded") && (
              <ul className="list-disc pl-4 space-y-0.5 text-[11px] text-[var(--ds-text-secondary)]">
                {batchReport.results
                  .filter((r) => r.outcome !== "succeeded")
                  .slice(0, 6)
                  .map((r) => (
                    <li key={r.binding_id}>
                      <span className="font-medium text-[var(--ds-text-primary)]">{r.node_tag}</span>
                      {" · "}
                      {r.outcome === "failed" ? tr("失败") : tr("跳过")}
                      {r.error ? `：${r.error}` : ""}
                    </li>
                  ))}
              </ul>
            )}
          </div>
        )}

        {(actionError || storeError) && (
          <div
            role="alert"
            className="flex items-start gap-2 rounded-xl border border-[var(--ds-red)]/35 bg-[var(--ds-red)]/10 px-3.5 py-2.5 text-xs text-[var(--ds-red)]"
          >
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
            <span className="whitespace-pre-wrap break-words">{actionError || storeError}</span>
          </div>
        )}

        {/* Empty State */}
        {overview.items.length === 0 && !loading && (
          <div className="rounded-xl border border-dashed border-[var(--ds-separator)] py-10 text-center space-y-1.5">
            <Server className="mx-auto h-7 w-7 text-[var(--ds-text-secondary)]/60" />
            <div className="text-[13px] font-medium">{tr("尚未绑定任何自建服务器节点")}</div>
            <p className="mx-auto max-w-md text-[11.5px] text-[var(--ds-text-secondary)]">
              {tr("在「代理节点」页面右键任意自建节点，选择「标记为自建节点」并配置 SSH 后，即可在此统一管理多台服务器与定期只读安全巡检。")}
            </p>
          </div>
        )}

        {/* Grouped Server Cards */}
        <div className="space-y-3">
          {groups.map((group) => {
            const gHealth = healthMeta(group.worstHealth);
            return (
              <section
                key={group.key}
                className="overflow-hidden rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/75"
              >
                {/* Server Group Header (Explicit SSH Endpoint identity) */}
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--ds-separator)]/70 bg-[var(--ds-control-bg)]/55 px-3.5 py-2.5">
                  <div className="flex min-w-0 flex-wrap items-center gap-2">
                    <Server className="h-4 w-4 shrink-0 text-[var(--ds-accent)]" />
                    <span className="mono truncate text-[12.5px] font-semibold">
                      {group.hasSsh
                        ? `SSH ${group.sshLabel}`
                        : tr("未绑定 SSH · {0}", group.items[0]?.binding.endpoint.server ?? "")}
                    </span>
                    <span className={`rounded-full border px-2 py-0.5 text-[10px] font-medium ${gHealth.badgeClass}`}>
                      {gHealth.label}
                    </span>
                    {group.versions.map((ver) => (
                      <span
                        key={ver}
                        className="mono rounded-md bg-[var(--ds-surface)] px-1.5 py-0.5 text-[10.5px] text-[var(--ds-text-secondary)]"
                      >
                        sing-box v{ver}
                      </span>
                    ))}
                  </div>
                  <div className="flex flex-wrap items-center gap-2 text-[11px] text-[var(--ds-text-secondary)] tabular-nums">
                    <span>{tr("{0} 个节点", group.items.length)}</span>
                    <span>·</span>
                    <span>{tr("{0} 份配置", group.profileNames.length)}</span>
                    {group.inProgressCount > 0 && (
                      <span className="inline-flex items-center gap-1 text-[var(--ds-accent)]">
                        <RefreshCw className="h-3 w-3 animate-spin" />
                        {tr("巡检中")}
                      </span>
                    )}
                  </div>
                </div>

                {/* Bound Nodes Inside This Server */}
                <div className="divide-y divide-[var(--ds-separator)]/65">
                  {group.items.map((item) => {
                    const bid = item.binding.id;
                    const displayTag = item.current_node_tag ?? item.binding.last_node_tag;
                    const hMeta = healthMeta(item.patrol_state.health);
                    const rowBusy = Boolean(busyBindings[bid]) || item.patrol_state.in_progress;
                    const policyBusy = Boolean(savingPolicy[bid]);
                    const canPatrol =
                      Boolean(item.binding.ssh) &&
                      item.protocol_supported_for_audit &&
                      item.endpoint_present_in_profile;
                    const nextCheck = formatNextCheckCountdown(
                      item.patrol_state.next_check_at,
                      nowTick,
                    );
                    const histOpen = Boolean(expandedHistory[bid]);

                    return (
                      <div key={bid} className="p-3.5 space-y-2.5">
                        {/* Top Row: Profile + Node + Endpoint + Version + Status + Actions */}
                        <div className="flex flex-wrap items-start justify-between gap-2.5">
                          <div className="min-w-0 flex-1 space-y-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="truncate text-[13px] font-semibold">
                                {displayTag}
                              </span>
                              <span
                                className={`rounded-full border px-2 py-0.5 text-[10px] font-medium ${hMeta.badgeClass}`}
                              >
                                {rowBusy ? tr("巡检中…") : hMeta.label}
                              </span>
                              <span
                                className={`rounded-md px-1.5 py-0.5 text-[10px] font-medium ${
                                  item.is_active_profile
                                    ? "bg-[var(--ds-accent)]/14 text-[var(--ds-accent)]"
                                    : "bg-black/6 text-[var(--ds-text-secondary)] dark:bg-white/10"
                                }`}
                                title={tr("所属本地订阅配置")}
                              >
                                {tr("配置")}：{item.profile_name}
                                {item.is_active_profile ? ` (${tr("当前")})` : ""}
                              </span>
                              <span className="mono rounded-md bg-[var(--ds-control-bg)] px-1.5 py-0.5 text-[10px] text-[var(--ds-text-secondary)]">
                                {item.binding.endpoint.protocol.toUpperCase()} ·{" "}
                                {item.binding.endpoint.server}:{item.binding.endpoint.server_port}
                              </span>
                              {item.installed_version && (
                                <span
                                  className={`mono rounded-md px-1.5 py-0.5 text-[10px] font-medium ${versionPillClass(item.version_comparison)}`}
                                  title={tr(
                                    "远端版本对比项目锁定基线 v{0}（独立于安全巡检状态）",
                                    overview.project_locked_singbox_version,
                                  )}
                                >
                                  v{item.installed_version}
                                </span>
                              )}
                              {item.binding.trusted_cert_pin && (
                                <span className="rounded-md bg-[var(--ds-green)]/12 px-1.5 py-0.5 text-[10px] text-[var(--ds-green)]">
                                  {tr("已钉证")}
                                </span>
                              )}
                            </div>

                            {/* Timestamps & Runtime Summary */}
                            <div className="flex flex-wrap items-center gap-2.5 text-[11px] text-[var(--ds-text-secondary)] tabular-nums">
                              <span className="inline-flex items-center gap-1">
                                <Clock className="h-3 w-3" />
                                {tr("上次")}：
                                {item.patrol_state.last_checked_at
                                  ? formatRelativeTime(item.patrol_state.last_checked_at, nowTick)
                                  : tr("从未")}
                              </span>
                              <span>·</span>
                              <span>
                                {tr("下次")}：
                                {item.patrol_policy.enabled
                                  ? nextCheck.kind === "due"
                                    ? tr("即将执行")
                                    : nextCheck.kind === "future"
                                      ? tr("{0} 后", nextCheck.text)
                                      : tr("待排程")
                                  : tr("已关闭")}
                              </span>
                              {item.patrol_state.unit_active_state && (
                                <>
                                  <span>·</span>
                                  <span>
                                    unit: {item.patrol_state.unit_active_state}
                                  </span>
                                </>
                              )}
                              {item.patrol_state.cert_days_until_expiry != null && (
                                <>
                                  <span>·</span>
                                  <span
                                    className={
                                      item.patrol_state.cert_days_until_expiry <= 14
                                        ? "text-[var(--ds-amber)] font-medium"
                                        : ""
                                    }
                                  >
                                    {tr("证书剩余 {0} 天", item.patrol_state.cert_days_until_expiry)}
                                  </span>
                                </>
                              )}
                            </div>
                          </div>

                          {/* Row Action Buttons */}
                          <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                            <button
                              type="button"
                              disabled={rowBusy || !canPatrol}
                              onClick={() => void handlePatrolOne(item)}
                              className="hig-bezel inline-flex h-7 items-center gap-1 rounded-lg px-2.5 text-[11px] font-medium disabled:opacity-40"
                              title={tr("手动执行一次只读安全巡检")}
                            >
                              <RefreshCw
                                className={`h-3 w-3 text-[var(--ds-accent)] ${rowBusy ? "animate-spin" : ""}`}
                              />
                              {rowBusy ? tr("巡检中") : tr("只读巡检")}
                            </button>

                            <button
                              type="button"
                              disabled={!item.is_active_profile || !item.endpoint_present_in_profile}
                              onClick={() => onLocateNode(item.binding.profile_id, displayTag)}
                              className="hig-bezel inline-flex h-7 items-center gap-1 rounded-lg px-2 text-[11px] text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)] disabled:opacity-35"
                              title={
                                !item.is_active_profile
                                  ? tr("该节点属于其他配置（{0}），切换至对应配置后可在节点页定位", item.profile_name)
                                  : !item.endpoint_present_in_profile
                                    ? tr("该端点已不在当前配置中")
                                    : tr("在代理节点页定位此节点")
                              }
                            >
                              <Crosshair className="h-3 w-3" />
                              {tr("定位")}
                            </button>

                            <button
                              type="button"
                              disabled={!item.endpoint_present_in_profile}
                              onClick={() =>
                                onOpenNodeManage(item.binding.profile_id, displayTag, "security")
                              }
                              className="hig-bezel inline-flex h-7 items-center gap-1 rounded-lg px-2 text-[11px] font-medium disabled:opacity-35"
                              title={tr("打开已有单节点安全与监控管理")}
                            >
                              <Settings2 className="h-3 w-3 text-[var(--ds-accent)]" />
                              {tr("管理")}
                            </button>

                            <button
                              type="button"
                              disabled={!item.endpoint_present_in_profile}
                              onClick={() =>
                                onOpenNodeManage(item.binding.profile_id, displayTag, "upgrade")
                              }
                              className="hig-bezel inline-flex h-7 items-center gap-1 rounded-lg px-2 text-[11px] text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)] disabled:opacity-35"
                              title={tr("查看只读内核升级与回滚评估计划")}
                            >
                              <ArrowUpCircle className="h-3 w-3" />
                              {tr("升级评估")}
                            </button>
                          </div>
                        </div>

                        {/* Missing endpoint / auto-disabled warnings */}
                        {!item.endpoint_present_in_profile && (
                          <div className="flex items-start gap-1.5 rounded-lg border border-[var(--ds-amber)]/35 bg-[var(--ds-amber)]/10 px-2.5 py-1.5 text-[11px] text-[var(--ds-amber)]">
                            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                            <span>
                              {tr("该真实端点当前未出现在所属订阅配置中（可能已退订或节点已变动），定期巡检已安全停用。")}
                            </span>
                          </div>
                        )}

                        {item.patrol_policy.disabled_reason && (
                          <div className="flex items-start gap-1.5 rounded-lg border border-[var(--ds-amber)]/35 bg-[var(--ds-amber)]/10 px-2.5 py-1.5 text-[11px] text-[var(--ds-amber)]">
                            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                            <span>{disabledReasonLabel(item.patrol_policy.disabled_reason)}</span>
                          </div>
                        )}

                        {/* Active Anomalies / Errors */}
                        {item.patrol_state.active_anomalies.length > 0 && (
                          <div className="space-y-1">
                            {item.patrol_state.active_anomalies.map((an) => (
                              <div
                                key={an.key}
                                className={`flex items-start gap-2 rounded-lg border px-2.5 py-1.5 text-[11px] ${
                                  an.severity === "critical"
                                    ? "border-[var(--ds-red)]/35 bg-[var(--ds-red)]/8 text-[var(--ds-red)]"
                                    : "border-[var(--ds-amber)]/35 bg-[var(--ds-amber)]/10 text-[var(--ds-amber)]"
                                }`}
                              >
                                {an.kind === "ssh_unreachable" ? (
                                  <WifiOff className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                                ) : an.severity === "warn" ? (
                                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                                ) : (
                                  <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                                )}
                                <div className="min-w-0">
                                  <span className="font-medium">{an.title}</span>
                                  {an.detail && (
                                    <span className="ml-1.5 text-[var(--ds-text-primary)]/85">
                                      {an.detail}
                                    </span>
                                  )}
                                </div>
                              </div>
                            ))}
                          </div>
                        )}
                        {(item.patrol_state.health === "warning" ||
                          item.patrol_state.health === "critical") &&
                          item.patrol_state.active_anomalies.length === 0 && (
                            <div className="flex items-start gap-2 rounded-lg border border-[var(--ds-amber)]/35 bg-[var(--ds-amber)]/10 px-2.5 py-1.5 text-[11px] text-[var(--ds-amber)]">
                              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                              <span>
                                {tr(
                                  "检测到 {0} 项历史安全体检提示（请重新执行只读巡检以加载具体原因；版本号低于基线为独立指标）。",
                                  Math.max(
                                    1,
                                    item.patrol_state.warn_count + item.patrol_state.critical_count,
                                  ),
                                )}
                              </span>
                            </div>
                          )}

                        {/* Per-Node Periodic Patrol Controls & Bounded History */}
                        <div className="flex flex-wrap items-center justify-between gap-2 pt-1 text-[11px]">
                          <div className="flex flex-wrap items-center gap-2">
                            <label className="inline-flex items-center gap-1.5 cursor-pointer select-none">
                              <input
                                type="checkbox"
                                checked={item.patrol_policy.enabled}
                                disabled={policyBusy || (!item.patrol_policy.enabled && !canPatrol)}
                                onChange={(e) =>
                                  void handleTogglePatrol(
                                    item,
                                    e.target.checked,
                                    item.patrol_policy.interval_mins,
                                  )
                                }
                                className="accent-[var(--ds-accent)]"
                              />
                              <span className="font-medium text-[var(--ds-text-primary)]">
                                {tr("定期只读安全巡检")}
                              </span>
                            </label>

                            <select
                              aria-label={tr("定期巡检周期")}
                              value={item.patrol_policy.interval_mins}
                              disabled={policyBusy || !canPatrol}
                              onChange={(e) => {
                                const mins = Number(e.target.value);
                                if (item.patrol_policy.enabled) {
                                  void handleTogglePatrol(item, true, mins);
                                } else {
                                  void handleTogglePatrol(item, false, mins);
                                }
                              }}
                              className="hig-bezel h-6 rounded-md px-1.5 text-[11px] tabular-nums disabled:opacity-40"
                            >
                              {PATROL_INTERVAL_OPTIONS_MINS.map((m) => (
                                <option key={m} value={m}>
                                  {intervalLabel(m)}
                                </option>
                              ))}
                            </select>

                            {!canPatrol && (
                              <span className="text-[10.5px] text-[var(--ds-text-secondary)]">
                                {!item.binding.ssh
                                  ? tr("需先绑定 SSH")
                                  : !item.protocol_supported_for_audit
                                    ? tr("仅支持 SS2022 / HY2")
                                    : tr("节点已不在当前配置")}
                              </span>
                            )}
                          </div>

                          {item.patrol_state.history.length > 0 && (
                            <button
                              type="button"
                              onClick={() =>
                                setExpandedHistory((p) => ({ ...p, [bid]: !histOpen }))
                              }
                              className="inline-flex items-center gap-1 text-[11px] text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
                            >
                              <History className="h-3 w-3" />
                              {tr("巡检记录 ({0})", item.patrol_state.history.length)}
                              {histOpen ? (
                                <ChevronUp className="h-3 w-3" />
                              ) : (
                                <ChevronDown className="h-3 w-3" />
                              )}
                            </button>
                          )}
                        </div>

                        {/* Collapsible Bounded Local History */}
                        {histOpen && item.patrol_state.history.length > 0 && (
                          <div className="rounded-lg border border-[var(--ds-separator)]/70 bg-[var(--ds-control-bg)]/45 p-2 space-y-1 text-[10.5px] tabular-nums">
                            {item.patrol_state.history.map((h, idx) => (
                              <div
                                key={`${h.checked_at}-${idx}`}
                                className="flex flex-wrap items-center justify-between gap-2 py-0.5"
                              >
                                <div className="flex items-center gap-1.5 min-w-0">
                                  {h.health === "healthy" ? (
                                    <CheckCircle2 className="h-3 w-3 shrink-0 text-[var(--ds-green)]" />
                                  ) : (
                                    <AlertTriangle
                                      className={`h-3 w-3 shrink-0 ${
                                        h.health === "warning"
                                          ? "text-[var(--ds-amber)]"
                                          : "text-[var(--ds-red)]"
                                      }`}
                                    />
                                  )}
                                  <span className="truncate text-[var(--ds-text-primary)]">
                                    {h.summary}
                                  </span>
                                  {h.error && (
                                    <span className="truncate text-[var(--ds-red)]">
                                      ({h.error})
                                    </span>
                                  )}
                                </div>
                                <span className="shrink-0 text-[var(--ds-text-secondary)]">
                                  {h.trigger === "scheduled"
                                    ? tr("定时")
                                    : h.trigger === "manual_all"
                                      ? tr("批量")
                                      : tr("手动")}
                                  {" · "}
                                  {new Date(h.checked_at).toLocaleString(language)}
                                </span>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </section>
            );
          })}
        </div>
      </div>
    </AppleSheet>
  );
};
