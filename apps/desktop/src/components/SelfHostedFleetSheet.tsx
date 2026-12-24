import React, { useEffect, useMemo, useRef, useState } from "react";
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
import { coreText, tr, useLanguage } from "../interface";
import {
  formatNextCheckCountdown,
  groupFleetNodesByServer,
  needsFleetAttention,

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
import { PatrolControls, intervalLabel, disabledReasonLabel } from "./SelfHostedPatrol";
import { ConfirmSheet } from "./ConfirmSheet";
import { AppleSheet } from "./AppleSheet";
import type { SelfHostedSheetTab } from "./SelfHostedNodeSheet";
import { InlineBanner, StatusPill, type BadgeTone } from "./SelfHostedUi";
import { maskIp, maskNodeName, scrubIpAddresses } from "../ipPrivacy";

interface Props {
  open: boolean;
  hideIp?: boolean;
  candidates: string[];
  activeProfileId: string | null;
  onRemoved: () => void;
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

function healthMeta(health: PatrolHealthStatus): { label: string; tone: BadgeTone } {
  switch (health) {
    case "healthy":
      return { label: tr("正常"), tone: "ok" };
    case "warning":
      return { label: tr("需留意"), tone: "warn" };
    case "critical":
      return { label: tr("高风险"), tone: "danger" };
    case "offline":
      return { label: tr("离线/失败"), tone: "danger" };
    default:
      return { label: tr("未巡检"), tone: "neutral" };
  }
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
  hideIp = false,
  candidates, activeProfileId, onRemoved,
  onClose,
  onLocateNode,
  onOpenNodeManage,
  onNotify: notify,
}) => {
  const language = useLanguage();
  const scrub = (text: string) => scrubIpAddresses(text, hideIp);
  const onNotify = (message: string) => notify(scrub(message));
  const { overview, summary, loading, refreshing, error: storeError } = useSelfHostedFleet();

  const [adding, setAdding] = useState(false);
  const [query, setQuery] = useState("");
  const [forget, setForget] = useState<SelfHostedFleetNodeItem | null>(null);
  const [filter, setFilter] = useState<FleetFilter>("all");
  const [patrollingAll, setPatrollingAll] = useState(false);
  const [batchReport, setBatchReport] = useState<SelfHostedPatrolAllReport | null>(null);
  const [busyBindings, setBusyBindings] = useState<Record<string, boolean>>({});
  const [savingPolicy, setSavingPolicy] = useState<Record<string, boolean>>({});
  const [expandedHistory, setExpandedHistory] = useState<Record<string, boolean>>({});
  const [actionError, setActionError] = useState("");
  const [nowTick, setNowTick] = useState(() => Date.now());
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    if (!open) return;
    setActionError("");
    void refreshSelfHostedFleet();
    let timer: number | undefined;
    const syncTimer = () => {
      if (timer !== undefined) {
        window.clearInterval(timer);
        timer = undefined;
      }
      if (document.visibilityState === "visible") {
        setNowTick(Date.now());
        timer = window.setInterval(() => setNowTick(Date.now()), 30_000);
      }
    };
    syncTimer();
    document.addEventListener("visibilitychange", syncTimer);
    return () => {
      if (timer !== undefined) window.clearInterval(timer);
      document.removeEventListener("visibilitychange", syncTimer);
    };
  }, [open]);

  const filteredItems = useMemo(() => {
    if (filter === "attention") {
      return overview.items.filter(needsFleetAttention);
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

  const runWithKey = async (
    setter: React.Dispatch<React.SetStateAction<Record<string, boolean>>>,
    key: string,
    task: () => Promise<void>,
  ) => {
    setActionError("");
    setter((prev) => ({ ...prev, [key]: true }));
    try {
      await task();
    } catch (e) {
      if (mountedRef.current) setActionError(formatError(e));
    } finally {
      if (mountedRef.current) {
        setter((prev) => {
          const next = { ...prev };
          delete next[key];
          return next;
        });
      }
    }
  };

  const handlePatrolOne = async (item: SelfHostedFleetNodeItem) => {
    const bid = item.binding.id;
    if (busyBindings[bid] || item.patrol_state.in_progress) return;
    await runWithKey(setBusyBindings, bid, async () => {
      const updated = await api.patrolSelfHostedNode(bid);
      await refreshSelfHostedFleet();
      const tag = updated.current_node_tag ?? updated.binding.last_node_tag;
      if (updated.patrol_state.health === "offline") {
        onNotify(
          tr(
            "只读巡检完成：{0} 离线或 SSH 失败（{1}）",
            tag,
            coreText(updated.patrol_state.last_error ?? "") || tr("请检查主机状态"),
          ),
        );
      } else {
        onNotify(tr("已完成 {0} 的只读安全巡检。", tag));
      }
    });
  };

  const handlePatrolAll = async () => {
    if (patrollingAll || overview.patrol_all_in_progress) return;
    setActionError("");
    setPatrollingAll(true);
    setBatchReport(null);
    try {
      const report = await api.patrolAllSelfHostedNodes();
      if (mountedRef.current) setBatchReport(report);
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
      if (mountedRef.current) setActionError(formatError(e));
    } finally {
      if (mountedRef.current) setPatrollingAll(false);
    }
  };

  const handleTogglePatrol = async (
    item: SelfHostedFleetNodeItem,
    nextEnabled: boolean,
    nextIntervalMins: number,
  ) => {
    const bid = item.binding.id;
    if (savingPolicy[bid]) return;
    const wasEnabled = item.patrol_policy.enabled;
    await runWithKey(setSavingPolicy, bid, async () => {
      await api.setSelfHostedPatrolPolicy(bid, nextEnabled, nextIntervalMins);
      await refreshSelfHostedFleet();
      const tag = item.current_node_tag ?? item.binding.last_node_tag;
      if (nextEnabled) {
        onNotify(tr("已为 {0} 开启定期只读巡检（{1}）。", tag, intervalLabel(nextIntervalMins)));
      } else if (wasEnabled) {
        onNotify(tr("已关闭 {0} 的定期只读巡检。", tag));
      } else {
        onNotify(tr("已更新 {0} 的巡检周期为 {1}（当前未开启）。", tag, intervalLabel(nextIntervalMins)));
      }
    });
  };

  const isAllBusy = patrollingAll || overview.patrol_all_in_progress;

  return (
    <AppleSheet
      open={open}
      title={tr("自建服务器集中管理")}
      subtitle={tr("按服务器分组。刷新只更新列表，巡检会通过 SSH 读取服务器状态。")}
      headerActions={<button type="button" className="rounded-lg bg-[var(--ds-accent)] px-3 py-1.5 text-xs font-medium text-[var(--ds-on-accent)]"
        onClick={() => { setQuery(""); setAdding(true); }}>{tr("添加服务器")}</button>}
      maxWidthClass="w-[min(920px,calc(100vw-2rem))]"
      onClose={onClose}
      footer={
        <div className="flex w-full flex-wrap items-center justify-between gap-2">
          <span className="text-[11px] text-[var(--ds-text-secondary)]">
            {tr("巡检只读取服务器状态，记录仅保存在本机。")}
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
              data-initial-focus=""
              disabled={refreshing}
              onClick={() => void refreshSelfHostedFleet()}
              className="hig-bezel inline-flex h-7 items-center gap-1.5 rounded-lg px-2.5 text-[11.5px] font-medium disabled:opacity-40"
            >
              <RefreshCw className={`h-3 w-3 text-[var(--ds-accent)] ${refreshing ? "animate-spin" : ""}`} />
              {tr("刷新列表")}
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
                  label: tr("异常与提示 ({0})", summary.attentionCount),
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
                aria-pressed={filter === tab.id}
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
            role="status"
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
                      <span className="font-medium text-[var(--ds-text-primary)]">{maskNodeName(r.node_tag, hideIp)}</span>
                      {" · "}
                      {r.outcome === "failed" ? tr("失败") : tr("跳过")}
                      {r.error ? `：${scrub(coreText(r.error))}` : ""}
                    </li>
                  ))}
              </ul>
            )}
          </div>
        )}

        {(actionError || storeError) && (
          <InlineBanner tone="error">{scrub(actionError || storeError || "")}</InlineBanner>
        )}

        {/* Empty State */}
        {overview.items.length === 0 && !loading && (
          <div className="rounded-xl border border-dashed border-[var(--ds-separator)] py-10 text-center space-y-1.5">
            <Server className="mx-auto h-7 w-7 text-[var(--ds-text-secondary)]/60" />
            <div className="text-[13px] font-medium">{tr("尚未绑定任何自建服务器节点")}</div>
            <p className="mx-auto max-w-md text-[11.5px] text-[var(--ds-text-secondary)]">
              {tr("点击「添加服务器」，从当前配置选择你管理的节点。")}
            </p>
          </div>
        )}

        {/* Empty Filter State */}
        {overview.items.length > 0 && groups.length === 0 && (
          <div className="rounded-xl border border-dashed border-[var(--ds-separator)] py-8 text-center text-[12px] text-[var(--ds-text-secondary)]">
            {tr("当前筛选条件下暂无匹配的自建节点。")}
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
                        ? `SSH ${scrubIpAddresses(group.sshLabel ?? "", hideIp)}`
                        : tr("未绑定 SSH · {0}", maskNodeName(group.items[0]?.binding.endpoint.server ?? "", hideIp))}
                    </span>
                    <StatusPill tone={gHealth.tone}>{gHealth.label}</StatusPill>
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
                                {maskNodeName(displayTag, hideIp)}
                              </span>
                              <StatusPill tone={hMeta.tone}>
                                {rowBusy ? tr("巡检中…") : hMeta.label}
                              </StatusPill>
                              <span
                                className={`rounded-md px-1.5 py-0.5 text-[10px] font-medium ${
                                  item.is_active_profile
                                    ? "bg-[var(--ds-accent)]/14 text-[var(--ds-accent)]"
                                    : "bg-[var(--ds-control-bg)] text-[var(--ds-text-secondary)]"
                                }`}
                                title={tr("所属本地订阅配置")}
                              >
                                {tr("配置")}
                                {": "}
                                {item.profile_name}
                                {item.is_active_profile ? ` (${tr("当前")})` : ""}
                              </span>
                              <span className="mono rounded-md bg-[var(--ds-control-bg)] px-1.5 py-0.5 text-[10px] text-[var(--ds-text-secondary)]">
                                {item.binding.endpoint.protocol.toUpperCase()} ·{" "}
                                {maskIp(item.binding.endpoint.server, hideIp)}:{item.binding.endpoint.server_port}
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
                                {tr("上次")}
                                {": "}
                                {item.patrol_state.last_checked_at
                                  ? formatRelativeTime(item.patrol_state.last_checked_at, nowTick)
                                  : tr("从未")}
                              </span>
                              <span>·</span>
                              <span>
                                {tr("下次")}
                                {": "}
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
                              <button className="ml-2 text-[var(--ds-red)]" onClick={() => setForget(item)}>{tr("移除本地绑定")}</button>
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
                                  <span className="font-medium">{scrub(coreText(an.title))}</span>
                                  {an.detail && (
                                    <span className="ml-1.5 text-[var(--ds-text-primary)]/85">
                                      {scrub(coreText(an.detail))}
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
                            <PatrolControls item={item} policyBusy={policyBusy} onChange={handleTogglePatrol} />
                          </div>

                          {item.patrol_state.history.length > 0 && (
                            <button
                              type="button"
                              aria-expanded={histOpen}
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
                                    {scrub(coreText(h.summary))}
                                  </span>
                                  {h.error && (
                                    <span className="truncate text-[var(--ds-red)]">
                                      ({scrub(coreText(h.error))})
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
      {adding && <AppleSheet open title={tr("添加服务器")} onClose={() => setAdding(false)}
        subtitle={tr("选择当前配置中的 Shadowsocks 或 Hysteria2 节点。")}>
        <input data-initial-focus="" type="search" className="hig-input mb-3 h-8 w-full rounded-lg px-3 text-xs" value={query}
          onChange={e => setQuery(e.target.value)} placeholder={tr("搜索节点")} aria-label={tr("搜索节点")} />
        {candidates.length === 0 ? <p className="text-xs">{tr("没有可添加的节点，请检查当前配置或查看已有绑定。")}</p> :
          !candidates.some(n => n.toLowerCase().includes(query.trim().toLowerCase())) ? <p className="text-xs">{tr("没有匹配的节点")}</p> :
          candidates.filter(n => n.toLowerCase().includes(query.trim().toLowerCase())).map(n =>
          <button key={n} type="button" className="block w-full truncate rounded-lg px-3 py-2 text-left text-xs hover:bg-[var(--ds-control-bg)]"
            onClick={() => { if (activeProfileId) { setAdding(false); onOpenNodeManage(activeProfileId, n); } }}>{n}</button>)}
      </AppleSheet>}
      {forget && <ConfirmSheet title={tr("移除本地绑定")} action={tr("移除本地绑定")} onCancel={() => setForget(null)}
        message={tr("将移除 {0} 的 SSH 配置、证书指纹和巡检记录，不修改服务器。", forget.profile_name + " · " + maskNodeName(forget.binding.last_node_tag, hideIp) + " · " + maskIp(forget.binding.endpoint.server, hideIp))}
        onConfirm={async () => {
          await api.forgetMissingSelfHostedNode(forget.binding.id);
          await refreshSelfHostedFleet();
          onRemoved();
        }} />}
    </AppleSheet>
  );
};
