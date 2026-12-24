import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Cpu,
  ExternalLink,
  HardDrive,
  HelpCircle,
  Network,
  Play,
  RefreshCw,
  Server,
  Square,
  Stethoscope,
} from "lucide-react";
import { api, formatError, formatRelativeTime } from "../api";
import { coreText, tr, useLanguage } from "../interface";
import { scrubIpAddresses } from "../ipPrivacy";
import {
  formatByteRate,
  formatDurationCompact,
  formatOptionalBytes,
  formatPercent,
  planMonitorFinish,
  planMonitorTrigger,
  probeOutcomeReasonKey,
  shouldKeepMonitoring,
  summarizeDiagnosisVerdicts,
} from "../selfHosted";
import type { PendingMonitorRequest } from "../selfHosted";
import type {
  DiagnosisVerdict,
  EndpointProbeObservation,
  LlmJointServiceDiagnosis,
  LocalProbeAttribution,
  ProbeEndpointOutcome,
  SelfHostedLlmDiagnosisReport,
  SelfHostedMonitorSample,
  SelfHostedNodeStatus,
} from "../types";
import { InlineBanner, SshPrereqNotice, StatusPill, type BadgeTone } from "./SelfHostedUi";

export interface MonitorPanelProps {
  hideIp: boolean;
  profileId: string;
  nodeTag: string;
  status: SelfHostedNodeStatus | null;
  activeTab: boolean;
  pageVisible: boolean;
  disabled: boolean;
  onNotify: (msg: string) => void;
}

const INTERVAL_OPTIONS_MS = [5000, 10000, 15000, 30000] as const;

export const SelfHostedMonitorPanel: React.FC<MonitorPanelProps> = ({
  hideIp,
  profileId,
  nodeTag,
  status,
  activeTab,
  pageVisible,
  disabled,
  onNotify,
}) => {
  const language = useLanguage();
  const bindingId = status?.binding?.id ?? null;
  const sshKey = status?.binding?.ssh
    ? `${status.binding.ssh.user}@${status.binding.ssh.host}:${status.binding.ssh.port}`
    : "";
  const hasSsh = Boolean(status?.binding?.ssh);
  const protocolSupported = Boolean(status?.protocol_supported_for_audit);

  const [monitoring, setMonitoring] = useState(false);
  const [expanded, setExpanded] = useState(true);
  const [intervalMs, setIntervalMs] = useState<number>(5000);
  const [fetching, setFetching] = useState(false);
  const [sample, setSample] = useState<SelfHostedMonitorSample | null>(null);
  const [error, setError] = useState<string>("");
  const [docVisible, setDocVisible] = useState<boolean>(
    typeof document === "undefined" ? true : document.visibilityState === "visible",
  );

  // Control refs + a single live-snapshot ref prevent overlapping SSH calls,
  // Stop->Start deadlocks, stale/late overwrites, and hidden/collapsed polling.
  const seqRef = useRef(0);
  const inFlightRef = useRef(false);
  const pendingRunRef = useRef<PendingMonitorRequest | null>(null);
  const timerRef = useRef<number | null>(null);
  const monitoringRef = useRef(false);
  const mountedRef = useRef(true);

  const targetKey = `${profileId}\0${nodeTag}\0${bindingId ?? ""}\0${sshKey}`;
  const liveRef = useRef({
    intervalMs,
    profileId,
    nodeTag,
    targetKey,
    activeTab,
    expanded,
    pageVisible,
    docVisible,
    hasSsh,
    protocolSupported,
  });
  liveRef.current = {
    intervalMs,
    profileId,
    nodeTag,
    targetKey,
    activeTab,
    expanded,
    pageVisible,
    docVisible,
    hasSsh,
    protocolSupported,
  };

  const canRunOnceNow = useCallback(() => {
    const docVisNow =
      typeof document === "undefined" ? true : document.visibilityState === "visible";
    const s = liveRef.current;
    return (
      mountedRef.current &&
      shouldKeepMonitoring({
        active: true,
        tabIsMonitor: s.activeTab,
        sectionExpanded: s.expanded,
        pageVisible: s.pageVisible,
        documentVisible: s.docVisible && docVisNow,
        hasSsh: s.hasSsh,
        protocolSupported: s.protocolSupported,
      })
    );
  }, []);

  const canPollNow = useCallback(() => {
    return monitoringRef.current && canRunOnceNow();
  }, [canRunOnceNow]);

  const clearTimer = useCallback(() => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
  }, []);

  const stopMonitoring = useCallback(
    (clearData = false) => {
      seqRef.current += 1;
      monitoringRef.current = false;
      pendingRunRef.current = null;
      clearTimer();
      setMonitoring(false);
      setFetching(false);
      if (clearData) {
        setSample(null);
        setError("");
      }
    },
    [clearTimer],
  );

  // Stop immediately and clear stale state when binding, SSH target, profile, or node changes.
  useEffect(() => {
    stopMonitoring(true);
  }, [profileId, nodeTag, bindingId, sshKey, stopMonitoring]);

  // Track document visibility so hiding/minimizing the main window stops SSH polling immediately.
  useEffect(() => {
    const onVisibility = () => {
      const visibleNow = document.visibilityState === "visible";
      liveRef.current.docVisible = visibleNow;
      setDocVisible(visibleNow);
      if (!visibleNow) {
        stopMonitoring(false);
      }
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [stopMonitoring]);

  // Stop on unmount (closing sheet).
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      seqRef.current += 1;
      monitoringRef.current = false;
      pendingRunRef.current = null;
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
        timerRef.current = null;
      }
    };
  }, []);

  const keepAlive = shouldKeepMonitoring({
    active: monitoring,
    tabIsMonitor: activeTab,
    sectionExpanded: expanded,
    pageVisible,
    documentVisible: docVisible,
    hasSsh,
    protocolSupported,
  });

  // Automatically halt monitoring if tab switched, section collapsed, page left, window hidden, or unbound.
  useEffect(() => {
    if (!keepAlive && (monitoring || monitoringRef.current || timerRef.current !== null || pendingRunRef.current !== null)) {
      stopMonitoring(false);
    }
  }, [monitoring, keepAlive, stopMonitoring]);

  const runOnce = useCallback(
    async (resetBaseline: boolean, continueLoop: boolean) => {
      const canRun = continueLoop ? canPollNow() : canRunOnceNow();
      const trigger = planMonitorTrigger({
        canRun,
        inFlight: inFlightRef.current,
        currentSeq: seqRef.current,
        resetBaseline,
        continueLoop,
        existingPending: pendingRunRef.current,
      });
      if (trigger.kind === "blocked") {
        if (continueLoop) {
          stopMonitoring(false);
        }
        return;
      }
      if (trigger.kind === "queued") {
        pendingRunRef.current = trigger.pending;
        clearTimer();
        setFetching(true);
        return;
      }

      inFlightRef.current = true;
      pendingRunRef.current = null;
      clearTimer();
      seqRef.current = trigger.seq;
      const mySeq = trigger.seq;
      const myTargetKey = liveRef.current.targetKey;
      const myProfileId = liveRef.current.profileId;
      const myNodeTag = liveRef.current.nodeTag;
      setFetching(true);
      setError("");
      try {
        const res = await api.monitorSelfHostedNode(
          myProfileId,
          myNodeTag,
          trigger.resetBaseline,
        );
        if (
          !mountedRef.current ||
          seqRef.current !== mySeq ||
          liveRef.current.targetKey !== myTargetKey
        ) {
          return;
        }
        setSample(res);
      } catch (e) {
        if (
          !mountedRef.current ||
          seqRef.current !== mySeq ||
          liveRef.current.targetKey !== myTargetKey
        ) {
          return;
        }
        setError(formatError(e));
      } finally {
        inFlightRef.current = false;
        const queued = pendingRunRef.current;
        pendingRunRef.current = null;
        if (mountedRef.current) {
          const next = planMonitorFinish({
            mySeq,
            currentSeq: seqRef.current,
            sameTarget: liveRef.current.targetKey === myTargetKey,
            canKeepPolling: canPollNow(),
            canRunOnce: canRunOnceNow(),
            continueLoop: trigger.continueLoop,
            pending: queued,
          });
          if (next.kind === "run_pending") {
            void runOnce(next.pending.resetBaseline, next.pending.continueLoop);
          } else if (next.kind === "schedule_next") {
            setFetching(false);
            timerRef.current = window.setTimeout(() => {
              timerRef.current = null;
              if (
                mountedRef.current &&
                seqRef.current === mySeq &&
                liveRef.current.targetKey === myTargetKey &&
                canPollNow()
              ) {
                void runOnce(false, true);
              }
            }, liveRef.current.intervalMs);
          } else {
            setFetching(false);
          }
        }
      }
    },
    [canPollNow, canRunOnceNow, clearTimer, stopMonitoring],
  );

  const handleStart = () => {
    if (!hasSsh || !protocolSupported || disabled) return;
    liveRef.current.expanded = true;
    setExpanded(true);
    monitoringRef.current = true;
    setMonitoring(true);
    onNotify(tr("已启动服务器只读周期监控。"));
    // If a manual sample is already in flight, queue continuation without discarding its baseline.
    void runOnce(sample === null && !inFlightRef.current, true);
  };

  const handleStop = () => {
    stopMonitoring(false);
    onNotify(tr("已停止服务器监控。"));
  };

  const handleManualRefresh = () => {
    if (!hasSsh || !protocolSupported || disabled || fetching) return;
    liveRef.current.expanded = true;
    setExpanded(true);
    void runOnce(false, monitoringRef.current);
  };

  const handleToggleExpand = () => {
    const next = !liveRef.current.expanded;
    liveRef.current.expanded = next;
    setExpanded(next);
    if (!next) {
      stopMonitoring(false);
    }
  };

  const proc = sample?.process;
  const res = sample?.resources;
  const net = sample?.network;
  const conn = sample?.connections;
  const isHy2 = status?.endpoint?.protocol === "hysteria2";

  return (
    <section className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/70 p-3.5 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 font-semibold">
          <Activity className="h-4 w-4 text-[var(--ds-accent)]" />
          <span>{tr("服务器实时监控（只读）")}</span>
          <span className="rounded-full bg-[var(--ds-control-bg)] px-2 py-0.5 text-[10.5px] font-normal text-[var(--ds-text-secondary)]">
            {monitoring || fetching ? tr("采集中") : tr("已停止采集")}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <select
            aria-label={tr("监控采样周期")}
            value={intervalMs}
            disabled={disabled}
            onChange={(e) => setIntervalMs(Number(e.target.value))}
            className="hig-bezel h-7 rounded-lg px-2 text-[11px] tabular-nums"
          >
            {INTERVAL_OPTIONS_MS.map((ms) => (
              <option key={ms} value={ms}>
                {tr("每 {0} 秒", ms / 1000)}
              </option>
            ))}
          </select>

          {!monitoring ? (
            <button
              type="button"
              disabled={disabled || !hasSsh || !protocolSupported}
              onClick={handleStart}
              className="inline-flex h-7 items-center gap-1.5 rounded-lg bg-[var(--ds-accent)] px-3 text-[11.5px] font-medium text-[var(--ds-on-accent)] transition hover:opacity-90 disabled:opacity-40"
            >
              <Play className="h-3 w-3 fill-current" />
              {tr("启动监控")}
            </button>
          ) : (
            <button
              type="button"
              onClick={handleStop}
              className="inline-flex h-7 items-center gap-1.5 rounded-lg bg-[var(--ds-red)] px-3 text-[11.5px] font-medium text-[var(--ds-on-accent)] transition hover:opacity-90"
            >
              <Square className="h-3 w-3 fill-current" />
              {tr("停止监控")}
            </button>
          )}

          <button
            type="button"
            disabled={disabled || fetching || !hasSsh || !protocolSupported}
            onClick={handleManualRefresh}
            className="hig-bezel inline-flex h-7 items-center gap-1.5 rounded-lg px-2.5 text-[11.5px] font-medium disabled:opacity-40"
          >
            <RefreshCw className={`h-3 w-3 text-[var(--ds-accent)] ${fetching ? "animate-spin" : ""}`} />
            {fetching ? tr("采集中…") : tr("手动刷新")}
          </button>

          <button
            type="button"
            onClick={handleToggleExpand}
            aria-expanded={expanded}
            aria-label={expanded ? tr("收起并停止监控") : tr("展开监控面板")}
            className="hig-bezel inline-flex h-7 items-center gap-1 rounded-lg px-2 text-[11px] text-[var(--ds-text-secondary)]"
            title={expanded ? tr("收起并停止监控") : tr("展开监控面板")}
          >
            {expanded ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
          </button>
        </div>
      </div>

      <p className="text-[11.5px] leading-relaxed text-[var(--ds-text-secondary)]">
        {tr("手动启动后通过 SSH 只读采样。离开此页或隐藏窗口会停止，长期检查请在概览开启定期巡检。")}
      </p>

      <SshPrereqNotice
        hasSsh={hasSsh}
        protocolSupported={protocolSupported}
        unsupportedMessage={tr(
          "当前监控仅支持 Debian 13 systemd sing-box 的 Shadowsocks 2022（TCP）与 Hysteria2（UDP）自建节点。",
        )}
      />

      {error && <InlineBanner tone="error">{scrubIpAddresses(error, hideIp)}</InlineBanner>}

      {expanded && sample && proc && res && net && conn && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-[var(--ds-text-secondary)] tabular-nums">
            <div className="flex flex-wrap items-center gap-2">
              <span>{tr("采样时间：{0}", new Date(sample.sampled_at).toLocaleTimeString(language))}</span>
              <span>·</span>
              <span className="rounded bg-[var(--ds-control-bg)] px-1.5 py-0.5">
                {sample.sampling_state === "computed"
                  ? tr("增量计算（窗口 {0}s）", sample.delta_window_secs ?? "-")
                  : tr("首次基准采样（速率待下次采样）")}
              </span>
            </div>
            <span className="mono">
              {conn.inbound_protocol_family.toUpperCase()} :{conn.inbound_port}
            </span>
          </div>

          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 text-[11.5px]">
            {/* Process Status & Uptime */}
            <div className="rounded-lg bg-[var(--ds-control-bg)] p-2.5 space-y-1">
              <div className="flex items-center justify-between font-medium">
                <span className="inline-flex items-center gap-1.5">
                  <Server className="h-3.5 w-3.5 text-[var(--ds-accent)]" />
                  {tr("进程状态与运行时间")}
                </span>
                <span
                  className={`rounded-full px-2 py-0.5 text-[10.5px] ${
                    proc.active_state === "active"
                      ? "bg-[var(--ds-green)]/15 text-[var(--ds-green)]"
                      : proc.active_state === "unknown"
                        ? "bg-[var(--ds-surface)] text-[var(--ds-text-secondary)]"
                        : "bg-[var(--ds-red)]/15 text-[var(--ds-red)]"
                  }`}
                >
                  {proc.active_state} / {proc.sub_state}
                </span>
              </div>
              <div className="text-[11px] text-[var(--ds-text-secondary)] tabular-nums space-y-0.5">
                <div>
                  {tr("sing-box 进程")}：PID {proc.main_pid ?? tr("未知")} ·{" "}
                  {tr("进程运行 {0}", proc.process_uptime_secs != null ? formatDurationCompact(proc.process_uptime_secs) : tr("未知"))}
                  {proc.restart_count != null && ` · ${tr("重启 {0} 次", proc.restart_count)}`}
                </div>
                <div>
                  {tr("主机运行时间")}：
                  {proc.host_uptime_secs != null ? formatDurationCompact(proc.host_uptime_secs) : tr("未知")}
                </div>
                <div>
                  {tr("入口端口监听")}（{proc.inbound_protocol_family.toUpperCase()} :{conn.inbound_port}）：
                  {proc.inbound_port_listening === true
                    ? tr("监听中")
                    : proc.inbound_port_listening === false
                      ? tr("未监听")
                      : tr("未知")}
                </div>
              </div>
            </div>

            {/* CPU */}
            <div className="rounded-lg bg-[var(--ds-control-bg)] p-2.5 space-y-1">
              <div className="flex items-center justify-between font-medium">
                <span className="inline-flex items-center gap-1.5">
                  <Cpu className="h-3.5 w-3.5 text-[var(--ds-accent)]" />
                  {tr("CPU 占用（主机 / 进程）")}
                </span>
                <span className="mono text-[11px] text-[var(--ds-text-secondary)]">
                  {res.host_cpu_cores != null ? `${res.host_cpu_cores} vCPU` : tr("未知")}
                </span>
              </div>
              <div className="text-[11px] text-[var(--ds-text-secondary)] tabular-nums space-y-0.5">
                <div>
                  {tr("主机 CPU")}：
                  <strong className="text-[var(--ds-text-primary)]">
                    {res.host_cpu_percent != null ? formatPercent(res.host_cpu_percent) : tr("未知")}
                  </strong>
                </div>
                <div>
                  {tr("sing-box 进程 CPU")}：
                  <strong className="text-[var(--ds-text-primary)]">
                    {res.process_cpu_percent != null ? formatPercent(res.process_cpu_percent) : tr("未知")}
                  </strong>
                </div>
                <div>
                  {tr("主机负载 (1/5/15m)")}：
                  {res.load_avg_1m != null
                    ? `${res.load_avg_1m.toFixed(2)} / ${res.load_avg_5m?.toFixed(2) ?? "—"} / ${res.load_avg_15m?.toFixed(2) ?? "—"}`
                    : tr("未知")}
                </div>
              </div>
            </div>

            {/* Memory */}
            <div className="rounded-lg bg-[var(--ds-control-bg)] p-2.5 space-y-1">
              <div className="flex items-center justify-between font-medium">
                <span className="inline-flex items-center gap-1.5">
                  <HardDrive className="h-3.5 w-3.5 text-[var(--ds-accent)]" />
                  {tr("内存使用（主机 / 进程）")}
                </span>
                <span className="mono text-[11px] text-[var(--ds-text-secondary)]">
                  {res.host_mem_used_percent != null ? formatPercent(res.host_mem_used_percent) : tr("未知")}
                </span>
              </div>
              <div className="text-[11px] text-[var(--ds-text-secondary)] tabular-nums space-y-0.5">
                <div>
                  {tr("主机内存")}：
                  {res.host_mem_used_bytes != null && res.host_mem_total_bytes != null
                    ? `${formatOptionalBytes(res.host_mem_used_bytes)} / ${formatOptionalBytes(res.host_mem_total_bytes)}`
                    : tr("未知")}
                </div>
                <div>
                  {tr("sing-box 进程 RSS")}：
                  <strong className="text-[var(--ds-text-primary)]">
                    {res.process_rss_bytes != null ? formatOptionalBytes(res.process_rss_bytes) : tr("未知")}
                  </strong>
                </div>
                <div>
                  {tr("cgroup 内存 (MemoryCurrent)")}：
                  {res.process_memory_current_bytes != null
                    ? formatOptionalBytes(res.process_memory_current_bytes)
                    : tr("未知")}
                </div>
              </div>
            </div>

            {/* Network RX/TX Rate */}
            <div className="rounded-lg bg-[var(--ds-control-bg)] p-2.5 space-y-1">
              <div className="flex items-center justify-between font-medium">
                <span className="inline-flex items-center gap-1.5">
                  <Network className="h-3.5 w-3.5 text-[var(--ds-accent)]" />
                  {tr("实时收发速率（主机网卡）")}
                </span>
                <span className="mono text-[10.5px] text-[var(--ds-text-secondary)]">
                  {net.interface_name ?? tr("未知")}
                </span>
              </div>
              <div className="text-[11px] text-[var(--ds-text-secondary)] tabular-nums space-y-0.5">
                <div>
                  {tr("下行接收 (RX)")}：
                  <strong className="text-[var(--ds-text-primary)]">
                    {net.rx_bytes_per_sec != null ? formatByteRate(net.rx_bytes_per_sec) : tr("未知")}
                  </strong>
                </div>
                <div>
                  {tr("上行发送 (TX)")}：
                  <strong className="text-[var(--ds-text-primary)]">
                    {net.tx_bytes_per_sec != null ? formatByteRate(net.tx_bytes_per_sec) : tr("未知")}
                  </strong>
                </div>
                <div className="text-[10.5px]">
                  {tr("口径：主机主网卡总流量（非单入口流量）")}
                </div>
              </div>
            </div>
          </div>

          {/* Connection Counts by Scope & Protocol */}
          <div className="rounded-lg bg-[var(--ds-control-bg)] p-2.5 space-y-1.5 text-[11px]">
            <div className="font-medium text-[var(--ds-text-primary)]">
              {tr("连接数与套接字（按入口 / 进程 / 主机与 TCP / UDP 口径）")}
            </div>
            <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-3 text-[var(--ds-text-secondary)] tabular-nums">
              <div className="rounded-md bg-[var(--ds-surface)]/70 px-2.5 py-1.5">
                <div className="text-[10.5px] font-medium text-[var(--ds-text-primary)]">
                  {isHy2
                    ? tr("入口 UDP 套接字 (:{0})", conn.inbound_port)
                    : tr("入口 TCP 已建立 (:{0})", conn.inbound_port)}
                </div>
                <div className="mono mt-0.5 text-xs font-semibold text-[var(--ds-text-primary)]">
                  {isHy2
                    ? (conn.inbound_udp_sockets ?? tr("未知"))
                    : (conn.inbound_tcp_established ?? tr("未知"))}
                </div>
              </div>
              <div className="rounded-md bg-[var(--ds-surface)]/70 px-2.5 py-1.5">
                <div className="text-[10.5px] font-medium text-[var(--ds-text-primary)]">
                  {tr("sing-box 进程 (TCP / UDP)")}
                </div>
                <div className="mono mt-0.5 text-xs font-semibold text-[var(--ds-text-primary)]">
                  {conn.process_tcp_connections ?? tr("未知")} / {conn.process_udp_sockets ?? tr("未知")}
                </div>
              </div>
              <div className="rounded-md bg-[var(--ds-surface)]/70 px-2.5 py-1.5">
                <div className="text-[10.5px] font-medium text-[var(--ds-text-primary)]">
                  {tr("主机全局 (TCP 已建立 / UDP)")}
                </div>
                <div className="mono mt-0.5 text-xs font-semibold text-[var(--ds-text-primary)]">
                  {conn.host_tcp_established ?? tr("未知")} / {conn.host_udp_sockets ?? tr("未知")}
                </div>
              </div>
            </div>
            {conn.udp_metric_note && (
              <div className="text-[10.5px] text-[var(--ds-text-secondary)]">
                {coreText(conn.udp_metric_note)}
              </div>
            )}
          </div>

          {sample.notes.length > 0 && (
            <ul className="list-disc pl-4 space-y-0.5 text-[11px] text-[var(--ds-text-secondary)]">
              {sample.notes.map((n, i) => (
                <li key={i}>{coreText(n)}</li>
              ))}
            </ul>
          )}
        </div>
      )}

      {expanded && !sample && !monitoring && !fetching && hasSsh && protocolSupported && !error && (
        <div className="rounded-lg border border-dashed border-[var(--ds-separator)] py-6 text-center text-[11.5px] text-[var(--ds-text-secondary)]">
          {tr("尚未开始采集。点击上方「启动监控」或「手动刷新」以发起只读 SSH 采样。")}
        </div>
      )}
    </section>
  );
};

// ---------------------------------------------------------------------------
// LLM Joint Diagnostics Panel
// ---------------------------------------------------------------------------

export interface DiagnosisPanelProps {
  hideIp: boolean;
  profileId: string;
  nodeTag: string;
  status: SelfHostedNodeStatus | null;
  disabled: boolean;
  onNotify: (msg: string) => void;
}

function verdictMeta(verdict: DiagnosisVerdict): { label: string; tone: BadgeTone } {
  switch (verdict) {
    case "healthy":
      return { label: tr("正常可达"), tone: "ok" };
    case "official_incident":
      return { label: tr("官方事件"), tone: "danger" };
    case "server_egress":
      return { label: tr("服务器出口"), tone: "warn" };
    case "node_link":
      return { label: tr("节点链路"), tone: "danger" };
    case "local_issue":
      return { label: tr("本地代理/路由"), tone: "indigo" };
    default:
      return { label: tr("不确定"), tone: "neutral" };
  }
}

function outcomeLabel(outcome: ProbeEndpointOutcome): string {
  return tr(probeOutcomeReasonKey(outcome));
}

function attributionLabel(attr: LocalProbeAttribution): string {
  switch (attr) {
    case "selected_node_verified":
      return tr("已核实经此自建节点");
    case "routed_to_other_outbound":
      return tr("实际经其他出站（未归因）");
    case "routing_mode_direct":
      return tr("全局直连模式");
    case "kernel_not_running":
      return tr("本机内核未运行");
    case "different_profile_active":
      return tr("运行中为其他配置");
    case "node_isolated":
      return tr("该节点本地已隔离");
    case "exit_protection_blocked":
      return tr("出口保护已拦截/暂停");
    default:
      return tr("链路未核实");
  }
}

function renderEndpointLine(ep: EndpointProbeObservation): React.ReactNode {
  return (
    <div
      key={ep.endpoint_id}
      className="flex flex-wrap items-center justify-between gap-1 text-[11px] tabular-nums"
    >
      <span className="mono text-[var(--ds-text-primary)]">{ep.host}</span>
      <span className="text-[var(--ds-text-secondary)]">
        {ep.http_status != null ? `HTTP ${ep.http_status} · ` : ""}
        {outcomeLabel(ep.outcome)}
        {ep.latency_ms != null ? ` · ${ep.latency_ms} ms` : ""}
      </span>
    </div>
  );
}

const ServiceDiagnosisCard: React.FC<{
  svc: LlmJointServiceDiagnosis;
  language: string;
  hideIp: boolean;
  onNotify: (msg: string) => void;
}> = ({ svc, language, hideIp, onNotify }) => {
  const scrub = (text: string) => scrubIpAddresses(coreText(text), hideIp);
  const meta = verdictMeta(svc.verdict);
  const openOfficial = (id: string) => {
    void api.openServiceStatus(id).catch((e) => onNotify(formatError(e)));
  };

  return (
    <div className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/80 p-3 space-y-2.5 text-[11.5px]">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 font-semibold text-[12.5px]">
          {svc.verdict === "healthy" ? (
            <CheckCircle2 className="h-4 w-4 text-[var(--ds-green)]" />
          ) : svc.verdict === "uncertain" ? (
            <HelpCircle className="h-4 w-4 text-[var(--ds-text-secondary)]" />
          ) : (
            <AlertTriangle className="h-4 w-4 text-[var(--ds-amber)]" />
          )}
          <span>{svc.service_name}</span>
          <StatusPill tone={meta.tone} className="text-[10.5px]">
            {meta.label}
          </StatusPill>
        </div>
        <span className="text-[10.5px] text-[var(--ds-text-secondary)] tabular-nums">
          {new Date(svc.checked_at).toLocaleTimeString(language)}
        </span>
      </div>

      <p className="text-[11.5px] text-[var(--ds-text-primary)]">{scrub(svc.summary)}</p>

      {svc.suggestions.length > 0 && <p className="text-[var(--ds-accent)]">{scrub(svc.suggestions[0])}</p>}
      <details>
      <summary className="mb-2 cursor-pointer text-[var(--ds-text-secondary)]">{tr("技术详情")}</summary>
      <div className="grid grid-cols-1 gap-2 lg:grid-cols-3">
        {/* Layer 1: Official Status */}
        <div className="rounded-lg bg-[var(--ds-control-bg)] p-2.5 space-y-1">
          <div className="flex items-center justify-between gap-1 font-medium">
            <span>{tr("1. 官方状态源")}</span>
            <span className="mono text-[10.5px] text-[var(--ds-text-secondary)]">
              {svc.official.indicator}
            </span>
          </div>
          <div className="text-[11px] text-[var(--ds-text-secondary)] break-words">
            {coreText(svc.official.description)}
          </div>
          {svc.official.active_incidents.length > 0 && (
            <div className="text-[10.5px] text-[var(--ds-amber)] break-words">
              {svc.official.active_incidents.join(" · ")}
            </div>
          )}
          {svc.official.coverage_note && (
            <div className="text-[10.5px] text-[var(--ds-text-secondary)]/90">
              {coreText(svc.official.coverage_note)}
            </div>
          )}
          <div className="flex flex-wrap gap-2 pt-0.5">
            {svc.official.source_ids.map((sid) => (
              <button
                key={sid}
                type="button"
                onClick={() => openOfficial(sid)}
                className="inline-flex items-center gap-0.5 text-[10.5px] text-[var(--ds-accent)] hover:underline"
              >
                {tr("官方状态页")} ({sid})
                <ExternalLink className="h-2.5 w-2.5" />
              </button>
            ))}
            {svc.service_id === "gemini" && (
              <button
                type="button"
                onClick={() => openOfficial("ai-studio")}
                className="inline-flex items-center gap-0.5 text-[10.5px] text-[var(--ds-accent)] hover:underline"
              >
                AI Studio Status
                <ExternalLink className="h-2.5 w-2.5" />
              </button>
            )}
          </div>
        </div>

        {/* Layer 2: Server-side fixed official HTTPS probes */}
        <div className="rounded-lg bg-[var(--ds-control-bg)] p-2.5 space-y-1">
          <div className="flex items-center justify-between gap-1 font-medium">
            <span>{tr("2. 服务器侧直连探测")}</span>
            <span className="text-[10.5px] text-[var(--ds-text-secondary)]">
              {svc.server_probe.ssh_reachable ? "SSH OK" : tr("SSH 不可达")}
            </span>
          </div>
          <div className="space-y-1">
            {svc.server_probe.endpoints.map(renderEndpointLine)}
          </div>
          {svc.server_probe.note && (
            <div className="text-[10.5px] text-[var(--ds-text-secondary)]">
              {scrub(svc.server_probe.note)}
            </div>
          )}
        </div>

        {/* Layer 3: Local probe through THIS selected node + routing evidence */}
        <div className="rounded-lg bg-[var(--ds-control-bg)] p-2.5 space-y-1">
          <div className="flex items-center justify-between gap-1 font-medium">
            <span>{tr("3. 本机经此节点探测")}</span>
          </div>
          <div className="text-[10.5px] font-medium text-[var(--ds-accent)]">
            {attributionLabel(svc.local_probe.attribution)}
          </div>
          {svc.local_probe.observed_chain.length > 0 && (
            <div className="mono text-[10.5px] text-[var(--ds-text-secondary)] break-words">
              {tr("观察链路")}：{scrubIpAddresses(svc.local_probe.observed_chain.join(" → "), hideIp)}
            </div>
          )}
          <div className="text-[10.5px] text-[var(--ds-text-secondary)]">
            {tr("模式")}={svc.local_probe.routing_mode} ·{" "}
            {svc.local_probe.via_tun ? "TUN" : tr("代理端口")} ·{" "}
            {tr("出口保护")}={svc.local_probe.exit_protection_mode}
            {svc.local_probe.exit_protection_path ? ` (${svc.local_probe.exit_protection_path})` : ""}
          </div>
          <div className="space-y-1 pt-0.5">
            {svc.local_probe.endpoints.map(renderEndpointLine)}
          </div>
          {svc.local_probe.note && (
            <div className="text-[10.5px] text-[var(--ds-text-secondary)]">
              {scrub(svc.local_probe.note)}
            </div>
          )}
        </div>
      </div>

      </details>
      {/* Possible Causes & Suggestions */}
      {(svc.possible_causes.length > 0 || svc.suggestions.length > 1) && (
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 text-[11px]">
          {svc.possible_causes.length > 0 && (
            <div className="rounded-lg border border-[var(--ds-separator)]/70 px-2.5 py-2 space-y-1">
              <div className="font-medium text-[var(--ds-text-primary)]">{tr("可能原因")}</div>
              <ul className="list-disc pl-4 space-y-0.5 text-[var(--ds-text-secondary)]">
                {svc.possible_causes.map((c, i) => (
                  <li key={i}>{scrub(c)}</li>
                ))}
              </ul>
            </div>
          )}
          {svc.suggestions.length > 1 && (
            <div className="rounded-lg border border-[var(--ds-separator)]/70 px-2.5 py-2 space-y-1">
              <div className="font-medium text-[var(--ds-text-primary)]">{tr("排查建议")}</div>
              <ul className="list-disc pl-4 space-y-0.5 text-[var(--ds-text-secondary)]">
                {svc.suggestions.slice(1).map((s, i) => (
                  <li key={i}>{scrub(s)}</li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </div>
  );
};

export const SelfHostedLlmDiagnosisPanel: React.FC<DiagnosisPanelProps> = ({
  hideIp,
  profileId,
  nodeTag,
  status,
  disabled,
  onNotify,
}) => {
  const language = useLanguage();
  const bindingId = status?.binding?.id ?? null;
  const sshKey = status?.binding?.ssh
    ? `${status.binding.ssh.user}@${status.binding.ssh.host}:${status.binding.ssh.port}`
    : "";
  const hasSsh = Boolean(status?.binding?.ssh);
  const protocolSupported = Boolean(status?.protocol_supported_for_audit);

  const [running, setRunning] = useState(false);
  const [report, setReport] = useState<SelfHostedLlmDiagnosisReport | null>(null);
  const [error, setError] = useState<string>("");
  const seqRef = useRef(0);

  // Invalidate any in-flight diagnosis on unmount or target change to prevent ghost notifications.
  useEffect(() => {
    return () => {
      seqRef.current += 1;
    };
  }, []);

  useEffect(() => {
    seqRef.current += 1;
    setRunning(false);
    setReport(null);
    setError("");
  }, [profileId, nodeTag, bindingId, sshKey]);

  const verdictCounts = useMemo(
    () => (report ? summarizeDiagnosisVerdicts(report.services) : null),
    [report],
  );

  const handleRunDiagnosis = async () => {
    if (!hasSsh || !protocolSupported || disabled || running) return;
    const mySeq = ++seqRef.current;
    setRunning(true);
    setError("");
    try {
      const res = await api.diagnoseSelfHostedLlm(profileId, nodeTag);
      if (seqRef.current !== mySeq) return;
      setReport(res);
      onNotify(tr("大模型只读联合诊断已完成。"));
    } catch (e) {
      if (seqRef.current !== mySeq) return;
      setError(formatError(e));
    } finally {
      if (seqRef.current === mySeq) {
        setRunning(false);
      }
    }
  };

  return (
    <section className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/70 p-3.5 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 font-semibold">
          <Stethoscope className="h-4 w-4 text-[var(--ds-accent)]" />
          <span>{tr("大模型联合诊断（只读）")}</span>
          <span className="rounded-full bg-[var(--ds-control-bg)] px-2 py-0.5 text-[10.5px] font-normal text-[var(--ds-text-secondary)]">
            OpenAI · Claude · Gemini · Antigravity
          </span>
        </div>

        <button
          type="button"
          disabled={disabled || running || !hasSsh || !protocolSupported}
          onClick={handleRunDiagnosis}
          className="inline-flex h-7 items-center gap-1.5 rounded-lg bg-[var(--ds-accent)] px-3 text-[11.5px] font-medium text-[var(--ds-on-accent)] transition hover:opacity-90 disabled:opacity-40"
        >
          <RefreshCw className={`h-3 w-3 ${running ? "animate-spin" : ""}`} />
          {running ? tr("联合诊断中…") : report ? tr("重新联合诊断") : tr("执行联合诊断")}
        </button>
      </div>

      <p className="text-[11.5px] leading-relaxed text-[var(--ds-text-secondary)]">
        {tr("对比官方状态、服务器出口和本机代理路径。只检查指定服务，不会切换节点。")}
      </p>

      <SshPrereqNotice
        hasSsh={hasSsh}
        protocolSupported={protocolSupported}
        unsupportedMessage={tr(
          "当前联合诊断仅支持 Shadowsocks 2022（TCP）与 Hysteria2（UDP）自建节点。",
        )}
      />

      {error && <InlineBanner tone="error">{scrubIpAddresses(error, hideIp)}</InlineBanner>}

      {report && (
        <div className="space-y-3">
          {/* Per-service cards */}
          <div className="space-y-2.5">
            {report.services.map((svc) => (
              <ServiceDiagnosisCard hideIp={hideIp}
                key={svc.service_id}
                svc={svc}
                language={language}
                onNotify={onNotify}
              />
            ))}
          </div>
          {/* Summary Bar: Server + Local Context + Verdict Counts */}
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 text-[11px]">
            <div className="rounded-lg bg-[var(--ds-control-bg)] p-2.5 space-y-0.5">
              <div className="font-medium text-[var(--ds-text-primary)]">
                {tr("服务器状态摘要")}
              </div>
              {report.server.ssh_reachable ? (
                <>
                  <div className="text-[var(--ds-text-secondary)] tabular-nums">
                    sing-box={report.server.unit_active_state ?? tr("未知")} ·{" "}
                    {report.server.inbound_protocol_family.toUpperCase()}{" "}
                    {report.server.inbound_port_listening === true
                      ? tr("监听中")
                      : report.server.inbound_port_listening === false
                        ? tr("未监听")
                        : tr("未知")}
                  </div>
                  <div className="text-[var(--ds-text-secondary)] tabular-nums">
                    CPU={formatPercent(report.server.host_cpu_percent)} ·{" "}
                    {tr("内存")}={formatPercent(report.server.host_mem_used_percent)} ·{" "}
                    Load={report.server.load_avg_1m?.toFixed(2) ?? "—"} ·{" "}
                    {tr("运行")}={formatDurationCompact(report.server.process_uptime_secs)}
                  </div>
                </>
              ) : (
                <div className="text-[var(--ds-amber)] break-words">
                  {tr("SSH 不可达")}：{scrubIpAddresses(coreText(report.server.ssh_error ?? tr("未知")), hideIp)}
                </div>
              )}
            </div>

            <div className="rounded-lg bg-[var(--ds-control-bg)] p-2.5 space-y-0.5">
              <div className="font-medium text-[var(--ds-text-primary)]">
                {tr("本机代理与路由上下文")}
              </div>
              <div className="text-[var(--ds-text-secondary)]">
                {report.local_context.kernel_ready ? tr("内核就绪") : tr("内核未运行")} ·{" "}
                {tr("模式")}={report.local_context.routing_mode} ·{" "}
                {report.local_context.via_tun ? "TUN" : tr("代理端口")} ·{" "}
                {tr("出口保护")}={report.local_context.exit_protection_mode}
              </div>
              <div className="text-[var(--ds-text-secondary)]">
                {report.local_context.selected_in_groups.length > 0
                  ? tr("当前已选中此节点的策略组：{0}", report.local_context.selected_in_groups.join(", "))
                  : tr("当前暂无策略组直接选中此节点")}
              </div>
            </div>
          </div>

          {verdictCounts && (
            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-[var(--ds-text-secondary)] tabular-nums">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-[var(--ds-green)]">{tr("正常 {0}", verdictCounts.healthy)}</span>
                <span className="text-[var(--ds-red)]">{tr("官方事件 {0}", verdictCounts.official_incident)}</span>
                <span className="text-[var(--ds-amber)]">{tr("服务器出口 {0}", verdictCounts.server_egress)}</span>
                <span className="text-[var(--ds-red)]">{tr("节点链路 {0}", verdictCounts.node_link)}</span>
                <span className="text-[var(--ds-indigo)]">{tr("本地问题 {0}", verdictCounts.local_issue)}</span>
                <span>{tr("不确定 {0}", verdictCounts.uncertain)}</span>
              </div>
              <span>{tr("诊断时间：{0}", formatRelativeTime(report.generated_at))}</span>
            </div>
          )}

        </div>
      )}

      {!report && !running && hasSsh && protocolSupported && !error && (
        <div className="rounded-lg border border-dashed border-[var(--ds-separator)] py-6 text-center text-[11.5px] text-[var(--ds-text-secondary)]">
          {tr("尚未执行诊断。点击上方「执行联合诊断」按需核验四大模型的官方状态、服务器出口与本机经此节点链路。")}
        </div>
      )}
    </section>
  );
};
