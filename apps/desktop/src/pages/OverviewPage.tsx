import React from "react";
import {
  Play,
  Square,
  Globe,
  ShieldCheck,
  AlertTriangle,
  Sparkles,
  RotateCcw,
  RotateCw,
  ChevronRight,
  Bot,
  Network,
  Shield,
  Wifi,
} from "lucide-react";
import type {
  KernelVersionRecord,
  LocalNetworkSnapshot,
  ProfileMeta,
  RoutingMode,
  RuntimeSnapshot,
  StealthAuditReport,
  TailscaleStatusReport,
} from "../types";
import { formatBytes, maskIp } from "../api";
import { useTelemetry } from "../telemetryStore";
import { useEvalState } from "../evalStore";
import { EvalControlBar } from "../components/EvalControlBar";
import type { AiServiceId } from "../components/AiServiceDetailView";
import { Sparkline } from "../components/Sparkline";

const OverviewMemoryTag: React.FC = React.memo(() => {
  const { memoryBytes } = useTelemetry();
  if (memoryBytes <= 0) return null;
  return <> · 内存 {formatBytes(memoryBytes)}</>;
});

const OverviewLiveTraffic: React.FC<{ connCount: number }> = React.memo(({ connCount }) => {
  const { upPerSec, downPerSec, upHistory, downHistory } = useTelemetry();
  return (
    <div className="flex items-center gap-4">
      <Sparkline upHistory={upHistory} downHistory={downHistory} />
      <div className="text-right">
        <div className="mono text-[12px] font-medium">
          ↓ {formatBytes(downPerSec)}/s · ↑ {formatBytes(upPerSec)}/s
        </div>
        <div className="text-[11px] text-[var(--ds-text-secondary)]">
          {connCount} 个活跃连接
        </div>
      </div>
    </div>
  );
});

const ScoreRing: React.FC<{ score: number | null; size?: number; strokeWidth?: number }> = ({
  score,
  size = 44,
  strokeWidth = 3.5,
}) => {
  const radius = (size - strokeWidth) / 2;
  const circ = 2 * Math.PI * radius;
  const pct = score === null ? 0 : Math.max(0, Math.min(100, score));
  const offset = circ - (pct / 100) * circ;
  const strokeColor =
    score === null
      ? "var(--ds-text-secondary)"
      : score >= 85
        ? "var(--ds-green)"
        : score >= 70
          ? "var(--ds-accent)"
          : score >= 50
            ? "var(--ds-amber)"
            : "var(--ds-red)";

  return (
    <div
      className="relative flex shrink-0 items-center justify-center"
      style={{ width: size, height: size }}
      aria-hidden="true"
    >
      <svg width={size} height={size} className="-rotate-90">
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="currentColor"
          strokeWidth={strokeWidth}
          className="text-black/8 dark:text-white/10"
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={strokeColor}
          strokeWidth={strokeWidth}
          strokeLinecap="round"
          strokeDasharray={circ}
          strokeDashoffset={offset}
          style={{ transition: "stroke-dashoffset 420ms cubic-bezier(0.22, 1, 0.36, 1)" }}
        />
      </svg>
      <span
        className="mono absolute font-semibold tracking-tight"
        style={{
          fontSize: size >= 44 ? 13 : 11.5,
          color: score === null ? "var(--ds-text-secondary)" : strokeColor,
        }}
      >
        {score === null ? "--" : score}
      </span>
    </div>
  );
};

interface Props {
  snapshot: RuntimeSnapshot;
  profiles: ProfileMeta[];
  kernels: KernelVersionRecord[];
  connCount: number;
  busy: boolean;
  downloadingKernel: boolean;
  hideIp: boolean;
  onToggleHideIp: () => void;
  onStartProfile: (id: string) => void;
  onStopKernel: () => void;
  onRestartKernel: () => void;
  onToggleSystemProxy: () => void;
  onToggleTun: () => void;
  onModeChange: (m: RoutingMode) => void;
  onPanicReset: () => void;
  onAbandonConflict: () => void;
  onDownloadKernel: () => void;
  onOpenSettings: () => void;
  onGoProfiles: () => void;
  onGoDiagnostics: (
    section?: "ai" | "exit" | "leaks" | "intel" | "cloudflare" | "matrix",
    serviceId?: AiServiceId,
  ) => void;
  localNetSummary?: LocalNetworkSnapshot | null;
  tailscaleSummary?: TailscaleStatusReport | null;
  stealthSummary?: StealthAuditReport | null;
  onGoLocalNetwork?: (tab?: "local" | "tailscale" | "sockets" | "radar" | "stealth") => void;
}

export const OverviewPage: React.FC<Props> = React.memo(({
  snapshot,
  profiles,
  kernels,
  connCount,
  busy,
  downloadingKernel,
  hideIp,
  onStartProfile,
  onStopKernel,
  onRestartKernel,
  onToggleSystemProxy,
  onToggleTun,
  onModeChange,
  onPanicReset,
  onAbandonConflict,
  onDownloadKernel,
  onOpenSettings,
  onGoProfiles,
  onGoDiagnostics,
  localNetSummary,
  tailscaleSummary,
  stealthSummary,
  onGoLocalNetwork,
}) => {
  const { report: evalReport, running: evaluating, intervalMins: autoEvalIntervalMins } = useEvalState();
  const activeProfile = profiles.find((p) => p.id === snapshot.active_profile_id);
  const activeKernel = kernels.find((k) => k.id === snapshot.active_kernel_id);
  const sysProxyActive = snapshot.system_proxy.status === "active";
  const tunActive = snapshot.tun.status === "active";
  const cleanVersion =
    snapshot.kernel.status === "running"
      ? snapshot.kernel.kernel_version.replace(/^sing-box\s+/i, "").replace(/^v/i, "")
      : "";

  return (
    <div className="hig-bento-scope mx-auto max-w-3xl space-y-6 pb-4">
      {/* Hero Apple Status Card */}
      <article className="hig-card rounded-2xl p-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-4">
            <div
              className={`flex h-12 w-12 items-center justify-center rounded-2xl ${
                snapshot.kernel_ready
                  ? snapshot.traffic_routed
                    ? "bg-[var(--ds-green)]/15 text-[var(--ds-green)]"
                    : "bg-[var(--ds-amber)]/15 text-[var(--ds-amber)]"
                  : "bg-black/5 text-[var(--ds-text-secondary)] dark:bg-white/10"
              }`}
            >
              <span
                className={`h-3.5 w-3.5 rounded-full ${
                  snapshot.kernel_ready
                    ? snapshot.traffic_routed
                      ? "bg-[var(--ds-green)] shadow-[0_0_12px_var(--ds-green)]"
                      : "bg-[var(--ds-amber)] shadow-[0_0_10px_var(--ds-amber)]"
                    : "bg-[var(--ds-text-secondary)]"
                }`}
              />
            </div>
            <div>
              <h1 className="text-[18px] font-semibold tracking-tight">
                {snapshot.kernel_ready
                  ? snapshot.traffic_routed
                    ? "NodalRoute 正在保护网络"
                    : "内核已就绪（尚未接管系统流量）"
                  : "NodalRoute 待机中"}
              </h1>
              <p className="mt-0.5 text-[12px] text-[var(--ds-text-secondary)]">
                {snapshot.kernel.status === "running" ? (
                  <>
                    sing-box v{cleanVersion} · 127.0.0.1:{snapshot.kernel.mixed_port}
                    <OverviewMemoryTag />
                  </>
                ) : activeProfile ? (
                  `当前配置：${activeProfile.name}`
                ) : (
                  "请先在「订阅」中导入配置或体验示例"
                )}
                {!activeKernel && (
                  <button
                    disabled={downloadingKernel}
                    onClick={onDownloadKernel}
                    className="ml-2 text-[var(--ds-accent)] hover:underline disabled:opacity-50"
                  >
                    {downloadingKernel ? "正在下载官方内核..." : "一键下载官方 sing-box →"}
                  </button>
                )}
                {!activeProfile && (
                  <button
                    onClick={onGoProfiles}
                    className="ml-2 text-[var(--ds-accent)] hover:underline"
                  >
                    导入配置 →
                  </button>
                )}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            {snapshot.kernel_ready ? (
              <>
                {!snapshot.traffic_routed && (
                  <button
                    disabled={busy}
                    onClick={onToggleSystemProxy}
                    className="flex items-center gap-1.5 rounded-full bg-[var(--ds-accent)] px-4 py-2 text-[13px] font-medium text-[var(--ds-on-accent)] transition hover:opacity-90 disabled:opacity-50"
                  >
                    <Globe className="h-3.5 w-3.5" />
                    接管系统代理
                  </button>
                )}
                <button
                  disabled={busy}
                  onClick={onRestartKernel}
                  title="重新编译配置并重启 sing-box 内核"
                  className="flex items-center gap-1.5 rounded-full border hig-hairline bg-[var(--ds-surface)] px-4 py-2 text-[13px] font-medium text-[var(--ds-text-primary)] transition hover:border-[var(--ds-accent)] disabled:opacity-50"
                >
                  <RotateCw className={`h-3.5 w-3.5 ${busy ? "animate-spin" : ""}`} />
                  重启内核
                </button>
                <button
                  disabled={busy}
                  onClick={onStopKernel}
                  className="flex items-center gap-2 rounded-full bg-[var(--ds-red)]/15 px-5 py-2 text-[13px] font-medium text-[var(--ds-red)] transition hover:bg-[var(--ds-red)]/25 disabled:opacity-50"
                >
                  <Square className="h-3.5 w-3.5 fill-current" />
                  停止
                </button>
              </>
            ) : (
              <button
                disabled={busy || !activeProfile}
                onClick={() => activeProfile && onStartProfile(activeProfile.id)}
                className="flex items-center gap-2 rounded-full bg-[var(--ds-accent)] px-5 py-2 text-[13px] font-medium text-[var(--ds-on-accent)] transition hover:opacity-90 disabled:opacity-40"
              >
                <Play className="h-3.5 w-3.5 fill-current" />
                启动代理
              </button>
            )}
          </div>
        </div>

        {/* Apple Segmented Mode Control */}
        <div className="mt-5 flex flex-wrap items-center justify-between gap-4 border-t hig-hairline pt-4">
          <div className="inline-flex rounded-lg bg-black/6 p-0.5 text-[12px] dark:bg-white/8">
            {(
              [
                ["rule", "规则分流"],
                ["global", "全局代理"],
                ["direct", "全局直连"],
              ] as const
            ).map(([m, label]) => (
              <button
                key={m}
                onClick={() => onModeChange(m)}
                className={`rounded-md px-3.5 py-1 font-medium transition ${
                  snapshot.routing_mode === m
                    ? "bg-[var(--ds-surface)] text-[var(--ds-text-primary)] shadow-xs"
                    : "text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          <OverviewLiveTraffic connCount={connCount} />
        </div>
      </article>

      {/* Contextual Error / Conflict Alerts (only visible when needed) */}
      {snapshot.last_error && (
        <div className="rounded-xl border border-[var(--ds-amber)]/40 bg-[var(--ds-amber)]/10 p-4 text-[13px]">
          <div className="flex items-center justify-between">
            <span className="font-medium">
              [{snapshot.last_error.stage}] {snapshot.last_error.message}
              {snapshot.last_error.rolled_back && "（已自动回滚至上一可用版）"}
            </span>
            <button
              onClick={onPanicReset}
              className="flex items-center gap-1 rounded-md border hig-hairline px-2.5 py-1 text-xs"
            >
              <RotateCcw className="h-3 w-3" />
              Panic Reset
            </button>
          </div>
          {snapshot.last_error.detail && (
            <pre className="mono mt-2 max-h-28 overflow-auto rounded-lg bg-black/10 p-2.5 text-[11px] dark:bg-black/30">
              {snapshot.last_error.detail}
            </pre>
          )}
        </div>
      )}

      {snapshot.system_proxy.status === "conflict" && (
        <div className="rounded-xl border border-[var(--ds-red)]/40 bg-[var(--ds-red)]/10 p-4 text-[13px]">
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-2 font-medium text-[var(--ds-red)]">
              <AlertTriangle className="h-4 w-4" />
              检测到外部工具修改了系统代理（已保留现场，绝不强行覆盖）
            </span>
            <div className="flex shrink-0 items-center gap-2">
              <button
                onClick={onAbandonConflict}
                className="rounded-md border hig-hairline bg-[var(--ds-surface)] px-3 py-1 text-xs font-medium hover:opacity-85"
                title="清除 NodalRoute 代理账本，保持外部 VPN/代理现状"
              >
                放弃接管（保留外部）
              </button>
              <button
                onClick={onPanicReset}
                className="rounded-md bg-[var(--ds-red)] px-3 py-1 text-xs font-medium text-white"
              >
                强制还原网络
              </button>
            </div>
          </div>
          <ul className="mt-2 space-y-1 text-[11px] text-[var(--ds-text-secondary)]">
            {snapshot.system_proxy.conflicts.map((c, idx) => (
              <li key={idx} className="mono">
                {c.service_name} · {c.field}: 写入={c.written_value} | 当前={c.current_value} | 原值=
                {c.original_value}
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Section 1: Apple System Settings Grouped Takeover Controls */}
      <section aria-labelledby="sec-takeover">
        <div className="mb-2 flex items-center justify-between px-1">
          <h2 id="sec-takeover" className="hig-section-header">
            流量接管
          </h2>
          {(sysProxyActive || tunActive) && (
            <span className="inline-flex items-center gap-1.5 text-[11px] font-medium text-[var(--ds-green)]">
              <span className="h-1.5 w-1.5 rounded-full bg-[var(--ds-green)]" />
              {sysProxyActive && tunActive
                ? "系统代理 + TUN 双重接管中"
                : tunActive
                  ? "TUN 虚拟网卡接管中"
                  : "macOS 系统代理接管中"}
            </span>
          )}
        </div>

        <div className="hig-card overflow-hidden rounded-2xl">
          {/* Row 1: macOS System Proxy */}
          <div className="flex items-center justify-between gap-4 px-4 py-3.5 transition-colors hover:bg-[var(--ds-row-hover)]">
            <div className="flex min-w-0 items-center gap-3.5">
              <div
                className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-[8px] transition-colors ${
                  sysProxyActive
                    ? "bg-[var(--ds-accent)] text-white shadow-xs"
                    : "bg-[var(--ds-accent)]/14 text-[var(--ds-accent)]"
                }`}
              >
                <Globe className="h-4 w-4" />
              </div>
              <div className="min-w-0">
                <div className="flex items-center gap-2 text-[13px] font-medium tracking-[-0.01em]">
                  <span>接管 macOS 系统代理</span>
                  {!snapshot.kernel_ready && !sysProxyActive && (
                    <span className="rounded-md bg-black/5 px-1.5 py-0.5 text-[10px] font-normal text-[var(--ds-text-secondary)] dark:bg-white/8">
                      待内核启动
                    </span>
                  )}
                </div>
                <p className="mt-0.5 truncate text-[11.5px] text-[var(--ds-text-secondary)]">
                  {sysProxyActive
                    ? `已接管 ${snapshot.system_proxy.status === "active" ? snapshot.system_proxy.services.join("、") : "活跃接口"}，退出自动还原原 PAC 与 Bypass`
                    : "自动追踪默认路由接口，写前持久化原值并在异常崩溃后自愈"}
                </p>
              </div>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={sysProxyActive}
              aria-label="接管 macOS 系统代理"
              disabled={busy || (!snapshot.kernel_ready && !sysProxyActive)}
              onClick={onToggleSystemProxy}
              className="hig-switch"
            >
              <span className="hig-switch-thumb" />
            </button>
          </div>

          {/* Apple Inset Hairline Separator */}
          <div className="ml-[58px] h-px bg-[var(--ds-separator)]" />

          {/* Row 2: TUN Virtual Interface */}
          <div className="flex items-center justify-between gap-4 px-4 py-3.5 transition-colors hover:bg-[var(--ds-row-hover)]">
            <div className="flex min-w-0 items-center gap-3.5">
              <div
                className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-[8px] transition-colors ${
                  tunActive
                    ? "bg-[var(--ds-indigo)] text-white shadow-xs"
                    : "bg-[var(--ds-indigo)]/15 text-[var(--ds-indigo)]"
                }`}
              >
                <ShieldCheck className="h-4 w-4" />
              </div>
              <div className="min-w-0">
                <div className="flex items-center gap-2 text-[13px] font-medium tracking-[-0.01em]">
                  <span>TUN 虚拟网卡增强</span>
                  {tunActive && snapshot.tun.status === "active" && (
                    <span className="mono rounded-md bg-[var(--ds-indigo)]/14 px-1.5 py-0.5 text-[10px] font-medium text-[var(--ds-indigo)]">
                      {snapshot.tun.interface_name} · {snapshot.tun.stack}
                    </span>
                  )}
                </div>
                <p className="mt-0.5 truncate text-[11.5px] text-[var(--ds-text-secondary)]">
                  {tunActive && snapshot.tun.status === "active"
                    ? "已接管全系统流量，含终端、Docker 与非代理感知应用"
                    : "按需接管终端、Docker 与非代理感知应用（需管理员授权）"}
                </p>
              </div>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={tunActive}
              aria-label="TUN 虚拟网卡增强"
              disabled={busy || !activeProfile}
              onClick={onToggleTun}
              className="hig-switch"
            >
              <span className="hig-switch-thumb" />
            </button>
          </div>
        </div>

        {/* Apple Inset Section Footnote */}
        <div className="mt-2 flex flex-wrap items-center justify-between gap-2 px-1.5">
          <p className="hig-footnote flex items-center gap-1.5">
            <Sparkles className="h-3 w-3 shrink-0 text-[var(--ds-accent)]/80" />
            <span>sing-box 自适配模式 · 自动避让端口冲突 · 四大核心 AI 稳定路由</span>
          </p>
          <button
            type="button"
            onClick={onOpenSettings}
            className="inline-flex items-center gap-0.5 text-[11px] font-medium text-[var(--ds-accent)] hover:underline"
          >
            高级设置 ⌘,
            <ChevronRight className="h-3 w-3" />
          </button>
        </div>
      </section>

      {/* Section 2: Apple Bento Network & 4-Core-AI Empirical Evaluation */}
      <section aria-labelledby="sec-ai-eval">
        <EvalControlBar
          variant="compact"
          title="网络与 AI 环境评估"
          titleId="sec-ai-eval"
          rightSlot={
            <button
              type="button"
              onClick={() => onGoDiagnostics("ai")}
              className="inline-flex items-center gap-0.5 pl-1 text-[11px] font-medium text-[var(--ds-accent)] hover:underline"
            >
              检测中心
              <ChevronRight className="h-3 w-3" />
            </button>
          }
        />

        <article className="hig-card overflow-hidden rounded-2xl">
          {/* Tier 1: Full-Width Network Exit Anchor Row */}
          <button
            type="button"
            onClick={() => onGoDiagnostics("exit")}
            className="hig-row-btn group flex w-full items-center justify-between gap-4 px-5 py-4 text-left"
          >
            <div className="flex min-w-0 items-center gap-3.5">
              <ScoreRing score={evalReport ? evalReport.network_score : null} size={46} strokeWidth={3.5} />
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <span className="text-[13.5px] font-semibold tracking-[-0.01em]">出口网络综合</span>
                  {evalReport?.network_label && (
                    <span
                      className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
                        evalReport.network_score >= 85
                          ? "bg-[var(--ds-green)]/14 text-[var(--ds-green)]"
                          : evalReport.network_score >= 70
                            ? "bg-[var(--ds-accent)]/14 text-[var(--ds-accent)]"
                            : evalReport.network_score >= 50
                              ? "bg-[var(--ds-amber)]/14 text-[var(--ds-amber)]"
                              : "bg-[var(--ds-red)]/14 text-[var(--ds-red)]"
                      }`}
                    >
                      {evalReport.network_label}
                    </span>
                  )}
                </div>
                <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11.5px] text-[var(--ds-text-secondary)]">
                  <span className="mono text-[var(--ds-text-primary)]/90">
                    {evalReport?.exit_geo
                      ? `${maskIp(evalReport.exit_geo.ip, hideIp)} · ${evalReport.exit_geo.country_code ?? "-"}`
                      : evaluating || autoEvalIntervalMins > 0
                        ? "正在实测双出口与 IP 纯净度..."
                        : "点击右上角「刷新」开始 5 层实证评估"}
                  </span>
                  {evalReport?.exit_geo?.org && (
                    <span className="truncate opacity-80">· {evalReport.exit_geo.org}</span>
                  )}
                </div>
              </div>
            </div>

            <div className="flex shrink-0 items-center gap-4">
              {evalReport && (
                <div className="hidden items-center gap-4 text-right sm:flex">
                  {evalReport.cloudflare_colo && (
                    <div>
                      <div className="text-[10px] text-[var(--ds-text-secondary)]">边缘</div>
                      <div className="mono text-[11.5px] font-medium">CF {evalReport.cloudflare_colo}</div>
                    </div>
                  )}
                  {evalReport.avg_latency_ms !== null && (
                    <div>
                      <div className="text-[10px] text-[var(--ds-text-secondary)]">延迟抖动</div>
                      <div className="mono text-[11.5px] font-medium">
                        {evalReport.avg_latency_ms}ms
                        {evalReport.jitter_ms !== null ? ` ±${evalReport.jitter_ms}` : ""}
                      </div>
                    </div>
                  )}
                  {evalReport.proxycheck_risk !== null && (
                    <div>
                      <div className="text-[10px] text-[var(--ds-text-secondary)]">商业风险</div>
                      <div
                        className={`mono text-[11.5px] font-semibold ${
                          evalReport.proxycheck_risk >= 66
                            ? "text-[var(--ds-red)]"
                            : evalReport.proxycheck_risk >= 33
                              ? "text-[var(--ds-amber)]"
                              : "text-[var(--ds-green)]"
                        }`}
                      >
                        {evalReport.proxycheck_risk}
                      </div>
                    </div>
                  )}
                </div>
              )}
              <ChevronRight className="h-4 w-4 text-[var(--ds-text-secondary)]/50 transition-transform group-hover:translate-x-0.5 group-hover:text-[var(--ds-text-secondary)]" />
            </div>
          </button>

          {/* Hairline separating Network Anchor from 2x2 Core AI Matrix */}
          <div className="h-px bg-[var(--ds-separator)]" />

          {/* Tier 2: 2x2 Core AI Stability Matrix (Zero Truncation) */}
          <div className="hig-ai-grid gap-px bg-[var(--ds-separator)]">
            {(
              [
                {
                  id: "claude",
                  title: "Claude",
                  vendor: "Anthropic",
                  score: evalReport ? evalReport.claude_score : null,
                  apiHost: "api.anthropic.com",
                  icon: <Bot className="h-3.5 w-3.5 text-[var(--ds-indigo)]" />,
                },
                {
                  id: "openai",
                  title: "GPT · Codex",
                  vendor: "OpenAI",
                  score: evalReport ? evalReport.gpt_score : null,
                  apiHost: "api.openai.com",
                  icon: <Sparkles className="h-3.5 w-3.5 text-[var(--ds-green)]" />,
                },
                {
                  id: "gemini",
                  title: "Gemini",
                  vendor: "Google AI",
                  score: evalReport ? evalReport.gemini_score : null,
                  apiHost: "generativelanguage.googleapis.com",
                  icon: <Sparkles className="h-3.5 w-3.5 text-[var(--ds-accent)]" />,
                },
                {
                  id: "antigravity",
                  title: "Antigravity",
                  vendor: "AGY Core",
                  score: evalReport ? evalReport.antigravity_score : null,
                  apiHost: "antigravity.google",
                  icon: <ShieldCheck className="h-3.5 w-3.5 text-[var(--ds-teal)]" />,
                },
              ] as const
            ).map((pillar) => {
              const svc = evalReport?.services.find((s) => s.id === pillar.id);
              const apiEp = svc?.endpoints.find((e) => e.host.includes(pillar.apiHost));
              const statusBadge = !svc
                ? null
                : !svc.region_supported
                  ? { text: "区域受限", cls: "bg-[var(--ds-red)]/14 text-[var(--ds-red)]" }
                  : svc.cf_challenged
                    ? { text: "WAF 挑战", cls: "bg-[var(--ds-amber)]/15 text-[var(--ds-amber)]" }
                    : { text: "已放行", cls: "bg-[var(--ds-green)]/12 text-[var(--ds-green)]" };

              return (
                <button
                  key={pillar.id}
                  type="button"
                  onClick={() => onGoDiagnostics("ai", pillar.id)}
                  className="hig-grid-cell group flex items-center gap-3.5 px-4 py-3.5 text-left"
                >
                  <ScoreRing score={pillar.score} size={40} strokeWidth={3.5} />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex min-w-0 items-center gap-1.5">
                        {pillar.icon}
                        <span className="truncate text-[13px] font-semibold tracking-[-0.01em]">
                          {pillar.title}
                        </span>
                      </div>
                      {statusBadge && (
                        <span
                          className={`shrink-0 rounded-full px-2 py-0.5 text-[10px] font-medium ${statusBadge.cls}`}
                        >
                          {statusBadge.text}
                        </span>
                      )}
                    </div>
                    <div className="mt-1 flex items-center gap-1.5 text-[11.5px] text-[var(--ds-text-secondary)]">
                      {svc ? (
                        <>
                          <span className="mono text-[var(--ds-text-primary)]/85">
                            {svc.exit_country_code ?? "-"}
                          </span>
                          <span>·</span>
                          <span className="truncate">{svc.ip_type}</span>
                          {apiEp?.reachable && apiEp.latency_ms !== null && (
                            <>
                              <span>·</span>
                              <span className="mono shrink-0">{apiEp.latency_ms} ms</span>
                            </>
                          )}
                        </>
                      ) : (
                        <span>
                          {evaluating || autoEvalIntervalMins > 0
                            ? `${pillar.vendor} · 正在实测端点...`
                            : `${pillar.vendor} · 核心稳定保障`}
                        </span>
                      )}
                    </div>
                  </div>
                  <ChevronRight className="h-3.5 w-3.5 shrink-0 text-[var(--ds-text-secondary)]/40 transition-all group-hover:translate-x-0.5 group-hover:text-[var(--ds-text-secondary)]" />
                </button>
              );
            })}
          </div>
        </article>

        <p className="hig-footnote mt-2 px-1.5">
          实测 WAF 挑战、商业 IP 风险、DNSBL 黑名单与延迟抖动；切换节点或分流模式时自动复测。
        </p>
      </section>

      {/* Section 3: Apple 3-Column Local Network, Tailscale & Stealth Posture */}
      {onGoLocalNetwork && (
        <section aria-labelledby="sec-local-net">
          <div className="mb-2 flex items-center justify-between px-1">
            <h2 id="sec-local-net" className="hig-section-header">
              本地网络与安全
            </h2>
            <button
              type="button"
              onClick={() => onGoLocalNetwork("local")}
              className="inline-flex items-center gap-0.5 text-[11px] font-medium text-[var(--ds-accent)] hover:underline"
            >
              本地工作台 ⌘6
              <ChevronRight className="h-3 w-3" />
            </button>
          </div>

          <div className="hig-card overflow-hidden rounded-2xl">
            <div className="hig-local-grid gap-px bg-[var(--ds-separator)]">
              {/* Cell 1: Primary Interface & Gateway */}
              <button
                type="button"
                onClick={() => onGoLocalNetwork("local")}
                className="hig-grid-cell group flex flex-col justify-between p-4 text-left"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="flex items-center gap-2 text-[11.5px] font-medium text-[var(--ds-text-secondary)]">
                    <span className="flex h-5 w-5 items-center justify-center rounded-[6px] bg-[var(--ds-accent)]/14 text-[var(--ds-accent)]">
                      <Wifi className="h-3 w-3" />
                    </span>
                    本地接口
                  </span>
                  <ChevronRight className="h-3.5 w-3.5 text-[var(--ds-text-secondary)]/40 transition-all group-hover:translate-x-0.5 group-hover:text-[var(--ds-text-secondary)]" />
                </div>
                <div className="mono mt-2.5 truncate text-[13px] font-semibold tracking-tight">
                  {localNetSummary?.primary_interface ?? "--"} · {localNetSummary?.gateway?.ip ?? "无网关"}
                </div>
                <div
                  className={`mt-1 truncate text-[11px] ${
                    localNetSummary?.mitm_check?.status === "error"
                      ? "text-[var(--ds-red)]"
                      : localNetSummary?.mitm_check?.status === "warning"
                        ? "text-[var(--ds-amber)]"
                        : "text-[var(--ds-text-secondary)]"
                  }`}
                >
                  {localNetSummary?.mitm_check?.status === "error"
                    ? "ARP 网关异常 · 立即核查"
                    : localNetSummary?.wifi?.ssid
                      ? `Wi-Fi · ${localNetSummary.wifi.ssid}`
                      : localNetSummary
                        ? "ARP 网关基线正常"
                        : "点击查看接口与路由"}
                </div>
              </button>

              {/* Cell 2: Tailscale Priority Integration */}
              <button
                type="button"
                onClick={() => onGoLocalNetwork("tailscale")}
                className="hig-grid-cell group flex flex-col justify-between p-4 text-left"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="flex items-center gap-2 text-[11.5px] font-medium text-[var(--ds-text-secondary)]">
                    <span className="flex h-5 w-5 items-center justify-center rounded-[6px] bg-[var(--ds-green)]/14 text-[var(--ds-green)]">
                      <Network className="h-3 w-3" />
                    </span>
                    Tailscale
                  </span>
                  <ChevronRight className="h-3.5 w-3.5 text-[var(--ds-text-secondary)]/40 transition-all group-hover:translate-x-0.5 group-hover:text-[var(--ds-text-secondary)]" />
                </div>
                <div className="mt-2.5 flex items-center gap-1.5 truncate text-[13px] font-semibold tracking-tight tabular-nums">
                  {tailscaleSummary?.installed && tailscaleSummary.running && (
                    <span className="h-2 w-2 shrink-0 rounded-full bg-[var(--ds-green)]" />
                  )}
                  <span className="truncate">
                    {tailscaleSummary?.installed
                      ? tailscaleSummary.running
                        ? `在线 · ${tailscaleSummary.online_peer_count} 节点`
                        : tailscaleSummary.backend_state
                      : "未安装"}
                  </span>
                </div>
                <div className="mt-1 truncate text-[11px] text-[var(--ds-text-secondary)]">
                  {tailscaleSummary?.active_exit_node_name
                    ? `Exit Node: ${tailscaleSummary.active_exit_node_name}`
                    : tailscaleSummary?.installed && tailscaleSummary.running
                      ? "与 sing-box 零冲突协同"
                      : "支持优先原生组网接入"}
                </div>
              </button>

              {/* Cell 3: Host Stealth & Exposed Ports */}
              <button
                type="button"
                onClick={() => onGoLocalNetwork("stealth")}
                className="hig-grid-cell group flex flex-col justify-between p-4 text-left"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="flex items-center gap-2 text-[11.5px] font-medium text-[var(--ds-text-secondary)]">
                    <span
                      className={`flex h-5 w-5 items-center justify-center rounded-[6px] ${
                        (stealthSummary?.score ?? 100) >= 80
                          ? "bg-[var(--ds-green)]/14 text-[var(--ds-green)]"
                          : "bg-[var(--ds-amber)]/15 text-[var(--ds-amber)]"
                      }`}
                    >
                      <Shield className="h-3 w-3" />
                    </span>
                    本机隐身
                  </span>
                  <ChevronRight className="h-3.5 w-3.5 text-[var(--ds-text-secondary)]/40 transition-all group-hover:translate-x-0.5 group-hover:text-[var(--ds-text-secondary)]" />
                </div>
                <div className="mt-2.5 flex items-baseline gap-1.5 truncate text-[13px] font-semibold tracking-tight tabular-nums">
                  <span
                    className={
                      !stealthSummary
                        ? ""
                        : stealthSummary.score >= 80
                          ? "text-[var(--ds-green)]"
                          : stealthSummary.score >= 55
                            ? "text-[var(--ds-amber)]"
                            : "text-[var(--ds-red)]"
                    }
                  >
                    {stealthSummary ? `${stealthSummary.score} 分` : "--"}
                  </span>
                  {stealthSummary && (
                    <span className="text-[11.5px] font-normal text-[var(--ds-text-secondary)]">
                      ·{" "}
                      {stealthSummary.exposed_lan_ports > 0
                        ? `${stealthSummary.exposed_lan_ports} 暴露端口`
                        : "无 LAN 暴露"}
                    </span>
                  )}
                </div>
                <div className="mt-1 truncate text-[11px] text-[var(--ds-text-secondary)]">
                  {stealthSummary
                    ? stealthSummary.firewall.global_enabled
                      ? stealthSummary.firewall.stealth_mode
                        ? "防火墙与隐身模式已开启"
                        : "防火墙已开 · 建议开启隐身"
                      : "防火墙未开启 · 点击加固"
                    : "审计防火墙与监听端口"}
                </div>
              </button>
            </div>
          </div>
        </section>
      )}
    </div>
  );
});
