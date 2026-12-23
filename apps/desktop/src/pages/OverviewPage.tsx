import { useProtection, GuardRow, GuardBadge } from "../components/Protection";
import { measuredExit } from "../serviceExit";
import { isWindows } from "../platform";
import { statusLabel, tr, useExperience, useLanguage } from "../interface";
import React from "react";
import {
  Download,
  FileInput,
  LoaderCircle,
  Play,
  Square,
  Globe,
  ShieldCheck,
  Sparkles,
  RotateCw,
  ChevronRight,
  Bot,
  Network,
  Shield,
  Wifi,
} from "lucide-react";
import type {
  LinkCheck,
  LocalNetworkSnapshot,
  ProfileMeta,
  RoutingMode,
  RuntimeSnapshot,
  StealthAuditReport,
  TailscaleStatusReport,
} from "../types";
import { networkErrorSummary, formatBytes, maskIp, maskNodeName } from "../api";
import { useActivityConnectionCount } from "../activityStore";
import { proxyChangeSummary, routingModes, serviceRouteSummary, runningSession, runtimeTitle, serviceStatus, tailscaleStateLabel, telemetrySession, tunWarning } from "../runtime";
import { summarizeLink, timingAdvice } from "../quality";
import { useMemoryBytes } from "../telemetryStore";
import { useEvalState } from "../evalStore";
import { useLinkComparison } from "../useLinkDisplay";
import { EvalControlBar } from "../components/EvalControlBar";
import type { AiServiceId } from "../components/AiServiceDetailView";
import { OverviewSignal } from "../components/OverviewSignal";
import { OverviewTraffic } from "../components/OverviewTraffic";
import { OverviewPath } from "../components/OverviewPath";

function AssessmentSummary({ responses, endpoints }: { responses: number; endpoints: number }) {
  const policy = useExperience();
  const { samples } = useEvalState();
  if (!policy.detailed) return tr("本次 {0}/{1} 个 AI 端点有响应。点击服务查看详情。", responses, endpoints);
  const hint = timingAdvice(policy, samples[0]);
  return tr("本次 {0}/{1} 个 AI 端点有响应（含需验证的请求）。{2}", responses, endpoints, tr(hint));
}

function LinkComparison({ check }: { check: LinkCheck }) {
  const messages = {
    reachable: tr("直连和代理端口均可访问 Apple 测试站点"),
    port_unavailable: tr("本机代理端口无响应，请检查内核"),
    proxy_failed: tr("Apple 测试站点直连正常，经代理端口访问失败"),
    direct_failed: tr("Apple 测试站点经代理端口可达，直连失败"),
    both_failed: tr("Apple 测试站点直连和代理测试均失败"),
  };
  const parsed = new Date(check.since);
  const since = Number.isNaN(parsed.getTime()) ? "" : " · " + tr("自 {0} 起", parsed.toLocaleTimeString());
  return (
    <span role="status"
      className={`min-w-0 flex-1 truncate text-[11px] ${check.status === "reachable" ? "text-[var(--ds-text-secondary)]" : "text-[var(--ds-amber)]"}`}
      title={messages[check.status] + since + "\n" +
        tr("对比直连和经代理端口访问 www.apple.com 的结果。实际出口取决于分流规则。")}>
      {messages[check.status]}
    </span>
  );
}

const LinkComparisonSlot = React.memo(function LinkComparisonSlot({
  snapshot,
  visible,
}: {
  snapshot: RuntimeSnapshot;
  visible: boolean;
}) {
  useLanguage();
  const check = useLinkComparison(snapshot, visible);
  return check ? <LinkComparison check={check} /> : null;
});

const badgeTone = {
  red: "bg-[var(--ds-red)]/14 text-[var(--ds-red)]",
  amber: "bg-[var(--ds-amber)]/15 text-[var(--ds-amber)]",
  green: "bg-[var(--ds-green)]/12 text-[var(--ds-green)]",
  neutral: "text-[var(--ds-text-secondary)]",
};

const OverviewMemoryTag: React.FC = React.memo(() => {
  useLanguage();
  const memoryBytes = useMemoryBytes();
  if (memoryBytes <= 0) return null;
  return <>{tr(" · 内存 ")}{formatBytes(memoryBytes)}</>;
});

const OverviewTrafficSlot: React.FC<{ visible: boolean }> = React.memo(({ visible }) => {
  const connCount = useActivityConnectionCount();
  return <OverviewTraffic visible={visible} connections={connCount} />;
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
      role="img"
      aria-label={score === null ? tr("暂无评分") : tr("{0} 分", score)}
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
  active: boolean;
  windowVisible: boolean;
  snapshot: RuntimeSnapshot;
  profiles: ProfileMeta[];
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
  onPortConflict: () => void;
  onDownloadKernel: () => void;
  onGoProfiles: () => void;
  onGoDoctor: () => void;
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
  active,
  windowVisible,
  snapshot,
  profiles,
  busy,
  downloadingKernel,
  hideIp,
  onStartProfile,
  onStopKernel,
  onRestartKernel,
  onToggleSystemProxy,
  onToggleTun,
  onModeChange,
  onPortConflict,
  onDownloadKernel,
  onGoProfiles,
  onGoDoctor,
  onGoDiagnostics,
  localNetSummary,
  tailscaleSummary,
  stealthSummary,
  onGoLocalNetwork,
}) => {
  const waitingForPort = snapshot.kernel.status === "waiting_for_port";
  const visible = active && windowVisible;
  useLanguage();
  const { detailed } = useExperience();
  const { report, previousReport, running: evaluating, lastError } = useEvalState();
  const evalReport = report ?? previousReport;
  const stale = !report && !!previousReport;
  const hero = React.useRef<HTMLElement>(null);
  const [inView, setInView] = React.useState(true);
  React.useEffect(() => {
    if (!visible || !hero.current) return;
    const observer = new IntersectionObserver(([entry]) => setInView(entry.isIntersecting));
    observer.observe(hero.current);
    return () => observer.disconnect();
  }, [visible]);
  const animate = visible && inView;
  const link = React.useMemo(() => summarizeLink(evalReport), [evalReport]);
  const { endpoints, responses, hasServiceTiming } = link;
  const profileId = snapshot.active_profile_id;
  const activeProfile = profiles.find((p) => p.id === profileId);
  const sysProxyActive = snapshot.system_proxy.status === "active";
  const proxyChange = snapshot.system_proxy.status === "conflict"
    ? proxyChangeSummary(snapshot.system_proxy.conflicts)
    : null;
  const tunActive = snapshot.tun.status === "active";
  const tunNeedsStop = tunActive || snapshot.tun.status === "residual_detected";
  const session = runningSession(snapshot);
  const error = snapshot.last_error;
  const networkSummary = error && networkErrorSummary(error);
  const guard = useProtection(visible, hideIp, session ?? undefined);
  const locked = guard.busy || guard.armed;
  // A background installation publishes the selected ID before the lists refresh.
  const showSetup = !!snapshot.updated_at && !snapshot.kernel_ready && !tunNeedsStop;
  const needsKernel = showSetup && !snapshot.active_kernel_id;
  const needsProfile = showSetup && !profileId;
  const cleanVersion =
    snapshot.kernel.status === "running"
      ? snapshot.kernel.kernel_version.replace(/^sing-box\s+/i, "").replace(/^v/i, "")
      : "";

  return (
    <div className="hig-bento-scope overview-content">
      {/* Hero Apple Status Card */}
      <article ref={hero} className="hig-card overview-hero rounded-2xl px-6">
        <div className={`flex items-center justify-between gap-4 ${needsKernel && needsProfile ? "overview-setup" : ""}`}>
          <OverviewSignal snapshot={snapshot} visible={visible} animate={animate} onGoDoctor={onGoDoctor}>
            <p className="mt-0.5 truncate text-[12px] text-[var(--ds-text-secondary)]" title={activeProfile?.name}>
              {snapshot.tun.status === "active" && session ? (
                <>TUN · 127.0.0.1:{snapshot.tun.mixed_port}<OverviewMemoryTag /></>
              ) : snapshot.kernel.status === "running" ? (
                <>
                  sing-box v{cleanVersion} · 127.0.0.1:{snapshot.kernel.mixed_port}
                  <OverviewMemoryTag />
                </>
              ) : activeProfile ? (
                tr("当前配置：{0}", activeProfile.name)
              ) : !snapshot.updated_at ? (
                tr("正在读取配置…")
              ) : needsProfile ? (
                tr("请先在「订阅服务」中导入配置或体验示例")
              ) : (
                tunActive ? tr("TUN 正在运行") : tr("已选择配置")
              )}
            </p>
          </OverviewSignal>

          <div className="overview-actions flex shrink-0 items-center gap-2.5">
            {needsKernel && (
              <button
                type="button"
                disabled={downloadingKernel}
                aria-busy={downloadingKernel}
                onClick={onDownloadKernel}
                className="hig-bezel inline-flex h-7 items-center gap-1.5 whitespace-nowrap rounded-lg px-2.5 text-xs font-medium disabled:opacity-70"
              >
                {downloadingKernel
                  ? <LoaderCircle aria-hidden="true" className="h-3.5 w-3.5 motion-safe:animate-spin" />
                  : <Download aria-hidden="true" className="h-3.5 w-3.5 text-[var(--ds-accent)]" />}
                {downloadingKernel ? tr("正在下载…") : tr("下载官方内核")}
              </button>
            )}
            {needsProfile && (
              <button
                type="button"
                onClick={onGoProfiles}
                className="hig-bezel inline-flex h-7 items-center gap-1.5 whitespace-nowrap rounded-lg px-2.5 text-xs font-medium"
              >
                <FileInput aria-hidden="true" className="h-3.5 w-3.5 text-[var(--ds-accent)]" />
                {tr("导入配置")}
              </button>
            )}
            {waitingForPort ? (
              <span role="status" className="flex items-center gap-2 text-[13px] text-[var(--ds-text-secondary)]">
                <LoaderCircle aria-hidden className="size-4 motion-safe:animate-spin" />
                {tr("正在恢复连接…")}
              </span>
            ) : tunNeedsStop ? (
              <button type="button" disabled={busy || locked} onClick={onToggleTun}
                className="flex items-center gap-2 rounded-full bg-[var(--ds-red)]/15 px-5 py-2 text-[13px] font-medium text-[var(--ds-red)] transition hover:bg-[var(--ds-red)]/25 disabled:opacity-50">
                <Square className="h-3.5 w-3.5 fill-current" />
                {tr("关闭 TUN")}
              </button>
            ) : snapshot.kernel_ready ? (
              <>
                {!snapshot.traffic_routed && (
                  <button
                    disabled={busy}
                    onClick={onToggleSystemProxy}
                    className="flex items-center gap-1.5 rounded-full bg-[var(--ds-accent)] px-4 py-2 text-[13px] font-medium text-[var(--ds-on-accent)] transition hover:opacity-90 disabled:opacity-50"
                  >
                    <Globe className="h-3.5 w-3.5" />
                    {tr("接管系统代理")}
                  </button>
                )}
                <button
                  disabled={busy}
                  onClick={onRestartKernel}
                  aria-label={tr("重启内核")}
                  title={tr("重新编译配置并重启 sing-box 内核")}
                  className="flex items-center gap-1.5 rounded-full border hig-hairline bg-[var(--ds-surface)] px-4 py-2 text-[13px] font-medium text-[var(--ds-text-primary)] transition hover:border-[var(--ds-accent)] disabled:opacity-50"
                >
                  <RotateCw className={`h-3.5 w-3.5 ${busy ? "animate-spin" : ""}`} />
                  <span className="restart-label">{tr("重启内核")}</span>
                </button>
                <button
                  disabled={busy}
                  onClick={onStopKernel}
                  className="flex items-center gap-2 rounded-full bg-[var(--ds-red)]/15 px-5 py-2 text-[13px] font-medium text-[var(--ds-red)] transition hover:bg-[var(--ds-red)]/25 disabled:opacity-50"
                >
                  <Square className="h-3.5 w-3.5 fill-current" />
                  {tr("停止")}
                </button>
              </>
            ) : (
              <button
                disabled={busy || !profileId || !snapshot.active_kernel_id}
                onClick={() => profileId && onStartProfile(profileId)}
                className="flex items-center gap-2 rounded-full bg-[var(--ds-accent)] px-5 py-2 text-[13px] font-medium text-[var(--ds-on-accent)] transition hover:opacity-90 disabled:opacity-40"
              >
                <Play className="h-3.5 w-3.5 fill-current" />
                {tr("启动代理")}
              </button>
            )}
          </div>
        </div>

        {guard.armed && guard.tone !== "green" && <div role="status" className="mt-2 flex items-center gap-2 rounded-lg bg-black/5 px-3 py-1.5 text-xs dark:bg-white/5" style={{color: guard.color}}>
          <guard.Icon className="size-4" />{guard.summary}
        </div>}
        {!!snapshot.service_route_count && (
          <p className="px-1 text-[11px] text-[var(--ds-text-secondary)]" role="status">
            {serviceRouteSummary(snapshot)}
          </p>
        )}
        {/* Apple Segmented Mode Control */}
        <div className="overview-modes flex items-center justify-between gap-4 border-t hig-hairline">
          <div className="inline-flex rounded-lg bg-black/6 p-0.5 text-[12px] dark:bg-white/8">
            {routingModes.map(([m, label, hint]) => (
              <button
                key={m}
                title={m === "direct" && snapshot.service_route_count ? tr("直连期间阻止 {0} 项服务", snapshot.service_route_count) : tr(hint)}
                aria-pressed={snapshot.routing_mode === m}
                disabled={busy || locked || (tunNeedsStop && !session)}
                onClick={() => onModeChange(m)}
                className={`rounded-md px-3.5 py-1 font-medium transition ${
                  snapshot.routing_mode === m
                    ? "bg-[var(--ds-surface)] text-[var(--ds-text-primary)] shadow-xs"
                    : "text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
                }`}
              >
                {tr(label)}
              </button>
            ))}
          </div>

          <OverviewTrafficSlot visible={animate && snapshot.tun_issue !== "identity"} key={snapshot.telemetry_id ?? telemetrySession(snapshot)} />
        </div>
      </article>

      {([
        ["kernel", snapshot.isolated_nodes, tr("内核已隔离 {0} 个节点", snapshot.isolated_nodes?.length), tr("重启内核可重新验证。")],
        ["tun", snapshot.tun_isolated_nodes, tr("TUN 已隔离 {0} 个节点", snapshot.tun_isolated_nodes?.length), tr("重新开启 TUN 可重新验证。")],
      ] as const).map(([id, issues, title, retry]) => issues && issues.length > 0 && (
        <details key={id} className="rounded-xl border border-[var(--ds-amber)]/40 bg-[var(--ds-amber)]/10 px-4 py-3 text-[13px]">
          <summary className="cursor-pointer font-medium">{title}</summary>
          <ul className="mt-2 max-h-36 space-y-1 overflow-auto">
            {issues.map((issue, idx) => (
              <li key={`${idx}:${issue}`}>{maskNodeName(issue.replace(/ · (.+)$/, (_, reason) => " · " + statusLabel(reason)), hideIp)}</li>
            ))}
          </ul>
          <p className="mt-2 text-[12px] text-[var(--ds-text-secondary)]">{retry}</p>
        </details>
      ))}

      {/* Operation errors */}
      {error && (
        <div role="alert" className="rounded-xl border border-[var(--ds-amber)]/40 bg-[var(--ds-amber)]/10 p-4 text-[13px]">
          <div className="flex items-center justify-between">
            <span className="font-medium">
              {networkSummary ?? statusLabel(error.message)}
              {!networkSummary && error.rolled_back && tr("（已自动回滚至上一可用版）")}
            </span>
            {error.port_conflict?.profile_id ? (
              <button className="hig-bezel ml-3 shrink-0 rounded-lg px-3 py-1.5 text-xs" onClick={onPortConflict}>
                {tr("处理冲突")}
              </button>
            ) : !error.rolled_back && (networkSummary || error.stage.startsWith("tun_")) && (
              <button onClick={onGoDoctor} className="hig-bezel ml-3 shrink-0 rounded-lg px-3 py-1.5 text-xs">
                {tr("打开网络医生")}
              </button>
            )}
          </div>
          {(error.detail || networkSummary) && (
            <details className="mt-2 text-xs">
              <summary className="cursor-pointer">{tr("技术详情")}</summary>
              <pre className="mono mt-1 max-h-28 overflow-auto rounded-lg bg-black/10 p-2.5 text-[11px] dark:bg-black/30">
                {[`[${error.stage}] ${error.message}`, error.detail].filter(Boolean).join("\n")}
              </pre>
            </details>
          )}
        </div>
      )}

      {session && !snapshot.tun_issue && (
        <OverviewPath protection={!isWindows && <GuardBadge guard={guard} />} snapshot={snapshot} session={session} active={active} visible={visible} hideIp={hideIp} />
      )}

      {/* Section 1: Apple System Settings Grouped Takeover Controls */}
      <section aria-labelledby="sec-takeover">
        <div className="mb-2 flex items-center justify-between gap-2 px-1">
          <h2 id="sec-takeover" className="hig-section-header shrink-0">
            {tr("流量接管")}
          </h2>
          <LinkComparisonSlot snapshot={snapshot} visible={visible} />
          {snapshot.tun_issue ? (
            <span role="status" className="text-[11px] font-medium text-[var(--ds-amber)]">{runtimeTitle(snapshot)}</span>
          ) : (sysProxyActive || tunActive) && (
            <span className="inline-flex shrink-0 items-center gap-1.5 text-[11px] font-medium text-[var(--ds-green)]">
              <span className="h-1.5 w-1.5 rounded-full bg-[var(--ds-green)]" />
              {sysProxyActive && tunActive
                ? tr("系统代理 + TUN 双重接管中")
                : tunActive
                  ? tr("TUN 虚拟网卡接管中")
                  : tr("macOS 系统代理接管中")}
            </span>
          )}
        </div>

        <div className="hig-card overflow-hidden rounded-2xl">
          {/* Row 1: macOS System Proxy */}
          <div className="flex items-center justify-between gap-4 overview-row px-4 transition-colors hover:bg-[var(--ds-row-hover)]">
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
                <div className="flex flex-wrap items-center gap-2 text-[13px] font-medium tracking-[-0.01em]">
                  <span>{tr("接管 macOS 系统代理")}</span>
                  {proxyChange ? (
                    <span className="inline-flex items-center gap-1.5 text-[11px] font-normal text-[var(--ds-text-secondary)]">
                      <span aria-hidden="true" className="size-1.5 rounded-full bg-[var(--ds-amber)]" />
                      {tr("未接管")}
                    </span>
                  ) : !session && !sysProxyActive && (
                    <span className="rounded-md bg-black/5 px-1.5 py-0.5 text-[10px] font-normal text-[var(--ds-text-secondary)] dark:bg-white/8">
                      {tunActive ? tr("TUN 端口未就绪") : tr("待内核启动")}
                    </span>
                  )}
                </div>
                <p id="proxy-status" role="status" className="mt-0.5 wrap-anywhere text-[11.5px] text-[var(--ds-text-secondary)]">
                  {proxyChange ?? (snapshot.system_proxy.status === "active"
                    ? tr("已接管 {0}", snapshot.system_proxy.services.join("、")) +
                      (snapshot.routing_mode === "global" && !tunActive
                        ? tr(" · 全局代理仅覆盖使用系统代理或代理端口的连接") : "")
                    : snapshot.tun.status === "active" ? (session && snapshot.tun.mixed_port
                      ? tr("系统代理将使用 TUN 的本机代理端口 {0}。", snapshot.tun.mixed_port)
                      : tr("请关闭并重新开启 TUN，再接管系统代理。"))
                    : tr("让使用系统代理的应用通过 NodalRoute 连接网络。"))}
                </p>
              </div>
            </div>
            {proxyChange ? (
              <button
                type="button"
                aria-haspopup="dialog"
                aria-describedby="proxy-status"
                disabled={busy}
                onClick={onToggleSystemProxy}
                className="hig-bezel h-7 shrink-0 rounded-lg px-3 text-xs font-medium disabled:opacity-50"
              >
                {tr("代理选项…")}
              </button>
            ) : (
              <button
                type="button"
                role="switch"
                aria-checked={sysProxyActive}
                aria-label={tr("接管 macOS 系统代理")}
                aria-describedby="proxy-status"
                disabled={busy || (!session && !sysProxyActive)}
                onClick={onToggleSystemProxy}
                className="hig-switch"
              >
                <span className="hig-switch-thumb" />
              </button>
            )}
          </div>

          {!isWindows && <>
          <div className="ml-[58px] h-px bg-[var(--ds-separator)]" />

          {/* Row 2: TUN Virtual Interface */}
          <div className="flex items-center justify-between gap-4 overview-row px-4 transition-colors hover:bg-[var(--ds-row-hover)]">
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
                  <span>{tr("TUN 虚拟网卡增强")}</span>
                  {tunActive && snapshot.tun.status === "active" && (
                    <span className="mono rounded-md bg-[var(--ds-indigo)]/14 px-1.5 py-0.5 text-[10px] font-medium text-[var(--ds-indigo)]">
                      {snapshot.tun.interface_name} · {snapshot.tun.stack}
                    </span>
                  )}
                  {tunActive && !snapshot.tun_issue && snapshot.tun_dns_ready != null && (
                    <span className="text-[11px] font-normal" style={{color:snapshot.tun_dns_ready ? "var(--ds-green)" : "var(--ds-amber)"}}>
                      {snapshot.tun_dns_ready ? tr("默认 DNS 指向 TUN") : tr("默认 DNS 未指向 TUN")}
                    </span>
                  )}
                </div>
                <p className="mt-0.5 truncate text-[11.5px] text-[var(--ds-text-secondary)]">
                  {snapshot.tun_issue ? tunWarning(snapshot) : snapshot.tun.status === "residual_detected" ? tr("TUN 状态无法确认，请先关闭 TUN。")
                    : tunActive && snapshot.tun_dns_ready === false ? tr("系统解析可能绕过 TUN，请检查 DNS 配置或重启 TUN。")
                    : tunActive ? tr("按路由接管流量，包含未使用系统代理的应用。排除网段除外。")
                    : tr("按需接管终端、Docker 与非代理感知应用（需管理员授权）")}
                </p>
              </div>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={tunNeedsStop}
              aria-label={tr("TUN 虚拟网卡增强")}
              disabled={busy || locked || (!activeProfile && !tunNeedsStop)}
              onClick={onToggleTun}
              className="hig-switch"
            >
              <span className="hig-switch-thumb" />
            </button>
          </div>
          <GuardRow guard={guard} busy={busy} eligible={tunActive && !!snapshot.tun_proxy_ready && !snapshot.tun_issue && snapshot.routing_mode === "global"} />
          </>}
        </div>
      </section>

      {/* Section 2: Apple Bento Network & 4-Core-AI Empirical Evaluation */}
      <section aria-labelledby="sec-ai-eval">
        <EvalControlBar
          variant="compact"
          title={tr("网络与 AI 环境评估")}
          titleId="sec-ai-eval"
          rightSlot={
            <button
              type="button"
              onClick={() => onGoDiagnostics("ai")}
              className="inline-flex items-center gap-0.5 pl-1 text-[11px] font-medium text-[var(--ds-accent)] hover:underline"
            >
              {tr("网络检测")}
              <ChevronRight className="h-3 w-3" />
            </button>
          }
        />

        <article className="hig-card overflow-hidden rounded-2xl">
          {/* Tier 1: Full-Width Network Exit Anchor Row */}
          <button
            type="button"
            onClick={() => onGoDiagnostics("exit")}
            className="hig-row-btn group flex w-full items-center justify-between gap-4 overview-row px-5 text-left"
          >
            <div className="flex min-w-0 items-center gap-3.5">
              <ScoreRing score={evalReport ? evalReport.network_score : null} size={46} strokeWidth={3.5} />
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <span className="text-[13.5px] font-semibold tracking-[-0.01em]">{tr("出口网络综合")}</span>
                  {evalReport && (
                    <span className="shrink-0 rounded-full bg-black/5 px-2 py-0.5 text-[10.5px] font-medium text-[var(--ds-text-secondary)] dark:bg-white/8"
                      title={tr("本次探测是否显式连接本地代理端口。最终出口取决于实际分流规则。")}>
                      {evalReport.via_proxy ? tr("经代理端口") : tr("系统网络")}
                    </span>
                  )}
                </div>
                <div className="mt-0.5 flex items-center gap-2 text-[11.5px] text-[var(--ds-text-secondary)]">
                  <span className="mono truncate text-[var(--ds-text-primary)]/90">
                    {evalReport?.exit_geo
                      ? `${maskIp(evalReport.exit_geo.ip, hideIp)} · ${evalReport.exit_geo.country_code ?? "-"}`
                      : evalReport ? tr("未获取到出口地址") : evaluating ? tr("正在检测出口…") : tr("点击刷新开始检测")}
                  </span>
                  {evalReport?.exit_geo?.org && (
                    <span className="max-w-[45%] truncate opacity-80">· {evalReport.exit_geo.org}</span>
                  )}
                </div>
              </div>
            </div>

            <div className="flex shrink-0 items-center gap-4">
              {evalReport && (
                <div className="hidden items-center gap-4 text-right @min-[560px]:flex">
                  {detailed && evalReport.cloudflare_colo && (
                    <div>
                      <div className="text-[10px] text-[var(--ds-text-secondary)]">{tr("边缘")}</div>
                      <div className="mono text-[11.5px] font-medium">CF {evalReport.cloudflare_colo}</div>
                    </div>
                  )}
                  {detailed && evalReport.avg_latency_ms != null && (
                    <div title={hasServiceTiming ? tr("有响应的 AI 探测端点平均耗时，包含连接建立时间") : tr("没有可用的 AI 端点耗时，显示 Cloudflare 探测耗时")}>
                      <div className="text-[10px] text-[var(--ds-text-secondary)]">{hasServiceTiming ? tr("平均响应") : tr("边缘响应")}</div>
                      <div className="mono text-[11.5px] font-medium">{evalReport.avg_latency_ms} ms</div>
                    </div>
                  )}
                  {detailed && evalReport.jitter_ms != null && (
                    <div title={tr("预热后两次 Cloudflare 请求的耗时差，越小越稳定")}>
                      <div className="text-[10px] text-[var(--ds-text-secondary)]">{tr("边缘波动")}</div>
                      <div className="mono text-[11.5px] font-medium">{evalReport.jitter_ms} ms</div>
                    </div>
                  )}
                  {evalReport.proxycheck_risk != null && (
                    <div>
                      <div className="text-[10px] text-[var(--ds-text-secondary)]">{tr("IP 风险")}</div>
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
              const apiEp = svc?.endpoints.find((e) => e.host === pillar.apiHost);
              const statusBadge = svc && serviceStatus(svc);
              return (
                <button
                  key={pillar.id}
                  type="button"
                  onClick={() => onGoDiagnostics("ai", pillar.id)}
                  className="hig-grid-cell group flex items-center gap-3.5 overview-row px-4 text-left"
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
                          className={`shrink-0 rounded-full px-2 py-0.5 text-[10px] font-medium ${badgeTone[statusBadge.tone]}`}
                        >
                          {statusBadge.text}
                        </span>
                      )}
                    </div>
                    <div className="mt-1 flex items-center gap-1.5 text-[11.5px] text-[var(--ds-text-secondary)]">
                      {svc ? (
                        <>
                          <span className="mono text-[var(--ds-text-primary)]/85">
                            {measuredExit(svc) ? svc.exit_country_code ?? "—" : tr("出口未确认")}
                          </span>
                          {measuredExit(svc) && <span className="truncate">· {svc.exit_trace?.host}</span>}
                          {detailed && apiEp?.reachable && apiEp.latency_ms !== null && (
                            <>
                              <span>·</span>
                              <span className="mono shrink-0">{apiEp.latency_ms} ms</span>
                            </>
                          )}
                        </>
                      ) : (
                        <span>
                          {evaluating
                            ? tr("{0} · 正在实测端点...", pillar.vendor)
                            : tr("{0} · 待检测", pillar.vendor)}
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
          {lastError && !evaluating
            ? evalReport ? tr("刷新失败，仍显示上次检测结果。请稍后重试。") : tr("检测失败，请检查网络后刷新。")
            : endpoints
              ? stale
                ? tr("当前显示上次检测结果，新评估完成后将自动更新。")
                : <AssessmentSummary responses={responses} endpoints={endpoints} />
              : tr("点击服务查看响应时间、地区支持和访问限制。")}
        </p>
      </section>

      {/* Section 3: Apple 3-Column Local Network, Tailscale & Stealth Posture */}
      {onGoLocalNetwork && (
        <section aria-labelledby="sec-local-net">
          <div className="mb-2 flex items-center justify-between px-1">
            <h2 id="sec-local-net" className="hig-section-header">
              {tr("本地网络与安全")}
            </h2>
            <button
              type="button"
              onClick={() => onGoLocalNetwork("local")}
              className="inline-flex items-center gap-0.5 text-[11px] font-medium text-[var(--ds-accent)] hover:underline"
            >
              {tr("本地工作台 ⌘6")}
              <ChevronRight className="h-3 w-3" />
            </button>
          </div>

          <div className="hig-card overflow-hidden rounded-2xl">
            <div className="hig-local-grid gap-px bg-[var(--ds-separator)]">
              {/* Cell 1: Primary Interface & Gateway */}
              <button
                type="button"
                onClick={() => onGoLocalNetwork("local")}
                className="hig-grid-cell group flex flex-col justify-between overview-row px-4 text-left"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="flex items-center gap-2 text-[11.5px] font-medium text-[var(--ds-text-secondary)]">
                    <span className="flex h-5 w-5 items-center justify-center rounded-[6px] bg-[var(--ds-accent)]/14 text-[var(--ds-accent)]">
                      <Wifi className="h-3 w-3" />
                    </span>
                    {tr("本地接口")}
                  </span>
                  <ChevronRight className="h-3.5 w-3.5 text-[var(--ds-text-secondary)]/40 transition-all group-hover:translate-x-0.5 group-hover:text-[var(--ds-text-secondary)]" />
                </div>
                <div className="mono mt-2.5 truncate text-[13px] font-semibold tracking-tight">
                  {localNetSummary?.primary_interface ?? "--"} · {localNetSummary?.gateway?.ip ? maskIp(localNetSummary.gateway.ip, hideIp) : localNetSummary ? tr("无网关") : tr("待检测")}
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
                    ? tr("ARP 网关异常 · 立即核查")
                    : localNetSummary?.wifi?.ssid
                      ? `Wi-Fi · ${localNetSummary.wifi.ssid}`
                      : localNetSummary
                        ? tr("ARP 网关基线正常")
                        : tr("点击查看接口与路由")}
                </div>
              </button>

              {/* Cell 2: Tailscale Priority Integration */}
              <button
                type="button"
                onClick={() => onGoLocalNetwork("tailscale")}
                className="hig-grid-cell group flex flex-col justify-between overview-row px-4 text-left"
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
                        ? tr("在线 · {0} 节点", tailscaleSummary.online_peer_count)
                        : tailscaleStateLabel(tailscaleSummary)
                      : tailscaleSummary ? tr("未安装") : tr("待检测")}
                  </span>
                </div>
                <div className="mt-1 truncate text-[11px] text-[var(--ds-text-secondary)]">
                  {tailscaleSummary?.conflict_warnings.length
                    ? tr("{0} 条网络提示 · 查看详情", tailscaleSummary.conflict_warnings.length)
                    : tailscaleSummary?.active_exit_node_name
                      ? tr("出口节点 · {0}", tailscaleSummary.active_exit_node_name)
                      : tr("查看组网与路由")}
                </div>
              </button>

              {/* Cell 3: Host Stealth & Exposed Ports */}
              <button
                type="button"
                onClick={() => onGoLocalNetwork("stealth")}
                className="hig-grid-cell group flex flex-col justify-between overview-row px-4 text-left"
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
                    {tr("本机隐身")}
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
                    {stealthSummary ? tr("{0} 分", stealthSummary.score) : "--"}
                  </span>
                  {stealthSummary && (
                    <span className="text-[11.5px] font-normal text-[var(--ds-text-secondary)]">
                      ·{" "}
                      {stealthSummary.exposed_lan_ports > 0
                        ? tr("{0} 暴露端口", stealthSummary.exposed_lan_ports)
                        : tr("无 LAN 暴露")}
                    </span>
                  )}
                </div>
                <div className="mt-1 truncate text-[11px] text-[var(--ds-text-secondary)]">
                  {stealthSummary
                    ? stealthSummary.firewall.global_enabled
                      ? stealthSummary.firewall.stealth_mode
                        ? tr("防火墙与隐身模式已开启")
                        : tr("防火墙已开 · 建议开启隐身")
                      : tr("防火墙未开启 · 点击加固")
                    : tr("审计防火墙与监听端口")}
                </div>
              </button>
            </div>
          </div>
        </section>
      )}
    </div>
  );
});
