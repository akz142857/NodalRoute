import { tr, useLanguage } from "../interface";
import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  CloudDownload,
  FileCode2,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Sparkles,
  Trash2,
} from "lucide-react";
import { api, formatError, formatRelativeTime, maskIp, maskNodeName } from "../api";
import {
  guardMessage,
  setGlobalAiGuard,
  setGlobalScoringMode,
  useEvalState,
} from "../evalStore";
import { AppleSheet } from "./AppleSheet";
import type {
  EvalHistorySnapshot,
  ScoringPolicyDocument,
  ScoringProfileMode,
} from "../types";

interface Props {
  hideIp: boolean;
  onNotify: (msg: string) => void;
}

const MODE_OPTIONS: {
  id: ScoringProfileMode;
  label: string;
  desc: string;
}[] = [
  {
    id: "balanced",
    get label() { return tr("均衡标准"); },
    get desc() { return tr("兼顾住宅 IP 纯净度、WAF 门禁与跨境链路延迟"); },
  },
  {
    id: "ai_risk_first",
    get label() { return tr("AI 风控优先"); },
    get desc() { return tr("强化 IP 纯净度、机房识别与 Cloudflare WAF 扣分，弱化延迟权重（保号推荐）"); },
  },
  {
    id: "low_latency_dev",
    get label() { return tr("低延迟开发"); },
    get desc() { return tr("强化 RTT 延迟、抖动与端点连通性权重，适度放宽机房 IP 惩罚（API/IDE 提速）"); },
  },
];

function adviceLabel(reason?: string) {
  switch (reason) {
    case "off": return tr("守护已关闭");
    case "unverified": return tr("未能核实专属路径。请在规则分流模式下检测，或手动选择节点。");
    case "stable": return tr("当前没有满足切换条件的传输异常");
    case "offline": return tr("对照服务不可用，请先检查本地网络");
    case "observe": return tr("等待下一轮检测确认");
    case "insufficient": return tr("近 30 分钟没有满足条件的候选节点");
    case "suggest": return tr("建议手动切换");
    case "cooldown": return tr("冷却中，每次至少间隔 3 分钟，每小时最多切换两次");
    case "verify": return tr("正在验证目标与对照");
    case "skipped": return tr("复核未确认故障，保留当前节点");
    default: return tr("待评估专属路径");
  }
}

function serviceLabel(service: string) {
  return service === "openai" ? "GPT" : service.charAt(0).toUpperCase() + service.slice(1);
}

function phaseLabel(phase: string) {
  switch (phase) {
    case "forbidden": return tr("授权限制");
    case "auth": return `401 · ${tr("授权限制")}`;
    case "rate": return tr("请求限流");
    case "challenge": return tr("验证挑战");
    case "provider": return tr("服务异常");
    case "dns": return tr("DNS 异常");
    case "tls": return tr("TLS 异常");
    case "connect": return tr("连接异常");
    case "http": return tr("HTTP 响应");
    default: return tr("无有效样本");
  }
}

function scoreTone(score: number): string {
  if (score >= 85) return "text-[var(--ds-green)]";
  if (score >= 70) return "text-[var(--ds-accent)]";
  if (score >= 50) return "text-[var(--ds-amber)]";
  return "text-[var(--ds-red)]";
}

function sourceLabel(src: string): string {
  if (src === "remote_updated") return tr("远程热更新");
  if (src === "local_custom") return tr("本地自定义");
  return tr("内置默认");
}

const TrendChart: React.FC<{
  points: EvalHistorySnapshot["points"];
  threshold: number;
  hideIp: boolean;
}> = React.memo(({ points: recent, threshold, hideIp }) => {
  useLanguage();
  if (recent.length === 0) {
    return (
      <div className="py-6 text-center text-[11.5px] text-[var(--ds-text-secondary)]">
        {tr("持续运行自动评估后，将在此绘制过去 24 小时的网络与四大核心 AI 评分趋势曲线。")}
      </div>
    );
  }

  const W = 560;
  const H = 112;
  const padX = 12;
  const padY = 12;
  const plotW = W - padX * 2;
  const plotH = H - padY * 2;

  const times = recent.map(p => Date.parse(p.timestamp));
  const start = times[0];
  const span = times[times.length - 1] - start;
  const toX = (idx: number) => padX + plotW * (span > 0 ? (times[idx] - start) / span : 0.5);
  const toY = (score: number) => padY + ((100 - Math.max(0, Math.min(100, score))) / 100) * plotH;

  // Match the integer mean used by compute_node_eval_stats in the orchestrator.
  const aiSeries = recent.map((p) =>
    Math.floor((p.claude_score + p.gpt_score + p.gemini_score + p.antigravity_score) / 4),
  );
  const netSeries = recent.map((p) => p.network_score);

  const buildPath = (vals: number[]) =>
    vals.map((v, i) => `${i === 0 ? "M" : "L"}${toX(i).toFixed(1)},${toY(v).toFixed(1)}`).join(" ");

  const threshY = toY(threshold);
const evalClockFmt = new Intl.DateTimeFormat([], { hour: "2-digit", minute: "2-digit", hour12: false });
  const labels = times.map(time => evalClockFmt.format(time));
  const sampleTitle = (i: number) => {
    const sample = recent[i];
    const node = sample.active_ai_node;
    return [
      labels[i], tr("AI 均值 {0}", aiSeries[i]), tr("网络 {0}", sample.network_score),
      node && maskNodeName(node, hideIp),
      sample.cf_challenged && tr("WAF 挑战"),
    ].filter(Boolean).join(" · ");
  };

  return (
    <div className="space-y-2">
      <svg
        viewBox={`0 0 ${W} ${H}`}
        className="h-[116px] w-full overflow-visible"
        role="img"
        aria-label={tr("24 小时网络与核心 AI 评分趋势图")}
      >
        {/* Subtle horizontal reference gridlines */}
        {[100, 75, 50, 25].map((tick) => {
          const y = toY(tick);
          return (
            <g key={tick}>
              <line
                x1={padX}
                x2={W - padX}
                y1={y}
                y2={y}
                stroke="currentColor"
                strokeOpacity={0.08}
                strokeWidth={1}
              />
              <text
                x={W - padX}
                y={y - 2}
                textAnchor="end"
                className="fill-[var(--ds-text-secondary)] text-[9px] opacity-60"
              >
                {tick}
              </text>
            </g>
          );
        })}

        {/* Smart Guard threshold guide */}
        <line
          x1={padX}
          x2={W - padX}
          y1={threshY}
          y2={threshY}
          stroke="var(--ds-amber)"
          strokeOpacity={0.55}
          strokeDasharray="4 4"
          strokeWidth={1}
        />

        {/* Network score curve */}
        {recent.length > 1 && (
          <path
            d={buildPath(netSeries)}
            fill="none"
            stroke="var(--ds-accent)"
            strokeWidth={1.75}
            strokeLinecap="round"
            strokeLinejoin="round"
            opacity={0.75}
          />
        )}

        {/* Core AI average curve */}
        {recent.length > 1 && (
          <path
            d={buildPath(aiSeries)}
            fill="none"
            stroke="var(--ds-green)"
            strokeWidth={2.25}
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        )}

        {/* Data dots (highlight WAF-challenged samples in amber/red) */}
        {recent.map((p, i) => (
          <circle
            key={`${p.timestamp}-${i}`}
            cx={toX(i)}
            cy={toY(aiSeries[i])}
            r={recent.length <= 20 ? 3 : recent.length <= 100 ? 2 : 1}
            fill={p.cf_challenged ? "var(--ds-amber)" : "var(--ds-green)"}
          >
            <title>{sampleTitle(i)}</title>
          </circle>
        ))}
      </svg>

      <div className="flex flex-wrap items-center justify-between gap-2 text-[10.5px] text-[var(--ds-text-secondary)]">
        <div className="flex flex-wrap items-center gap-3">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-[var(--ds-green)]" />
            {tr("四大核心 AI 均值")}
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-[var(--ds-accent)]" />
            {tr("出口网络综合")}
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-0.5 w-3 border-t border-dashed border-[var(--ds-amber)]" />
            {tr("单项守护阈值 (")}{threshold})
          </span>
        </div>
        <div className="mono tabular-nums">
          {labels[0]}{recent.length > 1 && ` – ${labels[labels.length - 1]}`} · {recent.length}{tr(" 次采样")}
        </div>
      </div>
    </div>
  );
});

export const EvalEngineV3Panel: React.FC<Props> = React.memo(({ hideIp, onNotify }) => {
  useLanguage();
  const {
    engineVersion,
    profileMode,
    policySource,
    guard,
    consecutiveBreaches,
    lastGuardEvent,
    guardAdvice,
    running,
    report,
  } = useEvalState();

  const [history, setHistory] = useState<EvalHistorySnapshot>({
    points: [],
    node_stats: [],
    guard_events: [],
  });
  const [policySheetOpen, setPolicySheetOpen] = useState(false);
  const [policyDoc, setPolicyDoc] = useState<ScoringPolicyDocument | null>(null);
  const [policyJsonDraft, setPolicyJsonDraft] = useState("");
  const [remoteUrl, setRemoteUrl] = useState("");
  const [remoteUseProxy, setRemoteUseProxy] = useState(true);
  const [policyBusy, setPolicyBusy] = useState(false);
  const [switching, setSwitching] = useState(false);
  const applySuggestion = async () => {
    if (!report || !guardAdvice?.candidate || switching || running) return;
    setSwitching(true);
    try {
      await api.switchAiGroupToBestNode(guardAdvice.id);
      onNotify(tr("已手动切换至 {0}，自动切换已暂停", maskNodeName(guardAdvice.candidate, hideIp)));
    } catch (error) {
      onNotify(formatError(error));
    } finally {
      setSwitching(false);
    }
  };

  const historyRequest = useRef(0);
  useEffect(() => {
    const request = ++historyRequest.current;
    api.getEvalHistory().then(data => {
      if (historyRequest.current === request) setHistory(data);
    }).catch(() => {});
  }, [report?.generated_at, lastGuardEvent?.id]);

  const openPolicySheet = async () => {
    setPolicySheetOpen(true);
    try {
      const doc = await api.getScoringPolicy();
      setPolicyDoc(doc);
      setPolicyJsonDraft(JSON.stringify(doc.policy, null, 2));
      setRemoteUrl(doc.remote_url ?? "");
    } catch (e) {
      onNotify(formatError(e));
    }
  };

  const handleSavePolicyJson = async () => {
    setPolicyBusy(true);
    try {
      const doc = await api.updateScoringPolicyJson(policyJsonDraft);
      setPolicyDoc(doc);
      setPolicyJsonDraft(JSON.stringify(doc.policy, null, 2));
      onNotify(tr("已热更新评分策略包 ({0})，正在自动复测", doc.policy.version));
      setPolicySheetOpen(false);
    } catch (e) {
      onNotify(formatError(e));
    } finally {
      setPolicyBusy(false);
    }
  };

  const handleFetchRemotePolicy = async () => {
    const url = remoteUrl.trim();
    if (!url) {
      onNotify(tr("请输入 https:// 开头的 scoring-policy.json 策略包地址"));
      return;
    }
    setPolicyBusy(true);
    try {
      const doc = await api.updateScoringPolicyFromUrl(url, remoteUseProxy);
      setPolicyDoc(doc);
      setPolicyJsonDraft(JSON.stringify(doc.policy, null, 2));
      onNotify(tr("已从远程拉取并热加载策略包 ({0})", doc.policy.version));
      setPolicySheetOpen(false);
    } catch (e) {
      onNotify(formatError(e));
    } finally {
      setPolicyBusy(false);
    }
  };

  const handleResetPolicy = async () => {
    setPolicyBusy(true);
    try {
      const doc = await api.resetScoringPolicy();
      setPolicyDoc(doc);
      setPolicyJsonDraft(JSON.stringify(doc.policy, null, 2));
      onNotify(tr("已恢复内置默认评分策略 ({0})", doc.policy.version));
    } catch (e) {
      onNotify(formatError(e));
    } finally {
      setPolicyBusy(false);
    }
  };

  const handleClearHistory = async () => {
    try {
      const empty = await api.clearEvalHistory();
      historyRequest.current++;
      setHistory(empty);
      onNotify(tr("已清空 24 小时评估趋势与节点统计记录"));
    } catch (e) {
      onNotify(formatError(e));
    }
  };

  const activeModeMeta = useMemo(
    () => MODE_OPTIONS.find((m) => m.id === profileMode) ?? MODE_OPTIONS[0],
    [profileMode],
  );

  return (
    <div className="space-y-4">
      {/* Stage 2: Scenario Weight Mode Bar */}
      <div className="hig-card rounded-2xl p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-[8px] bg-[var(--ds-indigo)]/14 text-[var(--ds-indigo)]">
              <Sliders className="h-3.5 w-3.5" />
            </div>
            <div>
              <div className="flex items-center gap-2 text-[13px] font-semibold tracking-[-0.01em]">
                {tr("场景化评分权重模式")}
                <span className="mono rounded-full bg-black/6 px-2 py-0.5 text-[10px] font-medium text-[var(--ds-text-secondary)] dark:bg-white/10">
                  Engine {engineVersion}
                </span>
              </div>
              <p className="mt-0.5 text-[11px] text-[var(--ds-text-secondary)]">
                {activeModeMeta.desc}
              </p>
            </div>
          </div>

          <div
            role="radiogroup"
            aria-label={tr("评分权重模式")}
            className="inline-flex rounded-lg bg-black/6 p-0.5 text-[11.5px] dark:bg-white/8"
          >
            {MODE_OPTIONS.map((opt) => (
              <button
                key={opt.id}
                type="button"
                role="radio"
                aria-checked={profileMode === opt.id}
                onClick={() => void setGlobalScoringMode(opt.id)}
                className={`rounded-md px-3 py-1 font-medium transition ${
                  profileMode === opt.id
                    ? "bg-[var(--ds-surface-elevated)] text-[var(--ds-text-primary)] shadow-2xs"
                    : "text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Stage 3: 24h Trend Curve & Per-Node Scoreboard */}
      <div className="hig-card rounded-2xl p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Activity className="h-4 w-4 text-[var(--ds-green)]" />
            <span className="text-[13px] font-semibold">{tr("近 24 小时评估趋势")}</span>
          </div>
          {history.points.length > 0 && (
            <button
              type="button"
              onClick={handleClearHistory}
              className="inline-flex items-center gap-1 text-[11px] text-[var(--ds-text-secondary)] hover:text-[var(--ds-red)]"
              title={tr("清空本地 24h 历史记录")}
            >
              <Trash2 className="h-3 w-3" />
              {tr("清空记录")}
            </button>
          )}
        </div>

        <TrendChart points={history.points} threshold={guard.threshold} hideIp={hideIp} />

        {history.node_stats.length > 0 && (
          <div className="mt-4 border-t border-[var(--ds-separator)] pt-3">
            <div className="mb-2 text-[11px] font-medium text-[var(--ds-text-secondary)]">
              {tr("已验证路径")}
            </div>
            <div className="grid grid-cols-1 gap-2 @min-[560px]:grid-cols-2 @min-[840px]:grid-cols-3">
              {history.node_stats.slice(0, 6).map((st) => (
                <div
                  key={`${st.node_name}-${st.last_seen}`}
                  className="flex items-center justify-between gap-2 rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/75 px-3 py-2"
                >
                  <div className="min-w-0">
                    <div className="truncate text-[12px] font-semibold">
                      {maskNodeName(st.node_name, hideIp)}
                    </div>
                    <div className="mt-0.5 text-[10.5px] tabular-nums text-[var(--ds-text-secondary)]">
                      {st.sample_count}{tr(" 次采样 · WAF 挑战 ")}{Math.round(st.waf_trigger_rate * 100)}%
                    </div>
                    {st.exit_ip && st.exit_ip !== st.node_name && (
                      <div className="mono mt-0.5 truncate text-[10px] text-[var(--ds-text-secondary)]">
                        {maskIp(st.exit_ip, hideIp)}
                      </div>
                    )}
                  </div>
                  <div className="shrink-0 text-right">
                    <div className={`mono text-[15px] font-bold ${scoreTone(st.avg_ai_score)}`}>
                      {st.avg_ai_score}
                    </div>
                    <div className="mono text-[9.5px] text-[var(--ds-text-secondary)]">
                      {tr("网络 ")}{st.avg_network_score}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Stage 2 + 3: Smart Guard Closed-Loop & Hot-Updatable Policy Card */}
      <div className="hig-card overflow-hidden rounded-2xl">
        {/* Row 1: Smart Guard Alert & Threshold */}
        <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5">
          <div className="flex min-w-0 items-center gap-3">
            <div
              className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-[8px] ${
                guard.enabled
                  ? "bg-[var(--ds-green)]/14 text-[var(--ds-green)]"
                  : "bg-black/6 text-[var(--ds-text-secondary)] dark:bg-white/10"
              }`}
            >
              <ShieldCheck className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2 text-[13px] font-medium">
                <span>{tr("四大核心 AI 智能守护预警")}</span>
                {consecutiveBreaches > 0 && guard.enabled && (
                  <span className="rounded-full bg-[var(--ds-amber)]/15 px-2 py-0.5 text-[10px] font-medium text-[var(--ds-amber)]">
                    {tr("已连续跌破 ")}{consecutiveBreaches}/{Math.max(2, guard.consecutive_breaches)}{tr(" 次")}
                  </span>
                )}
              </div>
              <p className="mt-0.5 text-[11px] text-[var(--ds-text-secondary)]">
                {tr("同一服务连续传输异常且评分低于阈值时提醒")}
              </p>
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            <select
              aria-label={tr("守护分数阈值")}
              value={guard.threshold}
              disabled={!guard.enabled}
              onChange={(e) =>
                void setGlobalAiGuard({ ...guard, threshold: Number(e.target.value) })
              }
              className="hig-bezel h-6 rounded-md px-2 text-[11px] text-[var(--ds-text-secondary)] disabled:opacity-45"
            >
              <option value={50}>{tr("< 50 分")}</option>
              <option value={60}>{tr("< 60 分")}</option>
              <option value={70}>{tr("< 70 分")}</option>
              <option value={75}>{tr("< 75 分")}</option>
            </select>
            <select
              aria-label={tr("连续跌破次数")}
              value={Math.max(2, guard.consecutive_breaches)}
              disabled={!guard.enabled}
              onChange={(e) =>
                void setGlobalAiGuard({
                  ...guard,
                  consecutive_breaches: Number(e.target.value),
                })
              }
              className="hig-bezel h-6 rounded-md px-2 text-[11px] text-[var(--ds-text-secondary)] disabled:opacity-45"
            >
              <option value={2}>{tr("连续 2 次")}</option>
              <option value={3}>{tr("连续 3 次")}</option>
            </select>
            <button
              type="button"
              role="switch"
              aria-checked={guard.enabled}
              aria-label={tr("开启智能守护预警")}
              onClick={() => void setGlobalAiGuard({ ...guard, enabled: !guard.enabled })}
              className="hig-switch"
            >
              <span className="hig-switch-thumb" />
            </button>
          </div>
        </div>

        <div className="ml-14 h-px bg-[var(--ds-separator)]" />

        {/* Row 2: Closed-Loop Auto-Switch */}
        <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5">
          <div className="flex min-w-0 flex-1 items-center gap-3">
            <div
              className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-[8px] ${
                guard.enabled && guardAdvice?.armed
                  ? "bg-[var(--ds-accent)]/14 text-[var(--ds-accent)]"
                  : "bg-black/6 text-[var(--ds-text-secondary)] dark:bg-white/10"
              }`}
            >
              <Sparkles className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <div className="text-[13px] font-medium">{tr("专属组自动切换")}</div>
              <p className="mt-0.5 text-[11px] text-[var(--ds-text-secondary)]">
                {tr("仅在同一服务连续传输异常、候选有至少 3 次实测且高出 10 分时切换。手选后暂停，复测未改善则回退。")}
              </p>
            </div>
          </div>

          <button
            type="button"
            role="switch"
            disabled={!guard.enabled || (!guard.auto_switch && (!guardAdvice?.group || running))}
            aria-checked={guard.enabled && guard.auto_switch}
            aria-label={tr("开启自动切换健康节点")}
            onClick={() => void setGlobalAiGuard({
              ...guard,
              auto_switch: !guard.auto_switch,
              approve_advice: guard.auto_switch ? undefined : guardAdvice?.id,
            })}
            className="hig-switch"
          >
            <span className="hig-switch-thumb" />
          </button>
        </div>

        <section className="@container mx-4 mb-3 space-y-2 rounded-xl bg-[var(--ds-surface)]/75 p-3 text-[11px]">
          <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
            <strong className="min-w-0 break-all font-medium">
              {guardAdvice?.group && <>{maskNodeName(guardAdvice.group, hideIp)} · {maskNodeName(guardAdvice.current ?? "—", hideIp)} · </>}
              {adviceLabel(guardAdvice?.reason)}
            </strong>
            {report && <time dateTime={report.generated_at} className="text-[var(--ds-text-secondary)]">{formatRelativeTime(report.generated_at)}</time>}
          </div>
          {guard.auto_switch && guardAdvice && !guardAdvice.armed && (
            <p className="text-[var(--ds-amber)]">{tr("仅提醒，自动切换已暂停")}</p>
          )}
          {!!guardAdvice?.samples.length && (
            <div className="grid grid-cols-2 gap-3 @min-[660px]:grid-cols-4">
              {guardAdvice.samples.map(sample => (
                <div key={sample.service} className="min-w-0 space-y-1 tabular-nums">
                  <div className="flex flex-wrap items-center gap-x-1.5">
                    <span className="font-medium">{serviceLabel(sample.service)}</span>
                    {sample.verified && <span title={tr("已验证路径")}><ShieldCheck className="h-3 w-3 text-[var(--ds-accent)]" aria-label={tr("已验证路径")} /></span>}
                    <span className="text-[var(--ds-text-secondary)]">
                      {sample.total ? tr("可达 {0}/{1}", sample.reachable, sample.total) : "—"}
                    </span>
                  </div>
                  <div>{phaseLabel(sample.phase)}</div>
                  <div className="text-[var(--ds-text-secondary)]" title={tr("端点响应时间 · 中位数与第 95 百分位")}>
                    {sample.p50_ms == null ? "—" : `P50 ${sample.p50_ms} · P95 ${sample.p95_ms} ms`}
                  </div>
                </div>
              ))}
            </div>
          )}
          {guardAdvice?.candidate && guardAdvice.reason === "suggest" && (
            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--ds-separator)] pt-2">
              <span>{serviceLabel(guardAdvice.service ?? "")} · {tr("平均 {0} 分 · {1} 次采样", guardAdvice.candidate_score, guardAdvice.candidate_samples)}</span>
              <button type="button" disabled={running || switching} className="hig-bezel max-w-full truncate rounded-md px-2.5 py-1 disabled:opacity-45" onClick={() => void applySuggestion()}>
                {tr("切换到 {0}", maskNodeName(guardAdvice.candidate, hideIp))}
              </button>
            </div>
          )}
        </section>

        {lastGuardEvent && (
          <div className="mx-4 mb-3 flex items-center gap-2 rounded-xl border border-[var(--ds-amber)]/30 bg-[var(--ds-amber)]/8 px-3 py-2 text-[11.5px]">
            <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-[var(--ds-amber)]" />
            <span className="min-w-0 flex-1 truncate">{guardMessage(lastGuardEvent, hideIp)}</span>
            <span className="mono shrink-0 text-[10px] text-[var(--ds-text-secondary)]">
              {formatRelativeTime(lastGuardEvent.timestamp)}
            </span>
          </div>
        )}

        <div className="ml-14 h-px bg-[var(--ds-separator)]" />

        {/* Row 3: Hot-Updatable Scoring Policy Package */}
        <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5">
          <div className="flex min-w-0 items-center gap-3">
            <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-[8px] bg-black/6 text-[var(--ds-text-secondary)] dark:bg-white/10">
              <FileCode2 className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2 text-[13px] font-medium">
                <span>{tr("评分策略包热更新")}</span>
                <span className="mono rounded-full bg-[var(--ds-accent)]/12 px-2 py-0.5 text-[10px] font-medium text-[var(--ds-accent)]">
                  {engineVersion} · {sourceLabel(policySource)}
                </span>
              </div>
              <p className="mt-0.5 text-[11px] text-[var(--ds-text-secondary)]">
                {tr("支持免重启热更新 AI 探测端点、受限地区表、机房 ASN 关键词与评分扣分权重（scoring-policy.json）")}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={openPolicySheet}
            className="hig-bezel inline-flex h-7 shrink-0 items-center gap-1.5 rounded-lg px-3 text-[11.5px] font-medium"
          >
            <CloudDownload className="h-3.5 w-3.5 text-[var(--ds-accent)]" />
            {tr("编辑 / 热更新策略")}
          </button>
        </div>
      </div>

      {/* Native Apple Sheet for Policy Hot-Update & JSON Editor */}
      <AppleSheet
        open={policySheetOpen}
        title={tr("评分策略包热更新 (scoring-policy.json)")}
        subtitle={tr("修改或拉取远程 JSON 后即时生效并触发复测，无需重启应用")}
        maxWidthClass="w-[min(620px,calc(100vw-2rem))]"
        onClose={() => setPolicySheetOpen(false)}
        footer={
          <>
            <button
              type="button"
              disabled={policyBusy}
              onClick={handleResetPolicy}
              className="hig-bezel mr-auto inline-flex h-8 items-center gap-1.5 rounded-lg px-3 text-[12px] font-medium text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)] disabled:opacity-45"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              {tr("恢复内置默认")}
            </button>
            <button
              type="button"
              onClick={() => setPolicySheetOpen(false)}
              className="hig-bezel h-8 rounded-lg px-3.5 text-[12px] font-medium"
            >
              {tr("取消")}
            </button>
            <button
              type="button"
              disabled={policyBusy}
              onClick={handleSavePolicyJson}
              className="inline-flex h-8 items-center rounded-lg bg-[var(--ds-accent)] px-4 text-[12px] font-medium text-[var(--ds-on-accent)] transition hover:opacity-90 disabled:opacity-45"
            >
              {policyBusy ? tr("校验中...") : tr("校验并热生效")}
            </button>
          </>
        }
      >
        <div className="space-y-4">
          {/* Remote URL Fetch Bar */}
          <div className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/75 p-3">
            <div className="text-[11.5px] font-medium">{tr("从远程 HTTPS 地址热更新策略包")}</div>
            <div className="mt-2 flex flex-wrap items-center gap-2">
              <input
                value={remoteUrl}
                onChange={(e) => setRemoteUrl(e.target.value)}
                placeholder="https://example.com/scoring-policy.json"
                className="hig-input mono h-8 min-w-[200px] flex-1 rounded-lg px-2.5 text-[11.5px]"
              />
              <label className="flex items-center gap-1.5 text-[11px] text-[var(--ds-text-secondary)]">
                <input
                  type="checkbox"
                  checked={remoteUseProxy}
                  onChange={(e) => setRemoteUseProxy(e.target.checked)}
                />
                {tr("经代理拉取")}
              </label>
              <button
                type="button"
                disabled={policyBusy}
                onClick={handleFetchRemotePolicy}
                className="hig-bezel inline-flex h-8 items-center gap-1.5 rounded-lg px-3 text-[11.5px] font-medium disabled:opacity-45"
              >
                <CloudDownload className="h-3.5 w-3.5 text-[var(--ds-accent)]" />
                {tr("拉取更新")}
              </button>
            </div>
            {policyDoc?.updated_at && (
              <div className="mt-1.5 text-[10.5px] text-[var(--ds-text-secondary)]">
                {tr("当前来源：")}{sourceLabel(policyDoc.source)}{tr(" · 更新于")}{" "}
                {formatRelativeTime(policyDoc.updated_at)}
              </div>
            )}
          </div>

          {/* Direct JSON Editor */}
          <div>
            <div className="mb-1.5 flex items-center justify-between text-[11.5px]">
              <span className="font-medium">{tr("策略 JSON 内容（支持自定义端点、受限国家、机房词库与扣分权重）")}</span>
              <span className="mono text-[10.5px] text-[var(--ds-text-secondary)]">
                {tr("仅允许 https:// 端点")}
              </span>
            </div>
            <textarea
              value={policyJsonDraft}
              onChange={(e) => setPolicyJsonDraft(e.target.value)}
              spellCheck={false}
              rows={13}
              className="hig-input mono w-full rounded-xl p-3 text-[11px] leading-relaxed"
            />
          </div>
        </div>
      </AppleSheet>
    </div>
  );
});
