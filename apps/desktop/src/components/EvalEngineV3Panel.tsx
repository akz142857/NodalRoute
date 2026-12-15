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
import { api, formatError, formatRelativeTime, maskIp } from "../api";
import {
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
  const clock = new Intl.DateTimeFormat([], { hour: "2-digit", minute: "2-digit", hour12: false });
  const labels = times.map(time => clock.format(time));
  const sampleTitle = (i: number) => {
    const sample = recent[i];
    const node = sample.active_ai_node;
    return [
      labels[i], tr("AI 均值 {0}", aiSeries[i]), tr("网络 {0}", sample.network_score),
      node && node === sample.exit_ip ? maskIp(node, hideIp) : node,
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
              {tr("按 AI 均分排序 · 未识别节点时按出口 IP 统计")}
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
              {history.node_stats.slice(0, 6).map((st) => (
                <div
                  key={st.node_name}
                  className="flex items-center justify-between gap-2 rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/75 px-3 py-2"
                >
                  <div className="min-w-0">
                    <div className="truncate text-[12px] font-semibold">
                      {st.node_name === st.exit_ip ? maskIp(st.exit_ip, hideIp) : st.node_name}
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
                    {tr("已连续跌破 ")}{consecutiveBreaches}/{guard.consecutive_breaches}{tr(" 次")}
                  </span>
                )}
              </div>
              <p className="mt-0.5 text-[11px] text-[var(--ds-text-secondary)]">
                {tr("当 Claude / GPT / Gemini / Antigravity 任一评分连续低于阈值时主动弹窗告警")}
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
              value={guard.consecutive_breaches}
              disabled={!guard.enabled}
              onChange={(e) =>
                void setGlobalAiGuard({
                  ...guard,
                  consecutive_breaches: Number(e.target.value),
                })
              }
              className="hig-bezel h-6 rounded-md px-2 text-[11px] text-[var(--ds-text-secondary)] disabled:opacity-45"
            >
              <option value={1}>{tr("连续 1 次")}</option>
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
          <div className="flex min-w-0 items-center gap-3">
            <div
              className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-[8px] ${
                guard.enabled && guard.auto_switch
                  ? "bg-[var(--ds-accent)]/14 text-[var(--ds-accent)]"
                  : "bg-black/6 text-[var(--ds-text-secondary)] dark:bg-white/10"
              }`}
            >
              <Sparkles className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <div className="text-[13px] font-medium">{tr("跌破阈值时自动切换健康节点（闭环自愈）")}</div>
              <p className="mt-0.5 text-[11px] text-[var(--ds-text-secondary)]">
                {tr("自动将 AI-Exit / 主策略组切换至近 24h 评分最高的健康节点（无历史时选最快节点，内置 3 分钟防抖冷却）")}
              </p>
            </div>
          </div>

          <button
            type="button"
            role="switch"
            disabled={!guard.enabled}
            aria-checked={guard.enabled && guard.auto_switch}
            aria-label={tr("开启自动切换健康节点")}
            onClick={() => void setGlobalAiGuard({ ...guard, auto_switch: !guard.auto_switch })}
            className="hig-switch"
          >
            <span className="hig-switch-thumb" />
          </button>
        </div>

        {lastGuardEvent && (
          <div className="mx-4 mb-3 flex items-center gap-2 rounded-xl border border-[var(--ds-amber)]/30 bg-[var(--ds-amber)]/8 px-3 py-2 text-[11.5px]">
            <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-[var(--ds-amber)]" />
            <span className="min-w-0 flex-1 truncate">{lastGuardEvent.message}</span>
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
