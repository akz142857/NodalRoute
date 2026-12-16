import { tr, useExperience, useLanguage } from "../interface";
import React, { useEffect, useState } from "react";
import { RefreshCw } from "lucide-react";
import { formatRelativeTime } from "../api";
import {
  setGlobalEvalInterval,
  triggerGlobalEval,
  useEvalState,
} from "../evalStore";

interface EvalControlBarProps {
  /** "compact" for Overview section header, "full" for Diagnostics center banner */
  variant?: "compact" | "full";
  /** Optional title rendered on the left in compact mode */
  title?: string;
  titleId?: string;
  /** Optional extra task to run alongside global evaluation (e.g., official Statuspage board) */
  onRefreshExtra?: () => void;
  /** Extra busy flag (e.g., Statuspage loading) */
  extraBusy?: boolean;
  /** Optional trailing action slot (e.g., "检测中心 >" link in Overview) */
  rightSlot?: React.ReactNode;
}

export const EvalControlBar: React.FC<EvalControlBarProps> = React.memo(
  ({
    variant = "compact",
    title,
    titleId,
    onRefreshExtra,
    extraBusy = false,
    rightSlot,
  }) => {
    useLanguage();
    const { detailed } = useExperience();
    const { running, intervalMins, engineVersion, profileMode, report: current, previousReport } = useEvalState();
    const report = current ?? previousReport;
    const stale = !current && !!previousReport;
    const [nowMs, setNowMs] = useState(() => Date.now());

    useEffect(() => {
      let id: number | null = null;
      const start = () => {
        if (id === null && !document.hidden) {
          id = window.setInterval(() => setNowMs(Date.now()), 30_000);
        }
      };
      const stop = () => {
        if (id !== null) {
          window.clearInterval(id);
          id = null;
        }
      };
      const onVis = () => {
        if (document.hidden) {
          stop();
        } else {
          setNowMs(Date.now());
          start();
        }
      };
      start();
      document.addEventListener("visibilitychange", onVis);
      return () => {
        stop();
        document.removeEventListener("visibilitychange", onVis);
      };
    }, []);

    const isBusy = running || extraBusy;
    const version = report?.scoring_version || engineVersion;
    const modeTag =
      profileMode === "ai_risk_first"
        ? tr("风控优先")
        : profileMode === "low_latency_dev"
          ? tr("低延迟")
          : null;

    const handleRefresh = () => {
      void triggerGlobalEval();
      onRefreshExtra?.();
    };

    if (variant === "full") {
      return (
        <div className="flex flex-wrap items-center justify-between gap-2 px-0.5">
          <div className="flex flex-wrap items-center gap-2 text-[12px] text-[var(--ds-text-secondary)]">
            {intervalMins > 0 ? (
              <span className="inline-flex items-center gap-1.5 rounded-full bg-[var(--ds-green)]/12 px-2.5 py-0.5 text-[11px] font-medium text-[var(--ds-green)]">
                <span className="h-1.5 w-1.5 motion-safe:animate-pulse rounded-full bg-[var(--ds-green)]" />
                {detailed ? <>{tr("每 ")}{intervalMins}{tr(" 分钟全局自动评估（切节点/模式自动复测）")}</> : tr("自动监测")}
              </span>
            ) : (
              <span>{tr("已暂停定时自动评估（手动触发模式）")}</span>
            )}
            {detailed && <span
              className="mono rounded-full bg-black/6 px-2 py-0.5 text-[10px] font-medium text-[var(--ds-text-secondary)] dark:bg-white/10"
              title={tr("版本化评分引擎（支持策略包热更新、场景权重与智能守护闭环）")}
            >
              Engine {version}
              {modeTag ? ` · ${modeTag}` : ""}
            </span>}
            {report?.generated_at && (
              <span className="text-[11px] tabular-nums">
                {stale ? tr("上次结果 · 待更新") + " · " : tr("上次评估：")}{formatRelativeTime(report.generated_at, nowMs)}
              </span>
            )}
          </div>

          <div className="flex items-center gap-2">
            <select
              aria-label={tr("全局自动评估周期")}
              value={intervalMins}
              onChange={(e) => void setGlobalEvalInterval(Number(e.target.value))}
              className="hig-bezel h-7 rounded-lg px-2 text-[11.5px] text-[var(--ds-text-secondary)]"
              title={tr("全局后台自动评估频率（所有页面与菜单栏实时同步）")}
            >
              <option value={5}>{tr("每 5 分钟")}</option>
              <option value={10}>{tr("每 10 分钟")}</option>
              <option value={15}>{tr("每 15 分钟")}</option>
              <option value={30}>{tr("每 30 分钟")}</option>
              <option value={0}>{tr("仅手动")}</option>
            </select>
            <button
              type="button"
              disabled={isBusy}
              onClick={handleRefresh}
              className="inline-flex h-7 items-center gap-1.5 rounded-full bg-[var(--ds-accent)] px-3.5 text-[11.5px] font-medium text-[var(--ds-on-accent)] transition hover:opacity-90 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${isBusy ? "motion-safe:animate-spin" : ""}`} />
              {isBusy ? tr("评估中...") : tr("立即刷新")}
            </button>
            {rightSlot}
          </div>
        </div>
      );
    }

    return (
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2 px-1">
        <div className="flex items-center gap-2.5">
          {title && (
            <h2 id={titleId} className="hig-section-header">
              {title}
            </h2>
          )}
          {detailed && <span
            className="mono rounded-full bg-black/5 px-1.5 py-0.5 text-[9.5px] font-medium text-[var(--ds-text-secondary)] dark:bg-white/8"
            title={tr("版本化评分引擎")}
          >
            {version}
            {modeTag ? ` · ${modeTag}` : ""}
          </span>}
          {(intervalMins > 0 || report?.generated_at) && (
            <span className="inline-flex items-center gap-1.5 text-[11px] text-[var(--ds-text-secondary)]">
              {stale ? <span className="text-[var(--ds-amber)]">{tr("上次结果 · 待更新")}</span> : intervalMins > 0 ? <>
                <span className="h-1.5 w-1.5 rounded-full bg-[var(--ds-green)]" />
                {tr("自动监测")}
              </> : tr("上次检测")}
              {report?.generated_at && (
                <span className="tabular-nums opacity-80">
                  · {formatRelativeTime(report.generated_at, nowMs)}
                </span>
              )}
            </span>
          )}
        </div>

        <div className="flex items-center gap-2">
          <select
            aria-label={tr("全局自动评估周期")}
            value={intervalMins}
            onChange={(e) => void setGlobalEvalInterval(Number(e.target.value))}
            className="hig-bezel h-6 rounded-md px-2 text-[11px] text-[var(--ds-text-secondary)]"
            title={tr("全局后台自动评估周期")}
          >
            <option value={5}>{tr("每 5 分钟")}</option>
            <option value={10}>{tr("每 10 分钟")}</option>
            <option value={15}>{tr("每 15 分钟")}</option>
            <option value={30}>{tr("每 30 分钟")}</option>
            <option value={0}>{tr("仅手动")}</option>
          </select>
          <button
            type="button"
            disabled={isBusy}
            onClick={handleRefresh}
            className="hig-bezel inline-flex h-6 items-center gap-1.5 rounded-md px-2.5 text-[11px] font-medium disabled:opacity-50"
          >
            <RefreshCw
              className={`h-3 w-3 text-[var(--ds-accent)] ${isBusy ? "motion-safe:animate-spin" : ""}`}
            />
            {isBusy ? tr("评估中") : tr("刷新")}
          </button>
          {rightSlot}
        </div>
      </div>
    );
  },
);
