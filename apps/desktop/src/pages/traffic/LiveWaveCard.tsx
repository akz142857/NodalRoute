import { memo, useMemo } from "react";
import { ChevronRight } from "lucide-react";
import { tr, useLanguage } from "../../interface";
import type { TrafficLivePoint } from "../../types";
import { WAVE_BOT, WAVE_H, WAVE_TOP, WAVE_W, buildWavePaths } from "./logic";
import { formatRate } from "./shared";

export const LiveWaveCard = memo(function LiveWaveCard({
  gradId, running, canOpenLive, liveDownBps, liveUpBps, liveSeries, liveCount, liveProxyCount, liveDirectCount, onOpenLive,
}: {
  gradId: string;
  running: boolean;
  canOpenLive: boolean;
  liveDownBps: number;
  liveUpBps: number;
  liveSeries: TrafficLivePoint[];
  liveCount: number;
  liveProxyCount: number;
  liveDirectCount: number;
  onOpenLive: () => void;
}) {
  useLanguage();
  const wave = useMemo(() => {
    const downs = liveSeries.map(p => p.down_bps);
    const ups = liveSeries.map(p => p.up_bps);
    let peak = 0;
    for (let i = 0; i < liveSeries.length; i++) {
      if (downs[i] > peak) peak = downs[i];
      if (ups[i] > peak) peak = ups[i];
    }
    const scaleMax = Math.max(1024, peak * 1.12);
    return { down: buildWavePaths(downs, scaleMax), up: buildWavePaths(ups, scaleMax), peak, scaleMax, hasActivity: peak > 0 };
  }, [liveSeries]);

  const baseY = WAVE_H - WAVE_BOT;
  const showWave = running && wave.hasActivity;
  const svgAria = running
    ? `${tr("实时速率")}: ↓ ${formatRate(liveDownBps)}, ↑ ${formatRate(liveUpBps)}`
    : `${tr("实时速率")}: ${tr("代理未运行")}`;

  return (
    <section className="tstats-card tstats-wave-card hig-card" aria-label={tr("实时速率")}>
      <div className="tstats-widget-head">
        <div className="flex items-center gap-2 min-w-0">
          <i className={"tstats-live-dot" + (running && liveCount > 0 ? "" : " is-idle")} aria-hidden="true" />
          <h3>{tr("实时速率")}</h3>
        </div>
        {canOpenLive && (
          <button type="button" className="tstats-link-btn mono tabular-nums" title={tr("查看实时连接")} onClick={onOpenLive}>
            {tr("{0} 条活跃", liveCount)}
            <ChevronRight size={13} aria-hidden="true" />
          </button>
        )}
      </div>

      <div className="tstats-wave-metrics mono tabular-nums">
        <div className="tstats-wave-now">
          <span className="tstats-down">↓ {running ? formatRate(liveDownBps) : "—"}</span>
          <span className="tstats-up">↑ {running ? formatRate(liveUpBps) : "—"}</span>
        </div>
        {showWave && (
          <span className="tstats-muted text-[11px] truncate">
            {tr("峰值 {0}", formatRate(wave.peak))}
          </span>
        )}
      </div>

      <div className="tstats-wave-box">
        <svg className="tstats-wave-svg" viewBox={`0 0 ${WAVE_W} ${WAVE_H}`} preserveAspectRatio="none" role="img" aria-label={svgAria}>
          <defs>
            <linearGradient id={`${gradId}-dn`} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="var(--ds-green)" stopOpacity="0.24" />
              <stop offset="100%" stopColor="var(--ds-green)" stopOpacity="0" />
            </linearGradient>
            <linearGradient id={`${gradId}-up`} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="var(--ds-accent)" stopOpacity="0.22" />
              <stop offset="100%" stopColor="var(--ds-accent)" stopOpacity="0" />
            </linearGradient>
          </defs>
          <line x1="0" y1={WAVE_TOP} x2={WAVE_W} y2={WAVE_TOP} className="tstats-wave-grid" />
          <line x1="0" y1={(WAVE_TOP + baseY) / 2} x2={WAVE_W} y2={(WAVE_TOP + baseY) / 2} className="tstats-wave-grid" />
          <line x1="0" y1={baseY} x2={WAVE_W} y2={baseY} className="tstats-wave-base" />
          {showWave && (
            <>
              <path d={wave.down.area} fill={`url(#${gradId}-dn)`} />
              <path d={wave.up.area} fill={`url(#${gradId}-up)`} />
              <path d={wave.down.line} fill="none" stroke="var(--ds-green)" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" vectorEffect="non-scaling-stroke" />
              <path d={wave.up.line} fill="none" stroke="var(--ds-accent)" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" vectorEffect="non-scaling-stroke" />
            </>
          )}
        </svg>
        {showWave
          ? <span className="tstats-wave-scale mono tabular-nums" aria-hidden="true">{formatRate(wave.scaleMax)}</span>
          : <span className="tstats-wave-idle">{running ? tr("等待实时流量") : tr("代理未运行")}</span>}
      </div>

      <div className="tstats-wave-foot">
        <div className="tstats-wave-legend">
          <span><i className="tstats-dot-down" aria-hidden="true" />{tr("下载")}</span>
          <span><i className="tstats-dot-up" aria-hidden="true" />{tr("上传")}</span>
        </div>
        <span className="tstats-muted mono tabular-nums truncate">
          {running && liveCount > 0 ? `${tr("代理")} ${liveProxyCount} · ${tr("直连")} ${liveDirectCount}` : tr("近 90 秒")}
        </span>
      </div>
    </section>
  );
});
