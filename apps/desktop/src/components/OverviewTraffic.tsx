import React, { useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import { formatBytes } from "../api";
import { tr, useLanguage } from "../interface";
import { MAX_SPARK, useTrafficSeries, type TrafficSeries } from "../telemetryStore";

const round = (v: number) => Math.round(v * 100) / 100;

// Both directions share the same horizontal grid. Only the heights change per tick.
function grid(start: number, step: number, count: number) {
  return Array.from({length: count}, (_, i) => {
    const x = start + i * step;
    return { left: `C${round(x - 2 * step / 3)},`, right: ` ${round(x - step / 3)},`, point: `${round(x)},` };
  });
}

// Monotone cubic interpolation. Zero slope at peaks prevents invented spikes.
function trace(values: readonly number[], xs: ReturnType<typeof grid>, scale: number) {
  if (!values.some(Boolean)) return null;
  let y = round(scale * values[0]);
  let next = values.length > 1 ? round(scale * values[1]) : y;
  let slope = 0;
  let d = `M${xs[0].point}${y}`;
  for (let i = 1; i < values.length; i++) {
    const x = xs[i];
    d += x.left + round(y + slope);
    const a = next - y;
    y = next;
    next = i + 1 < values.length ? round(scale * values[i + 1]) : y;
    const b = next - y;
    slope = a * b > 0 ? 2 * a * b / (3 * (a + b)) : 0;
    d += x.right + round(y - slope) + " " + x.point + y;
  }
  return d;
}

// The shared strokes and gradients never depend on individual bytes or the cursor.
const WavePaint = React.memo(function WavePaint({ id, end, expanded }: {
  id: string; end: number; expanded: boolean;
}) {
  return (
    <>
      <defs>
        <linearGradient id={id + "line"} gradientUnits="userSpaceOnUse" x1="0" x2={end}>
          <stop stopColor="var(--wave-tail)" stopOpacity={expanded ? .9 : .42} />
          <stop offset="1" stopColor="currentColor" />
        </linearGradient>
        <linearGradient id={id + "area"} x1="0" x2="0" y1="0" y2="1">
          <stop stopColor="currentColor" stopOpacity="0" />
          <stop offset="1" stopColor="currentColor" stopOpacity=".45" />
        </linearGradient>
      </defs>
      <g stroke="currentColor" opacity=".2">
        {[.78,.56,.34].map(s => <use key={s} href={"#" + id} transform={`scale(1 ${s})`} />)}
      </g>
      <use href={"#" + id} stroke={`url(#${id}line)`} strokeWidth="1.8" strokeLinecap="round"/>
    </>
  );
});

const Wave = React.memo(function Wave({ series, selected }: { series: TrafficSeries; selected: number | null }) {
  const id = useId().replace(/:/g, "");
  const svg = useRef<SVGSVGElement>(null);
  const tracks = useRef<HTMLSpanElement>(null);
  const [{width, height}, size] = useState({ width: 220, height: 44 });
  useLayoutEffect(() => {
    const observer = new ResizeObserver(([event]) => {
      const {width, height} = event.contentRect;
      if (width && height) size(prev => prev.width === width && prev.height === height ? prev : {width, height});
    });
    observer.observe(svg.current!);
    return () => observer.disconnect();
  }, []);
  const { upHistory, downHistory } = series;
  const end = width - 7;
  const n = downHistory.length;
  const step = (end - 7) / Math.max(1, (selected == null ? MAX_SPARK : n) - 1);
  const start = end - (n - 1) * step;
  const xs = useMemo(() => grid(start, step, n), [start, step, n]);
  const {scale, paths} = useMemo(() => {
    const scale = (height / 2 - 5) / Math.max(1024, ...upHistory, ...downHistory);
    return { scale, paths: [trace(downHistory, xs, scale), trace(upHistory, xs, scale)] };
  }, [downHistory, upHistory, xs, height]);
  useLayoutEffect(() => {
    if (n < 2 || selected != null || matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    const slide = tracks.current?.animate(
      [{ transform: `translateX(${step}px)` }, { transform: "translateX(0)" }],
      { duration: 420, easing: "ease-out" },
    );
    return () => slide?.cancel();
  }, [downHistory, n, step, selected]);
  const pin = selected ?? n - 1;
  const x = start + pin * step;
  return (
    <span className="traffic-clip" aria-hidden="true">
      <span ref={tracks} className="traffic-layer">
        <svg ref={svg} className="traffic-wave">
          {selected != null && <line x1={x} x2={x} y1="3" y2={height - 3} stroke="var(--ds-text-secondary)" strokeOpacity=".6" />}
          <g transform={`translate(0 ${height / 2})`}>
            {paths.map((d, k) => {
              if (!d) return null;
              const key = id + k;
              const y = (k ? upHistory : downHistory)[pin] * scale;
              return (
                <g key={key} className={k ? "traffic-up" : "traffic-down"} transform={k ? "translate(0 1)" : "translate(0 -1) scale(1 -1)"}>
                  <defs>
                    <path id={key} d={d} fill="none" />
                  </defs>
                  <path d={d+`L${end},0H${start}Z`} fill={`url(#${key}area)`} />
                  <WavePaint id={key} end={end} expanded={selected != null} />
                  {y > 0 && <g fill="currentColor">
                    <circle cx={x} cy={y} r="6" opacity=".18" />
                    <circle cx={x} cy={y} r="3" />
                    <circle cx={x} cy={y} r="1.25" fill="white" />
                  </g>}
                </g>
              );
            })}
          </g>
        </svg>
      </span>
    </span>
  );
});

function LiveTraffic({ connections }: { connections: number }) {
  useLanguage();
  const [history, freeze] = useState<TrafficSeries | null>(null);
  const [index, select] = useState(0);
  const toggle = useRef<HTMLButtonElement>(null);
  const scrubber = useRef<HTMLInputElement>(null);
  useLayoutEffect(() => {
    if (history) scrubber.current?.focus({ preventScroll: true });
  }, [history]);
  const series = useTrafficSeries(history);
  const count = series.downHistory.length;
  const point = history ? index : count - 1;
  const down = formatBytes(series.downHistory[point] ?? 0);
  const up = formatBytes(series.upHistory[point] ?? 0);
  const position = point === count - 1 ? tr("最新采样") : tr("第 {0} / {1} 次采样", point + 1, count);
  const action = history ? tr("收起流量图") : tr("放大流量图，绿色下载，蓝色上传");
  const close = () => { freeze(null); toggle.current?.focus({preventScroll:true}); };

  return (
    <div className="overview-throughput flex min-w-0 flex-1 items-center justify-end gap-4"
      onKeyDown={e => { if (e.key === "Escape" && history) { e.preventDefault(); close(); } }}>
      <button type="button" ref={toggle} className="traffic-chart" title={action}
        disabled={!history && count < 2} aria-label={action} aria-expanded={!!history}
        onClick={() => {
          if (history) return close();
          select(count - 1);
          freeze(series);
        }}
        onPointerMove={history ? e => {
          if (e.pointerType !== "mouse") return;
          const box = e.currentTarget.getBoundingClientRect();
          select(Math.max(0, Math.min(count - 1, Math.round((e.clientX - box.left - 7) / (box.width - 14) * (count - 1)))));
        } : undefined}>
        <Wave series={series} selected={history ? point : null} />
      </button>
      <div className="traffic-values shrink-0 text-right">
        <div className="mono whitespace-nowrap text-[12px] font-medium tabular-nums">
          <span className="traffic-down">↓</span> {down}/s · <span className="traffic-up">↑</span> {up}/s
        </div>
        <div className="text-[11px] text-[var(--ds-text-secondary)]">
          {history ? position : connections + tr(" 个活跃连接")}
        </div>
      </div>
      {history && <label className="traffic-history">
        {tr("较早")}
        <input ref={scrubber} type="range" min={0} max={count-1} value={point}
          aria-label={tr("历史采样位置")} aria-valuetext={position + " · " + tr("下载 {0}/s，上传 {1}/s", down, up)}
          onChange={e => select(e.currentTarget.valueAsNumber)} />
        {tr("最新采样")}
      </label>}
    </div>
  );
}

export const OverviewTraffic = React.memo(function OverviewTraffic({ visible, connections }: {
  visible: boolean; connections: number;
}) {
  return visible ? <LiveTraffic connections={connections} /> : <div className="traffic-chart" />;
});
