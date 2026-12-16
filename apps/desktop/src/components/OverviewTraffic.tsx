import React, { useId, useLayoutEffect, useRef, useState } from "react";
import { formatBytes } from "../api";
import { tr, useLanguage } from "../interface";
import { MAX_SPARK, useTrafficSeries, type TrafficSeries } from "../telemetryStore";

const round = (v: number) => Math.round(v * 100) / 100;
const SAMPLE_MS = 1000;

type Samples = TrafficSeries["samples"];
const peak = (samples: Samples) => samples.reduce((max, s) => Math.max(max, s.up, s.down), 1024);
const directions = ["down", "up"] as const;

// Keep the newest point fixed at the right edge. Only the segment being
// revealed is shorter than one grid step.
function grid(end: number, step: number, count: number, progress: number) {
  return Array.from({length: count}, (_, i) => {
    const last = i === count - 1;
    const x = last ? end : end - (count - 2 - i + progress) * step;
    const span = last ? step * progress : step;
    return { left: `C${round(x - 2 * span / 3)},`, right: ` ${round(x - span / 3)},`, point: `${round(x)},` };
  });
}

// Monotone cubic interpolation. Zero slope at peaks prevents invented spikes.
function trace(samples: Samples, values: number[], xs: ReturnType<typeof grid>) {
  let line = "", area = "";
  let start = 0;
  let slope = 0;
  let d = "";
  for (let i = 0; i < values.length; i++) {
    const x = xs[i], y = values[i];
    const end = i === values.length - 1 || samples[i + 1].gapBefore;
    if (i === start) {
      d = `M${x.point}${y}`;
      slope = 0;
    } else {
      d += x.left + round(values[i - 1] + slope);
      const a = y - values[i - 1];
      const b = end ? 0 : values[i + 1] - y;
      slope = a * b > 0 ? 2 * a * b / (3 * (a + b)) : 0;
      d += x.right + round(y - slope) + " " + x.point + y;
    }
    // Close each area separately so a missing interval stays blank.
    if (end) {
      line += d;
      area += d + `L${x.point}0L${xs[start].point}0Z`;
      start = i + 1;
    }
  }
  return { line, area };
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
  const previous = useRef<Samples>([]);
  const [{width, height}, size] = useState({ width: 220, height: 44 });
  useLayoutEffect(() => {
    const observer = new ResizeObserver(([event]) => {
      const {width, height} = event.contentRect;
      if (width && height) size(prev => prev.width === width && prev.height === height ? prev : {width, height});
    });
    observer.observe(svg.current!);
    return () => observer.disconnect();
  }, []);
  const { samples } = series;
  const end = width - 7;
  const n = samples.length;
  const step = (end - 7) / Math.max(1, (selected == null ? MAX_SPARK : n) - 1);
  const start = end - (n - 1) * step;
  const pin = selected ?? n - 1;
  const x = start + pin * step;
  useLayoutEffect(() => {
    const prior = previous.current;
    previous.current = selected == null && !series.stale ? samples : [];
    if (!n) return;
    const slide = selected == null && !series.stale && n >= 2 && !samples[n - 1].gapBefore &&
      prior.at(-1) === samples[n - 2] && !matchMedia("(prefers-reduced-motion: reduce)").matches;
    // Keep the point falling off a full window until it has scrolled out.
    const rolling = slide && prior.length === n;
    const points = rolling ? [prior[0], ...samples] : samples;
    const amplitude = height / 2 - 5;
    const from = amplitude / peak(prior), to = amplitude / peak(samples);
    // Only build two keyframes per sample. SVG interpolates matching cubic
    // commands without a JS frame loop or re-rendering the rest of Overview.
    const initial = slide ? grid(end, step, points.length, 0) : null;
    const final = grid(end, step, points.length, 1);
    const animations: SVGAnimationElement[] = [];
    function tween(el: Element, field: "d" | "transform", to: string, from?: string) {
      const translate = field === "transform";
      el.setAttribute(field, translate ? `translate(0 ${to})` : to);
      if (!from || from === to) return;
      const anim = document.createElementNS("http://www.w3.org/2000/svg", translate ? "animateTransform" : "animate");
      anim.setAttribute("attributeName", field);
      if (translate) anim.setAttribute("type", "translate");
      anim.setAttribute("begin", "indefinite");
      anim.setAttribute("dur", `${SAMPLE_MS}ms`);
      anim.setAttribute("from", translate ? `0 ${from}` : from);
      anim.setAttribute("to", translate ? `0 ${to}` : to);
      el.appendChild(anim);
      anim.beginElement();
      animations.push(anim);
    }
    for (const key of directions) {
      const group = svg.current!.querySelector<SVGGElement>(".traffic-" + key);
      if (!group) continue;
      const values = points.map((p, i) => round(p[key] * (rolling && i === 0 ? from : to)));
      const target = trace(points, values, final);
      const origin = initial && points.map((p, i) =>
        round((i === points.length - 1 ? points[i - 1] : p)[key] * from));
      const source = origin && initial ? trace(points, origin, initial) : null;
      tween(group.querySelector("defs path")!, "d", target.line, source?.line);
      tween(group.querySelector(":scope > path")!, "d", target.area, source?.area);
      const dot = group.querySelector(".traffic-tip");
      if (dot) {
        const index = rolling ? pin + 1 : pin;
        dot.setAttribute("visibility", values[index] > 0 ? "visible" : "hidden");
        tween(dot, "transform", String(values[index]), origin?.[index].toString());
      }
    }
    return () => { for (const animation of animations) animation.remove(); };
  }, [samples, series.stale, n, step, end, height, selected, pin]);
  return (
    <span className="traffic-clip" aria-hidden="true">
      <span className="traffic-layer">
        <svg ref={svg} className="traffic-wave">
          {selected != null && <line x1={x} x2={x} y1="3" y2={height - 3} stroke="var(--ds-text-secondary)" strokeOpacity=".6" />}
          <g transform={`translate(0 ${height / 2})`}>
            {directions.map((direction, k) => {
              if (!samples.some(s => s[direction])) return null;
              const key = id + k;
              return (
                <g key={key} className={k ? "traffic-up" : "traffic-down"} transform={k ? "translate(0 1)" : "translate(0 -1) scale(1 -1)"}>
                  <defs>
                    <path id={key} fill="none" />
                  </defs>
                  <path fill={`url(#${key}area)`} />
                  <WavePaint id={key} end={end} expanded={selected != null} />
                  {(selected != null || !series.stale) && <g className="traffic-tip" fill="currentColor">
                    <circle cx={x} cy={0} r="6" opacity=".18" />
                    <circle cx={x} cy={0} r="3" />
                    <circle cx={x} cy={0} r="1.25" fill="white" />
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
  const count = series.samples.length;
  const point = history ? index : count - 1;
  const down = formatBytes(series.samples[point]?.down ?? 0);
  const up = formatBytes(series.samples[point]?.up ?? 0);
  const canExpand = count >= 2 && series.samples.some(s => s.up || s.down);
  const position = point === count - 1 ? tr("最新采样") : tr("第 {0} / {1} 次采样", point + 1, count);
  const action = history ? tr("收起流量图") : tr("放大流量图，绿色下载，蓝色上传");
  const close = () => { freeze(null); toggle.current?.focus({preventScroll:true}); };

  return (
    <div className="overview-throughput flex min-w-0 flex-1 items-center justify-end gap-4"
      onKeyDown={e => { if (e.key === "Escape" && history) { e.preventDefault(); close(); } }}>
      <button type="button" ref={toggle} className="traffic-chart" title={action}
        disabled={!history && !canExpand} aria-label={action} aria-expanded={!!history}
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
          {!history && series.stale ? tr("等待流量采样") : <>
            <span className="traffic-down">↓</span> {down}/s · <span className="traffic-up">↑</span> {up}/s
          </>}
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
