import { memo, useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import {
  Activity, ArrowLeft, BarChart3, ChevronLeft, ChevronRight, Cpu, Globe, Info, Layers, RefreshCw, Search, Server, Shield, Terminal, X,
} from "lucide-react";
import { api, formatBytes, formatError, maskIp, maskNodeName } from "../api";
import { AppleSheet } from "./AppleSheet";
import { tr, useLanguage } from "../interface";
import { scrubIpAddresses } from "../ipPrivacy";
import { connectionRule, endpoint } from "../pages/activity/common";
import { modifier, primaryKey } from "../platform";
import type {
  TrafficAppDetailSnapshot, TrafficAppLiveConnection, TrafficAppTarget, TrafficBreakdownItem, TrafficLivePoint, TrafficRange,
} from "../types";

export function findScrollContainer(el: HTMLElement | null): HTMLElement | null {
  if (!el) return null;
  const explicit = el.closest<HTMLElement>(".workspace-scroll");
  if (explicit) return explicit;
  for (let cur = el.parentElement; cur; cur = cur.parentElement) {
    const oy = getComputedStyle(cur).overflowY;
    if (oy === "auto" || oy === "scroll") return cur;
  }
  return null;
}

/**
 * Prevents the outer scroll container from clamping back toward the top when a tab,
 * range, or filter switch shrinks a card below the current viewport bottom.
 */
export function useScrollFloor<T extends HTMLElement = HTMLElement>(active: boolean) {
  const ref = useRef<T>(null);
  const pendingTop = useRef<number | null>(null);
  const [minHeight, setMinHeight] = useState(0);

  const lock = useCallback(() => {
    const el = ref.current;
    const scroller = findScrollContainer(el);
    if (!el || !scroller) return;
    const st = scroller.scrollTop;
    if (st <= 0) {
      setMinHeight(0);
      pendingTop.current = null;
      return;
    }
    const padBottom = parseFloat(getComputedStyle(scroller).paddingBottom) || 0;
    const topInView = el.getBoundingClientRect().top - scroller.getBoundingClientRect().top;
    const needed = Math.ceil(scroller.clientHeight - topInView - padBottom) + 1;
    pendingTop.current = st;
    setMinHeight(Math.max(0, needed));
  }, []);

  const reset = useCallback(() => {
    pendingTop.current = null;
    setMinHeight(0);
  }, []);

  const restore = useCallback(() => {
    const saved = pendingTop.current;
    if (saved === null) return;
    const scroller = findScrollContainer(ref.current);
    if (scroller && Math.abs(scroller.scrollTop - saved) > 0.5) scroller.scrollTop = saved;
    pendingTop.current = null;
  }, []);

  useLayoutEffect(restore, [minHeight, restore]);

  useEffect(() => {
    if (!active || minHeight === 0) return;
    const scroller = findScrollContainer(ref.current);
    if (!scroller) return;
    const onScroll = () => {
      if (scroller.scrollTop <= 2) setMinHeight(0);
    };
    scroller.addEventListener("scroll", onScroll, { passive: true });
    return () => scroller.removeEventListener("scroll", onScroll);
  }, [active, minHeight]);

  return {
    ref,
    minHeight,
    style: minHeight > 0 ? { minHeight: `${minHeight}px` } : undefined,
    lock,
    reset,
    restore,
  };
}

/** Roving-tabindex keyboard helper supporting 1D wrap lists and 2D grids. */
export function rovingArrowIndex(
  event: React.KeyboardEvent,
  index: number,
  count: number,
  opts: { rowStep?: number; wrap?: boolean } = {},
): number | null {
  if (
    !count ||
    event.metaKey ||
    event.altKey ||
    event.ctrlKey ||
    event.nativeEvent.isComposing ||
    event.keyCode === 229
  ) {
    return null;
  }
  const { rowStep, wrap = false } = opts;
  let next: number | undefined;
  switch (event.key) {
    case "ArrowLeft":
      next = wrap ? (index + count - 1) % count : Math.max(0, index - 1);
      break;
    case "ArrowRight":
      next = wrap ? (index + 1) % count : Math.min(count - 1, index + 1);
      break;
    case "ArrowUp":
      if (rowStep) next = index >= rowStep ? index - rowStep : index;
      break;
    case "ArrowDown":
      if (rowStep) next = index + rowStep < count ? index + rowStep : index;
      break;
    case "Home":
      next = 0;
      break;
    case "End":
      next = count - 1;
      break;
  }
  return next !== undefined && next !== index ? next : null;
}

interface FilterInputProps {
  inputRef: React.RefObject<HTMLInputElement | null>;
  value: string;
  onChange: (next: string) => void;
  placeholder: string;
  title: string;
  ariaLabel?: string;
}

export const FilterInput = memo(function FilterInput({
  inputRef,
  value,
  onChange,
  placeholder,
  title,
  ariaLabel,
}: FilterInputProps) {
  return (
    <div className="tstats-search" title={title}>
      <Search size={14} aria-hidden="true" />
      <input
        ref={inputRef}
        aria-label={ariaLabel ?? placeholder}
        aria-keyshortcuts={`${modifier}+f`}
        placeholder={placeholder}
        value={value}
        onChange={e => onChange(e.target.value)}
        spellCheck={false}
        onKeyDown={e => {
          if (e.key === "Escape" && !e.nativeEvent.isComposing) onChange("");
        }}
      />
      {value && (
        <button
          type="button"
          aria-label={tr("清除搜索")}
          onClick={() => {
            onChange("");
            inputRef.current?.focus({ preventScroll: true });
          }}
        >
          <X size={13} />
        </button>
      )}
    </div>
  );
});

type ViewMode = "analytics" | "live";
type TrendGranularity = "daily" | "hourly";
type DetailTab = "hosts" | "outbounds" | "rules" | "processes";

interface Props {
  visible: boolean;
  running: boolean;
  hideIp: boolean;
  target: TrafficAppTarget;
  displayName: string;
  iconUrl: string | null;
  range: TrafficRange;
  onRangeChange: (next: TrafficRange) => void;
  onBack: () => void;
  onNotify: (message: string) => void;
}

const EN_MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"] as const;
const EN_WD_SHORT = ["S", "M", "T", "W", "T", "F", "S"] as const;
const ZH_WD_SHORT = ["日", "一", "二", "三", "四", "五", "六"] as const;
const EN_WD = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"] as const;
const ZH_WD = ["周日", "周一", "周二", "周三", "周四", "周五", "周六"] as const;
const WAVE_SLOTS = 30;
const WAVE_W = 480;
const WAVE_H = 104;
const WAVE_TOP = 10;
const WAVE_BOT = 6;
const EMPTY_LIVE_SERIES: TrafficLivePoint[] = [];
const EMPTY_LIVE_CONNS: TrafficAppLiveConnection[] = [];

const targetId = (t: TrafficAppTarget) => (t.kind === "app" ? `app:${t.name}` : t.kind);
const formatRate = (bps: number) => `${formatBytes(bps)}/s`;
const formatHourRange = (h: number) => {
  const s = String(h).padStart(2, "0");
  return `${s}:00–${s}:59`;
};
const rawConnRule = (c: TrafficAppLiveConnection) => [c.rule, c.rule_payload].filter(Boolean).join(" ");

function pctLabel(part: number, total: number): string {
  if (total <= 0 || part <= 0) return "0%";
  const pct = (part / total) * 100;
  return pct >= 0.1 ? `${pct.toFixed(1)}%` : "<0.1%";
}

function heatLevel(value: number, max: number): 0 | 1 | 2 | 3 | 4 {
  if (value <= 0 || max <= 0) return 0;
  const r = value / max;
  return r < 0.15 ? 1 : r < 0.45 ? 2 : r < 0.75 ? 3 : 4;
}

function parseYmd(ymd: string) {
  const [y, m, d] = ymd.split("-").map(Number);
  const dt = new Date(y || 2000, (m || 1) - 1, d || 1);
  return { year: y || 2000, month: m || 1, day: d || 1, dow: dt.getDay() };
}

function buildWavePaths(rawValues: number[], maxVal: number) {
  const padCount = Math.max(0, WAVE_SLOTS - rawValues.length);
  const srcStart = Math.max(0, rawValues.length - WAVE_SLOTS);
  const baseY = WAVE_H - WAVE_BOT;
  const spanY = baseY - WAVE_TOP;
  const stepX = WAVE_W / (WAVE_SLOTS - 1);
  let line = "";
  let prevX = 0;
  let prevY = baseY;
  for (let i = 0; i < WAVE_SLOTS; i++) {
    const v = i < padCount ? 0 : rawValues[srcStart + i - padCount];
    const x = Math.round(i * stepX * 100) / 100;
    const y = Math.round((baseY - Math.min(1, Math.max(0, v) / maxVal) * spanY) * 100) / 100;
    line = i === 0 ? `M ${x} ${y}` : `${line} C ${Math.round(((prevX + x) / 2) * 100) / 100} ${prevY}, ${Math.round(((prevX + x) / 2) * 100) / 100} ${y}, ${x} ${y}`;
    prevX = x;
    prevY = y;
  }
  return { line, area: `${line} L ${prevX} ${baseY} L 0 ${baseY} Z` };
}

function historyUnchanged(prev: TrafficAppDetailSnapshot | null, next: TrafficAppDetailSnapshot): boolean {
  return (
    !!prev &&
    prev.today_date === next.today_date &&
    prev.range === next.range &&
    targetId(prev.target) === targetId(next.target) &&
    prev.bundle_path === next.bundle_path &&
    prev.upload === next.upload &&
    prev.download === next.download &&
    prev.proxy_bytes === next.proxy_bytes &&
    prev.direct_bytes === next.direct_bytes &&
    prev.unattributed_bytes === next.unattributed_bytes &&
    prev.tcp_bytes === next.tcp_bytes &&
    prev.udp_bytes === next.udp_bytes &&
    prev.connections === next.connections &&
    prev.period_total_bytes === next.period_total_bytes &&
    prev.rank === next.rank &&
    prev.today.upload === next.today.upload &&
    prev.today.download === next.today.download &&
    prev.last_30d.upload === next.last_30d.upload &&
    prev.last_30d.download === next.last_30d.download
  );
}

interface HeatCell {
  key: string;
  shortKey: string;
  dow: number;
  isCurrent: boolean;
  unavailable?: "future" | "expired";
  upload: number;
  download: number;
  total: number;
}

const HeatmapCard = memo(function HeatmapCard({
  visible,
  targetKey,
  history,
}: {
  visible: boolean;
  targetKey: string;
  history: TrafficAppDetailSnapshot | null;
}) {
  const language = useLanguage();
  const [granularity, setGranularity] = useState<TrendGranularity>("daily");
  const [activeIdx, setActiveIdx] = useState<number | null>(null);
  const [monthCursor, setMonthCursor] = useState<number | null>(null);
  const [nowHour, setNowHour] = useState(() => new Date().getHours());
  const matrixRef = useRef<HTMLDivElement>(null);
  const cellRefs = useRef<(HTMLButtonElement | null)[]>([]);

  useEffect(() => {
    setGranularity("daily");
    setActiveIdx(null);
    setMonthCursor(null);
  }, [targetKey]);

  // Keep current-hour highlight advancing across hour boundaries even when `history` is frozen.
  useEffect(() => {
    if (!visible || granularity !== "hourly") return;
    const syncHour = () => setNowHour(new Date().getHours());
    syncHour();
    const id = window.setInterval(syncHour, 30_000);
    return () => window.clearInterval(id);
  }, [visible, granularity]);

  const wdShort = language === "en" ? EN_WD_SHORT : ZH_WD_SHORT;
  const wdNames = language === "en" ? EN_WD : ZH_WD;

  const calendarMeta = useMemo(() => {
    const now = new Date();
    const points = history?.daily_30d ?? [];
    const earliestKey = points[0]?.key ?? "";
    const latestKey = points[points.length - 1]?.key ?? "";
    const today = latestKey
      ? parseYmd(latestKey)
      : { year: now.getFullYear(), month: now.getMonth() + 1, day: now.getDate(), dow: now.getDay() };
    const seenMonths = new Set<string>();
    const months: { year: number; month: number }[] = [];
    for (const p of points) {
      const ym = p.key.slice(0, 7);
      if (!seenMonths.has(ym)) {
        seenMonths.add(ym);
        const parsed = parseYmd(p.key);
        months.push({ year: parsed.year, month: parsed.month });
      }
    }
    if (!months.length) months.push({ year: today.year, month: today.month });
    return { today, earliestKey, latestKey, months };
  }, [history]);

  useEffect(() => {
    setMonthCursor(null);
  }, [calendarMeta.latestKey]);

  const activeMonthIdx = Math.min(
    calendarMeta.months.length - 1,
    Math.max(0, monthCursor ?? calendarMeta.months.length - 1),
  );
  const viewMonth = calendarMeta.months[activeMonthIdx] ?? calendarMeta.today;

  const cells = useMemo<HeatCell[]>(() => {
    if (!history) return [];
    if (granularity === "hourly") {
      return history.today_hourly.map(h => {
        const isFuture = h.hour > nowHour;
        const upload = isFuture ? 0 : h.upload;
        const download = isFuture ? 0 : h.download;
        const label = formatHourRange(h.hour);
        return {
          key: label,
          shortKey: label,
          dow: calendarMeta.today.dow,
          isCurrent: h.hour === nowHour,
          unavailable: isFuture ? "future" : undefined,
          upload,
          download,
          total: upload + download,
        };
      });
    }
    const { year, month } = viewMonth;
    const daysInMonth = new Date(year, month, 0).getDate();
    const dailyMap = new Map(history.daily_30d.map(p => [p.key, p]));
    const mm = String(month).padStart(2, "0");
    return Array.from({ length: daysInMonth }, (_, i) => {
      const d = i + 1;
      const dd = String(d).padStart(2, "0");
      const key = `${year}-${mm}-${dd}`;
      const unavailable: HeatCell["unavailable"] =
        calendarMeta.latestKey && key > calendarMeta.latestKey
          ? "future"
          : calendarMeta.earliestKey && key < calendarMeta.earliestKey
            ? "expired"
            : undefined;
      const pt = unavailable ? undefined : dailyMap.get(key);
      const upload = pt?.upload ?? 0;
      const download = pt?.download ?? 0;
      return {
        key,
        shortKey: `${mm}-${dd}`,
        dow: new Date(year, month - 1, d).getDay(),
        isCurrent: key === calendarMeta.latestKey,
        unavailable,
        upload,
        download,
        total: upload + download,
      };
    });
  }, [history, granularity, nowHour, calendarMeta, viewMonth]);

  // Scale daily intensity across the full 30-day window so adjacent months stay visually comparable.
  const heatMax = useMemo(() => {
    if (granularity === "daily" && history) {
      return history.daily_30d.reduce((m, p) => Math.max(m, p.upload + p.download), 0);
    }
    return cells.reduce((m, c) => (c.unavailable ? m : Math.max(m, c.total)), 0);
  }, [granularity, history, cells]);

  const calendarWeeks = useMemo(() => {
    if (granularity !== "daily" || !cells.length) return [];
    const slots: (number | null)[] = [...Array.from({ length: cells[0].dow }, () => null), ...cells.map((_, i) => i)];
    while (slots.length % 7 !== 0) slots.push(null);
    return Array.from({ length: slots.length / 7 }, (_, r) => ({ key: `w-${r}`, slots: slots.slice(r * 7, r * 7 + 7) }));
  }, [granularity, cells]);
  const hourlyRows = useMemo(
    () => (granularity === "hourly" && cells.length ? ["00", "06", "12", "18"].map((label, r) => ({ label, startIdx: r * 6, items: cells.slice(r * 6, r * 6 + 6) })) : []),
    [granularity, cells],
  );

  const defaultIdx = useMemo(() => {
    const cur = cells.findIndex(c => c.isCurrent);
    if (cur >= 0) return cur;
    for (let i = cells.length - 1; i >= 0; i--) {
      if (!cells[i].unavailable) return i;
    }
    return cells.length - 1;
  }, [cells]);
  const safeIdx = cells.length ? Math.min(cells.length - 1, Math.max(0, activeIdx ?? defaultIdx)) : -1;
  const activeCell = safeIdx >= 0 ? cells[safeIdx] : null;
  const monthLabel = language === "en" ? `${EN_MONTHS[viewMonth.month - 1] ?? ""} ${viewMonth.year}` : `${viewMonth.year}年${viewMonth.month}月`;
  const unavailableLabel = (kind: "future" | "expired") =>
    kind === "expired" ? tr("超出 30 天保留期") : granularity === "daily" ? tr("未到日期") : tr("未到时段");

  const renderDot = (cell: HeatCell, idx: number) => {
    const isActive = idx === safeIdx;
    const prefix = granularity === "daily" ? `${cell.key} (${wdNames[cell.dow]})` : cell.key;
    const aria = cell.unavailable
      ? `${prefix}: ${unavailableLabel(cell.unavailable)}`
      : `${prefix}: ${formatBytes(cell.total)}, ↓ ${formatBytes(cell.download)}, ↑ ${formatBytes(cell.upload)}`;
    return (
      <button
        key={cell.key}
        ref={el => { cellRefs.current[idx] = el; }}
        type="button"
        tabIndex={isActive ? 0 : -1}
        aria-pressed={isActive}
        data-level={cell.unavailable ? 0 : heatLevel(cell.total, heatMax)}
        data-current={cell.isCurrent ? "true" : undefined}
        data-unavailable={cell.unavailable ? "true" : undefined}
        className={"tstats-heat-dot" + (isActive ? " is-active" : "")}
        onMouseEnter={() => setActiveIdx(idx)}
        onFocus={() => setActiveIdx(idx)}
        onClick={() => setActiveIdx(idx)}
        onKeyDown={e => {
          const next = rovingArrowIndex(e, idx, cells.length, { rowStep: granularity === "daily" ? 7 : 6 });
          if (next === null) return;
          e.preventDefault();
          setActiveIdx(next);
          cellRefs.current[next]?.focus({ preventScroll: true });
        }}
        aria-label={aria}
      />
    );
  };

  return (
    <section className="tstats-card tstats-heat-card hig-card">
      <div className="tstats-widget-head">
        <h3>{tr("流量趋势")}</h3>
        <div className="tstats-seg tstats-seg-sm" role="group" aria-label={tr("趋势视图")}>
          {([["daily", tr("按天")], ["hourly", tr("按小时")]] as const).map(([id, label]) => (
            <button key={id} type="button" aria-pressed={granularity === id} onClick={() => { setGranularity(id); setActiveIdx(null); }}>
              {label}
            </button>
          ))}
        </div>
      </div>

      {!cells.length ? (
        <div className="tstats-muted py-8 text-center">{tr("暂无历史趋势数据")}</div>
      ) : (
        <>
          <div
            ref={matrixRef}
            className="tstats-heat-stage"
            role="group"
            aria-label={granularity === "hourly" ? tr("24 小时活跃分布") : tr("应用流量趋势")}
            onMouseLeave={() => { if (!matrixRef.current?.contains(document.activeElement)) setActiveIdx(null); }}
          >
            {granularity === "daily" ? (
              <div className="tstats-cal">
                <div className="tstats-cal-week tstats-cal-head" aria-hidden="true">
                  {wdShort.map((wd, i) => <span key={i} className="tstats-cal-wd">{wd}</span>)}
                </div>
                {calendarWeeks.map(w => (
                  <div key={w.key} className="tstats-cal-week">
                    {w.slots.map((idx, col) => idx === null ? <span key={`b-${col}`} className="tstats-heat-blank" aria-hidden="true" /> : renderDot(cells[idx], idx))}
                  </div>
                ))}
              </div>
            ) : (
              <div className="tstats-hour-grid">
                {hourlyRows.map(row => (
                  <div key={row.startIdx} className="tstats-hour-row">
                    <span className="tstats-hour-label mono tabular-nums" aria-hidden="true">{row.label}</span>
                    <div className="tstats-hour-dots">{row.items.map((cell, off) => renderDot(cell, row.startIdx + off))}</div>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="tstats-heat-meta">
            {granularity === "daily" && calendarMeta.months.length > 1 ? (
              <div className="tstats-heat-month-nav">
                <button
                  type="button"
                  disabled={activeMonthIdx <= 0}
                  aria-label={tr("上一月")}
                  onClick={() => { setMonthCursor(Math.max(0, activeMonthIdx - 1)); setActiveIdx(null); }}
                >
                  <ChevronLeft size={12} aria-hidden="true" />
                </button>
                <span className="tstats-muted tabular-nums">{monthLabel}</span>
                <button
                  type="button"
                  disabled={activeMonthIdx >= calendarMeta.months.length - 1}
                  aria-label={tr("下一月")}
                  onClick={() => { setMonthCursor(Math.min(calendarMeta.months.length - 1, activeMonthIdx + 1)); setActiveIdx(null); }}
                >
                  <ChevronRight size={12} aria-hidden="true" />
                </button>
              </div>
            ) : (
              <span className="tstats-muted">{granularity === "daily" ? monthLabel : tr("今日 24 小时")}</span>
            )}
            <div className="tstats-heat-legend" aria-label={tr("活跃强度图例")}>
              <span>{tr("少")}</span>
              {([0, 1, 2, 3, 4] as const).map(lvl => <i key={lvl} className="tstats-heat-swatch" data-level={lvl} aria-hidden="true" />)}
              <span>{tr("多")}</span>
            </div>
          </div>

          <div className="tstats-heat-readout" aria-live="polite">
            {activeCell ? (
              <>
                <div className="tstats-heat-readout-top mono tabular-nums">
                  <span className="truncate">
                    {granularity === "daily"
                      ? `${activeCell.shortKey} ${wdNames[activeCell.dow]}${activeCell.isCurrent ? ` · ${tr("今天")}` : ""}`
                      : `${activeCell.key}${activeCell.isCurrent ? ` · ${tr("当前时段")}` : ""}`}
                  </span>
                  <span className="tstats-heat-readout-val">{activeCell.unavailable ? "—" : formatBytes(activeCell.total)}</span>
                </div>
                <div className="tstats-heat-readout-sub tstats-muted mono tabular-nums">
                  {activeCell.unavailable ? (
                    <span>{unavailableLabel(activeCell.unavailable)}</span>
                  ) : activeCell.total > 0 ? (
                    <>
                      <span className="tstats-down">↓ {formatBytes(activeCell.download)}</span>
                      <span className="tstats-up">↑ {formatBytes(activeCell.upload)}</span>
                    </>
                  ) : (
                    <span>{granularity === "daily" ? tr("当日无流量记录") : tr("该时段无流量记录")}</span>
                  )}
                </div>
              </>
            ) : <span className="tstats-muted">{"\u00A0"}</span>}
          </div>
        </>
      )}
    </section>
  );
});

const LiveWaveCard = memo(function LiveWaveCard({
  gradId, running, canOpenLive, liveDownBps, liveUpBps, liveSeries, liveCount, liveProxyCount, liveDirectCount, onOpenLive,
}: {
  gradId: string; running: boolean; canOpenLive: boolean; liveDownBps: number; liveUpBps: number;
  liveSeries: TrafficLivePoint[]; liveCount: number; liveProxyCount: number; liveDirectCount: number; onOpenLive: () => void;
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
        <span className="tstats-muted text-[11px] truncate">
          {running && wave.hasActivity ? tr("峰值 {0}", formatRate(wave.peak)) : running ? tr("近 90 秒") : tr("代理未运行")}
        </span>
      </div>

      <div className="tstats-wave-box">
        <svg className="tstats-wave-svg" viewBox={`0 0 ${WAVE_W} ${WAVE_H}`} preserveAspectRatio="none" role="img" aria-label={`${tr("实时速率")}: ↓ ${formatRate(liveDownBps)}, ↑ ${formatRate(liveUpBps)}`}>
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
          <path d={wave.down.area} fill={`url(#${gradId}-dn)`} />
          <path d={wave.up.area} fill={`url(#${gradId}-up)`} />
          <path d={wave.down.line} fill="none" stroke="var(--ds-green)" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" vectorEffect="non-scaling-stroke" />
          <path d={wave.up.line} fill="none" stroke="var(--ds-accent)" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" vectorEffect="non-scaling-stroke" />
        </svg>
        {wave.hasActivity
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

const PeriodKpiGrid = memo(function PeriodKpiGrid({ rangeLabel, history }: { rangeLabel: string; history: TrafficAppDetailSnapshot | null }) {
  useLanguage();
  const total = history ? history.upload + history.download : 0;
  const routed = history ? history.proxy_bytes + history.direct_bytes : 0;
  const proto = history ? history.tcp_bytes + history.udp_bytes : 0;
  const udpDom = !!history && history.udp_bytes > history.tcp_bytes;
  const cards = [
    {
      label: rangeLabel,
      value: history ? formatBytes(total) : "—",
      split: (
        <>
          <span className="tstats-down">↓ {history ? formatBytes(history.download) : "—"}</span>
          <span className="tstats-up">↑ {history ? formatBytes(history.upload) : "—"}</span>
        </>
      ),
      foot: !history ? tr("加载中...") : history.period_total_bytes > 0 ? tr("占同期总流量 {0}", pctLabel(total, history.period_total_bytes)) : tr("当前时间范围暂无流量"),
    },
    {
      label: tr("代理 / 直连"),
      value: history && routed > 0 ? `${tr("代理")} ${pctLabel(history.proxy_bytes, routed)}` : "—",
      split: (
        <>
          <span className="tstats-up">{tr("代理")} {history ? formatBytes(history.proxy_bytes) : "—"}</span>
          <span className="tstats-down">{tr("直连")} {history ? formatBytes(history.direct_bytes) : "—"}</span>
        </>
      ),
      foot: !history ? "—" : history.unattributed_bytes > 0 ? tr("含未归属短连接 {0}", formatBytes(history.unattributed_bytes)) : routed > 0 ? tr("直连占比 {0}", pctLabel(history.direct_bytes, routed)) : tr("暂无路径明细"),
    },
    {
      label: "TCP / UDP",
      value: history && proto > 0 ? (udpDom ? `UDP ${pctLabel(history.udp_bytes, proto)}` : `TCP ${pctLabel(history.tcp_bytes, proto)}`) : "—",
      split: (
        <>
          <span className="tstats-tcp">TCP {history ? formatBytes(history.tcp_bytes) : "—"}</span>
          <span className="tstats-udp">UDP {history ? formatBytes(history.udp_bytes) : "—"}</span>
        </>
      ),
      foot: !history ? "—" : proto > 0 ? (udpDom ? tr("TCP 占比 {0}", pctLabel(history.tcp_bytes, proto)) : tr("UDP 占比 {0}", pctLabel(history.udp_bytes, proto))) : tr("暂无协议明细"),
    },
    {
      label: tr("连接统计"),
      value: history ? history.connections.toLocaleString() : "—",
      split: <span>{!history || history.connections === 0 ? tr("均次 —") : tr("均次 {0}", formatBytes(Math.round(total / history.connections)))}</span>,
      foot: !history ? "—" : history.connections > 0 ? tr("该周期累计连接") : tr("当前时间范围暂无流量"),
    },
  ];
  return (
    <section className="tstats-detail-kpi-grid" aria-label={tr("应用流量概览")}>
      {cards.map(c => (
        <div key={c.label} className="tstats-kpi hig-card">
          <span className="tstats-kpi-label">{c.label}</span>
          <span className="tstats-kpi-value mono tabular-nums">{c.value}</span>
          <span className="tstats-kpi-split mono tabular-nums">{c.split}</span>
          <span className="tstats-kpi-foot truncate">{c.foot}</span>
        </div>
      ))}
    </section>
  );
});

interface BreakdownRow {
  rowKey: string; primary: string; secondary?: string; titleText: string; searchLower: string;
  upload: number; download: number; total: number; proxy_bytes: number; direct_bytes: number; tcp_bytes: number; udp_bytes: number; connections: number; muted?: boolean;
}

const BreakdownCard = memo(function BreakdownCard({
  tabBaseId, targetKey, showProcesses, hideIp, history, cardRef, cardStyle, onLockScroll, onRestoreScroll, searchRef,
}: {
  tabBaseId: string; targetKey: string; showProcesses: boolean; hideIp: boolean; history: TrafficAppDetailSnapshot | null;
  cardRef: React.RefObject<HTMLElement | null>; cardStyle: React.CSSProperties | undefined;
  onLockScroll: () => void; onRestoreScroll: () => void; searchRef: React.RefObject<HTMLInputElement | null>;
}) {
  const language = useLanguage();
  const [tab, setTab] = useState<DetailTab>("hosts");
  const [query, setQuery] = useState("");
  const tabRefs = useRef<(HTMLButtonElement | null)[]>([]);

  useEffect(() => { setTab("hosts"); setQuery(""); }, [targetKey]);
  useLayoutEffect(onRestoreScroll, [tab, query, onRestoreScroll]);

  const tabs = useMemo(() => {
    const list: { id: DetailTab; label: string; count: number }[] = [
      { id: "hosts", label: tr("目标主机"), count: history?.hosts.length ?? 0 },
      { id: "outbounds", label: tr("出口节点"), count: history?.outbounds.length ?? 0 },
      { id: "rules", label: tr("命中规则"), count: history?.rules.length ?? 0 },
    ];
    if (showProcesses || (history?.processes.length ?? 0) > 0) {
      list.push({ id: "processes", label: tr("子进程"), count: history?.processes.length ?? 0 });
    }
    return list;
  }, [history, showProcesses, language]);

  const activeTab: DetailTab = tabs.some(t => t.id === tab) ? tab : "hosts";

  const rows = useMemo<BreakdownRow[]>(() => {
    if (!history) return [];
    const mapItems = (
      items: TrafficBreakdownItem[], other: TrafficBreakdownItem | null, otherLabel: string,
      fmt: (key: string) => { primary: string; secondary?: string; title: string },
    ): BreakdownRow[] => {
      const out: BreakdownRow[] = items.map(item => {
        const f = fmt(item.key);
        return {
          rowKey: `item:${item.key}`, primary: f.primary, secondary: f.secondary, titleText: f.title,
          searchLower: `${f.primary}\0${f.secondary ?? ""}`.toLowerCase(),
          upload: item.upload, download: item.download, total: item.upload + item.download,
          proxy_bytes: item.proxy_bytes, direct_bytes: item.direct_bytes,
          tcp_bytes: item.tcp_bytes ?? 0, udp_bytes: item.udp_bytes ?? 0, connections: item.connections,
        };
      });
      if (other && other.upload + other.download > 0) {
        out.push({
          rowKey: "other", primary: otherLabel, titleText: otherLabel, searchLower: otherLabel.toLowerCase(),
          upload: other.upload, download: other.download, total: other.upload + other.download,
          proxy_bytes: other.proxy_bytes, direct_bytes: other.direct_bytes,
          tcp_bytes: other.tcp_bytes ?? 0, udp_bytes: other.udp_bytes ?? 0, connections: other.connections, muted: true,
        });
      }
      return out;
    };
    switch (activeTab) {
      case "hosts": return mapItems(history.hosts, history.hosts_other, tr("其余目标主机"), k => { const m = endpoint(k, null, hideIp); return { primary: m, title: m }; });
      case "outbounds": return mapItems(history.outbounds, history.outbounds_other, tr("其余出口节点"), k => { const m = maskNodeName(k, hideIp); return { primary: m, title: m }; });
      case "rules": return mapItems(history.rules, history.rules_other, tr("其余命中规则"), k => {
        const s = scrubIpAddresses(k, hideIp);
        const f = scrubIpAddresses(connectionRule(k), hideIp);
        return { primary: f, secondary: f !== s ? s : undefined, title: s };
      });
      case "processes": return mapItems(history.processes, history.processes_other, tr("其余子进程"), k => ({ primary: k, title: k }));
    }
  }, [history, activeTab, hideIp, language]);

  const term = query.trim().toLowerCase();
  const filtered = useMemo(() => (term ? rows.filter(r => r.searchLower.includes(term)) : rows), [rows, term]);
  const totalBytes = history ? history.upload + history.download : 0;
  const denom = useMemo(() => Math.max(totalBytes, rows.reduce((s, r) => s + r.total, 0)), [rows, totalBytes]);
  const heading = tabs.find(t => t.id === activeTab)?.label ?? tr("目标主机");
  const DimIcon = activeTab === "hosts" ? Globe : activeTab === "outbounds" ? Server : activeTab === "rules" ? Shield : Terminal;
  const selectTab = (next: DetailTab) => { onLockScroll(); setTab(next); setQuery(""); };

  return (
    <section ref={cardRef} className="tstats-table-card hig-card" aria-label={tr("应用明细分析")} style={cardStyle}>
      <div className="tstats-detail-toolbar">
        <div className="tstats-seg" role="tablist" aria-label={tr("明细维度")}>
          {tabs.map((t, idx) => (
            <button
              key={t.id}
              ref={el => { tabRefs.current[idx] = el; }}
              id={`${tabBaseId}-tab-${t.id}`}
              type="button"
              role="tab"
              aria-selected={activeTab === t.id}
              aria-controls={`${tabBaseId}-panel`}
              tabIndex={activeTab === t.id ? 0 : -1}
              onClick={() => selectTab(t.id)}
              onKeyDown={e => {
                const next = rovingArrowIndex(e, idx, tabs.length, { wrap: true });
                if (next === null) return;
                e.preventDefault();
                selectTab(tabs[next].id);
                tabRefs.current[next]?.focus({ preventScroll: true });
              }}
            >
              {t.label}
              {t.count > 0 && <span className="tstats-tab-badge mono tabular-nums">{t.count}</span>}
            </button>
          ))}
        </div>
        <FilterInput inputRef={searchRef} value={query} onChange={v => { onLockScroll(); setQuery(v); }} placeholder={tr("筛选当前明细")} title={tr("在当前明细中查找 (⌘F)")} />
      </div>

      <div id={`${tabBaseId}-panel`} role="tabpanel" aria-labelledby={`${tabBaseId}-tab-${activeTab}`}>
        <table className="tstats-app-table tstats-breakdown-table" aria-label={heading}>
          <thead>
            <tr>
              <th scope="col">{heading}</th>
              <th scope="col">{tr("占比")}</th>
              <th scope="col" className="tstats-route-col">{tr("代理 / 直连")}</th>
              <th scope="col" className="tstats-proto-col">TCP / UDP</th>
              <th scope="col">{tr("上传 / 下载")}</th>
              <th scope="col">{tr("合计")}</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map(row => {
              const rowShare = denom > 0 ? Math.min(100, (row.total / denom) * 100) : 0;
              const routedSum = row.proxy_bytes + row.direct_bytes;
              return (
                <tr key={row.rowKey} className={row.muted ? "tstats-muted" : undefined}>
                  <th scope="row" className="font-normal">
                    <div className="tstats-dim-cell">
                      <span className="tstats-dim-icon" aria-hidden="true"><DimIcon size={13} /></span>
                      <div className="min-w-0 flex-1">
                        <div className={"truncate font-medium" + (activeTab === "hosts" ? " mono" : "")} title={row.titleText}>{row.primary}</div>
                        {row.secondary && <div className="tstats-muted mono truncate text-[10.5px]" title={row.secondary}>{row.secondary}</div>}
                        {row.connections > 0 && <div className="tstats-muted text-[11px] tabular-nums">{tr("{0} 次连接", row.connections)}</div>}
                      </div>
                    </div>
                  </th>
                  <td>
                    <div className="tstats-share">
                      <span className="tstats-share-bar" aria-hidden="true">
                        <span className="tstats-share-fill" style={{ width: `${Math.max(2, rowShare)}%` }}>
                          {row.proxy_bytes > 0 && <span className="tstats-share-proxy" style={{ width: `${routedSum > 0 ? (row.proxy_bytes / routedSum) * 100 : 0}%` }} />}
                          {row.direct_bytes > 0 && <span className="tstats-share-direct" style={{ width: `${routedSum > 0 ? (row.direct_bytes / routedSum) * 100 : 0}%` }} />}
                        </span>
                      </span>
                      <span className="mono text-[11px] tabular-nums">{pctLabel(row.total, denom)}</span>
                    </div>
                  </td>
                  <td className="tstats-route-col mono text-[11px] tabular-nums">
                    <div className="truncate"><span className="tstats-up">{tr("代理")}</span> {formatBytes(row.proxy_bytes)}</div>
                    <div className="truncate"><span className="tstats-down">{tr("直连")}</span> {formatBytes(row.direct_bytes)}</div>
                  </td>
                  <td className="tstats-proto-col mono text-[11px] tabular-nums">
                    {row.tcp_bytes + row.udp_bytes > 0 ? (
                      <>
                        <div className="truncate"><span className="tstats-tcp">TCP</span> {formatBytes(row.tcp_bytes)}</div>
                        <div className="truncate"><span className="tstats-udp">UDP</span> {formatBytes(row.udp_bytes)}</div>
                      </>
                    ) : <span className="tstats-muted">—</span>}
                  </td>
                  <td className="tstats-num mono tabular-nums">
                    <div>↑ {formatBytes(row.upload)}</div>
                    <div>↓ {formatBytes(row.download)}</div>
                  </td>
                  <td className="tstats-num mono font-medium tabular-nums">{formatBytes(row.total)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {!filtered.length && (
          <div role="status" className="tstats-empty">
            <BarChart3 aria-hidden="true" />
            <span>{!history ? tr("加载工作区中...") : term ? tr("没有匹配的明细记录") : totalBytes > 0 ? tr("当前范围暂无此维度的细粒度记录") : tr("当前时间范围暂无流量记录")}</span>
            {history && (
              <p>
                {term ? tr("请尝试更换筛选关键词。") : totalBytes > 0
                  ? tr("主机、出口节点、规则与子进程明细自本次升级后随新流量自动记录；早期历史记录或未归属短连接不含细粒度字段。")
                  : tr("切换到其他时间范围，或等待该应用产生新的网络请求。")}
              </p>
            )}
          </div>
        )}
      </div>
    </section>
  );
});

const LiveConnectionsView = memo(function LiveConnectionsView({
  targetKey, running, hideIp, loading, connections, liveCount, liveDownBps, liveUpBps, liveProxyCount, liveDirectCount, searchRef, onReload, onNotify,
}: {
  targetKey: string; running: boolean; hideIp: boolean; loading: boolean; connections: TrafficAppLiveConnection[];
  liveCount: number; liveDownBps: number; liveUpBps: number; liveProxyCount: number; liveDirectCount: number;
  searchRef: React.RefObject<HTMLInputElement | null>; onReload: () => Promise<void>; onNotify: (msg: string) => void;
}) {
  const language = useLanguage();
  const [liveQuery, setLiveQuery] = useState("");
  const [inspectedConn, setInspectedConn] = useState<TrafficAppLiveConnection | null>(null);
  const [closingId, setClosingId] = useState<string | null>(null);
  const [liveMinHeight, setLiveMinHeight] = useState(0);
  const panelRef = useRef<HTMLDivElement>(null);
  const mountedRef = useRef(true);

  useEffect(() => { mountedRef.current = true; return () => { mountedRef.current = false; }; }, []);
  useEffect(() => { setLiveQuery(""); setInspectedConn(null); setLiveMinHeight(0); }, [targetKey]);
  const term = liveQuery.trim().toLowerCase();
  useEffect(() => { setLiveMinHeight(0); }, [term]);

  const prepared = useMemo(() => {
    const sorted = [...connections].sort((a, b) => (a.start < b.start ? -1 : a.start > b.start ? 1 : a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
    return sorted.map(c => {
      const addr = endpoint(c.host || c.destination_ip, c.destination_port, hideIp);
      const raw = rawConnRule(c);
      const scrubbedRaw = scrubIpAddresses(raw, hideIp);
      const ruleLabel = scrubIpAddresses(connectionRule(raw), hideIp);
      const chains = hideIp ? c.chains.map(ch => maskNodeName(ch, true)) : c.chains;
      const chainText = chains.join(" → ") || "—";
      const procBase = c.process ? c.process.split(/[\\/]/).pop() : "";
      const searchBlob = [addr, maskIp(c.destination_ip, hideIp), c.network, c.process ?? "", scrubbedRaw, ruleLabel, ...chains].join("\0").toLowerCase();
      return { c, addr, scrubbedRaw, ruleLabel, chains, chainText, procBase, searchBlob };
    });
  }, [connections, hideIp, language]);

  const filtered = useMemo(() => (term ? prepared.filter(i => i.searchBlob.includes(term)) : prepared), [prepared, term]);

  useLayoutEffect(() => {
    const h = Math.ceil(panelRef.current?.getBoundingClientRect().height ?? 0);
    if (h > 0) setLiveMinHeight(prev => (h > prev ? h : prev));
  }, [filtered.length]);

  const handleClose = useCallback(async (conn: TrafficAppLiveConnection) => {
    setClosingId(conn.id);
    try {
      await api.closeConnection(conn.id);
      setInspectedConn(prev => (prev?.id === conn.id ? null : prev));
      await onReload();
    } catch (error) { onNotify(formatError(error)); } finally { if (mountedRef.current) setClosingId(null); }
  }, [onNotify, onReload]);

  const handleCopy = useCallback(async (conn: TrafficAppLiveConnection) => {
    try {
      await navigator.clipboard.writeText(endpoint(conn.host || conn.destination_ip, conn.destination_port, hideIp));
      onNotify(tr("已复制目标地址"));
    } catch { onNotify(tr("无法访问剪贴板，请在连接详情中手动复制")); }
  }, [hideIp, onNotify]);

  const shownTotal = Math.max(liveCount, connections.length);
  return (
    <>
      <section className="tstats-live-banner hig-card" aria-label={tr("实时速率")}>
        <div className="flex items-center gap-3 min-w-0 flex-wrap">
          <span className="inline-flex items-center gap-2 font-medium">
            <i className={"tstats-live-dot" + (running && shownTotal > 0 ? "" : " is-idle")} aria-hidden="true" />
            {!running ? tr("代理未运行") : shownTotal > 0 ? tr("当前共 {0} 条实时连接", shownTotal) : tr("当前无活跃连接")}
          </span>
          {running && shownTotal > 0 && <span className="tstats-muted mono text-[11px] tabular-nums">{tr("代理")} {liveProxyCount} · {tr("直连")} {liveDirectCount}</span>}
        </div>
        <div className="tstats-live-rates mono tabular-nums">
          <span className="tstats-down">↓ {formatRate(liveDownBps)}</span>
          <span className="tstats-up">↑ {formatRate(liveUpBps)}</span>
        </div>
      </section>

      <section className="tstats-table-card hig-card" aria-label={tr("该应用的实时连接")}>
        <div className="tstats-detail-toolbar">
          <div className="flex items-center gap-2 min-w-0">
            <h3 className="m-0 text-[13px] font-semibold">{tr("实时连接")}</h3>
            <span className="tstats-pill mono tabular-nums">{filtered.length !== shownTotal ? `${filtered.length} / ${shownTotal}` : shownTotal}</span>
          </div>
          <FilterInput inputRef={searchRef} value={liveQuery} onChange={setLiveQuery} placeholder={tr("筛选实时连接")} title={tr("在当前列表中查找 (⌘F)")} />
        </div>

        <div ref={panelRef} className="tstats-live-panel" style={liveMinHeight > 0 ? { minHeight: `${liveMinHeight}px` } : undefined}>
          <table className="tstats-app-table tstats-live-table" aria-label={tr("该应用的实时连接")}>
            <thead>
              <tr>
                <th scope="col">{tr("目标")}</th>
                <th scope="col" className="tstats-route-col">{tr("命中规则")}</th>
                <th scope="col">{tr("策略链")}</th>
                <th scope="col">{tr("流量")}</th>
                <th scope="col">{tr("操作")}</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map(({ c, addr, scrubbedRaw, ruleLabel, chains, chainText, procBase }) => (
                <tr key={c.id}>
                  <th scope="row" className="font-normal">
                    <button type="button" className="tstats-conn-target" title={addr} aria-haspopup="dialog" onClick={() => setInspectedConn(c)}>
                      <span className="mono block truncate font-medium">{addr}</span>
                      <span className="tstats-muted block truncate text-[11px]">
                        {c.network ? c.network.toUpperCase() : "—"}{procBase ? ` · ${procBase}` : ""}
                      </span>
                    </button>
                  </th>
                  <td className="tstats-route-col truncate" title={scrubbedRaw}>{ruleLabel}</td>
                  <td className="truncate" title={chainText}>
                    <span className={c.direct ? "tstats-down" : "tstats-up"}>{chains[0] || "—"}</span>
                    {chains.length > 1 && <span className="tstats-muted">{" → "}{chains.slice(1).join(" → ")}</span>}
                  </td>
                  <td className="tstats-num mono tabular-nums">
                    <div>↑ {formatBytes(c.upload)}</div>
                    <div>↓ {formatBytes(c.download)}</div>
                  </td>
                  <td>
                    <div className="tstats-conn-actions">
                      <button type="button" aria-label={tr("查看 {0} 的连接详情", addr)} title={tr("查看连接详情")} onClick={() => setInspectedConn(c)}>
                        <Info size={14} aria-hidden="true" />
                      </button>
                      <button type="button" disabled={closingId === c.id} aria-label={tr("断开 {0}", addr)} title={tr("断开此连接")} onClick={() => void handleClose(c)}>
                        <X size={14} aria-hidden="true" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {!filtered.length && (
            <div role="status" className="tstats-empty">
              <Activity aria-hidden="true" />
              <span>{loading ? tr("加载中...") : term ? tr("没有匹配的实时连接") : running ? tr("该应用当前暂无活跃连接") : tr("内核尚未就绪")}</span>
              {!loading && <p>{term ? tr("请尝试更换筛选关键词。") : running ? tr("该应用发起新连接后会自动显示在这里。") : tr("启动代理或开启 TUN 后可查看该应用的实时连接。")}</p>}
            </div>
          )}
        </div>
      </section>

      {inspectedConn && (
        <AppleSheet
          open
          title={tr("连接详情")}
          subtitle={tr("打开详情时的连接快照")}
          onClose={() => setInspectedConn(null)}
          footer={
            <>
              <button type="button" className="tstats-btn hig-bezel" onClick={() => void handleCopy(inspectedConn)}>{tr("复制目标地址")}</button>
              <button type="button" className="tstats-btn hig-bezel tstats-danger" disabled={closingId === inspectedConn.id} onClick={() => void handleClose(inspectedConn)}>{tr("断开此连接")}</button>
            </>
          }
        >
          <dl className="tstats-facts">
            {[
              [tr("目标"), endpoint(inspectedConn.host || inspectedConn.destination_ip, inspectedConn.destination_port, hideIp)],
              [tr("目标 IP"), maskIp(inspectedConn.destination_ip, hideIp)],
              [tr("协议"), inspectedConn.network.toUpperCase() || "—"],
              [tr("进程"), inspectedConn.process],
              [tr("命中规则"), scrubIpAddresses(rawConnRule(inspectedConn), hideIp)],
              [tr("策略链"), inspectedConn.chains.map(ch => maskNodeName(ch, hideIp)).join(" → ")],
              [tr("实时速率"), `↓ ${formatRate(inspectedConn.down_bps)} / ↑ ${formatRate(inspectedConn.up_bps)}`],
              [tr("上传 / 下载"), `${formatBytes(inspectedConn.upload)} / ${formatBytes(inspectedConn.download)}`],
              [tr("开始时间"), inspectedConn.start],
            ].map(([label, value]) => (
              <div key={label}><dt>{label}</dt><dd className="mono">{value || "—"}</dd></div>
            ))}
          </dl>
        </AppleSheet>
      )}
    </>
  );
});

export const TrafficAppDetailView = memo(function TrafficAppDetailView({
  visible, running, hideIp, target, displayName, iconUrl, range, onRangeChange, onBack, onNotify,
}: Props) {
  const language = useLanguage();
  const tabBaseId = useId();
  const [detail, setDetail] = useState<TrafficAppDetailSnapshot | null>(null);
  const [history, setHistory] = useState<TrafficAppDetailSnapshot | null>(null);
  const [viewMode, setViewMode] = useState<ViewMode>("analytics");
  const [refreshing, setRefreshing] = useState(false);

  const curTargetKey = targetId(target);
  const [liveState, setLiveState] = useState<{
    targetKey: string;
    loaded: boolean;
    items: TrafficAppLiveConnection[];
  }>({ targetKey: curTargetKey, loaded: false, items: EMPTY_LIVE_CONNS });
  const reqGen = useRef(0);
  const rangeRef = useRef(range);
  rangeRef.current = range;
  const targetKeyRef = useRef(curTargetKey);
  targetKeyRef.current = curTargetKey;
  const viewModeRef = useRef(viewMode);
  viewModeRef.current = viewMode;
  const searchRef = useRef<HTMLInputElement>(null);
  const liveSearchRef = useRef<HTMLInputElement>(null);
  const viewTabRefs = useRef<(HTMLButtonElement | null)[]>([]);
  const mountedRef = useRef(true);

  const viewFloor = useScrollFloor<HTMLDivElement>(visible);
  const breakdownFloor = useScrollFloor<HTMLElement>(visible && viewMode === "analytics");

  useEffect(() => { mountedRef.current = true; return () => { mountedRef.current = false; }; }, []);
  useEffect(() => {
    setDetail(null);
    setHistory(null);
    setLiveState({ targetKey: curTargetKey, loaded: false, items: EMPTY_LIVE_CONNS });
    setViewMode("analytics");
    viewFloor.reset();
    breakdownFloor.reset();
  }, [curTargetKey, viewFloor.reset, breakdownFloor.reset]);

  useLayoutEffect(viewFloor.restore, [viewMode, viewFloor.restore]);

  const switchViewMode = useCallback((next: ViewMode) => {
    if (next === viewModeRef.current) return;
    viewFloor.lock();
    if (next === "live") breakdownFloor.reset();
    setViewMode(next);
  }, [viewFloor.lock, breakdownFloor.reset]);
  const openLiveView = useCallback(() => switchViewMode("live"), [switchViewMode]);

  const load = useCallback(async (
    targetVal: TrafficAppTarget,
    targetRange: TrafficRange,
    manual = false,
    includeConnections = false,
  ) => {
    const gen = ++reqGen.current;
    const expectedKey = targetId(targetVal);
    if (manual) setRefreshing(true);
    try {
      const data = await api.getTrafficAppDetail(targetVal, targetRange, manual, includeConnections);
      if (mountedRef.current && gen === reqGen.current && targetKeyRef.current === expectedKey && rangeRef.current === targetRange) {
        setDetail(data);
        // Keep `history` reference frozen across live-only ticks so Heatmap, KPIs, and Breakdown skip re-rendering.
        setHistory(prev => (historyUnchanged(prev, data) ? prev : data));
        if (includeConnections) {
          setLiveState({ targetKey: expectedKey, loaded: true, items: data.active_connections });
        }
      }
    } catch (error) {
      if (manual && mountedRef.current && gen === reqGen.current) onNotify(formatError(error));
    } finally {
      if (manual && mountedRef.current && gen === reqGen.current) setRefreshing(false);
    }
  }, [onNotify]);

  const hasViewTabs = target.kind !== "other";
  const includeConnections = hasViewTabs && viewMode === "live";
  const reloadLive = useCallback(() => load(target, rangeRef.current, true, true), [load, target]);

  useEffect(() => {
    if (!visible) return;
    let cancelled = false;
    let timerId: number | undefined;
    const poll = async () => {
      await load(target, range, false, includeConnections);
      if (!cancelled) timerId = window.setTimeout(() => void poll(), running ? 3000 : 15000);
    };
    void poll();
    return () => { cancelled = true; if (timerId !== undefined) window.clearTimeout(timerId); };
  }, [visible, running, target, range, includeConnections, load]);

  useEffect(() => {
    if (!visible) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.isComposing || event.keyCode === 229 || document.querySelector('dialog:modal, [role="menu"]')) return;
      if (primaryKey(event) && !event.altKey && !event.shiftKey && event.key.toLowerCase() === "f") {
        const input = viewModeRef.current === "live" ? liveSearchRef.current : searchRef.current;
        if (input) { event.preventDefault(); input.focus(); input.select(); }
        return;
      }
      if (event.key === "Escape" && !event.metaKey && !event.ctrlKey && !event.altKey && !event.shiftKey) {
        const active = document.activeElement;
        if (active instanceof HTMLInputElement || active instanceof HTMLTextAreaElement || active instanceof HTMLSelectElement) return;
        event.preventDefault();
        onBack();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [visible, onBack]);

  const ranges: readonly [TrafficRange, string][] = useMemo(
    () => [["today", tr("今日")], ["last_3d", tr("近 3 天")], ["last_7d", tr("近 7 天")], ["last_14d", tr("近 14 天")], ["last_30d", tr("近 30 天")]],
    [language],
  );
  const rangeLabel =
    range === "today" ? tr("今日流量") : range === "last_3d" ? tr("近 3 天流量") : range === "last_7d" ? tr("近 7 天流量") : range === "last_14d" ? tr("近 14 天流量") : tr("近 30 天流量");

  const liveCount = detail?.live_count ?? 0;
  const liveDirectCount = detail?.live_direct_count ?? 0;
  const liveProxyCount = detail?.live_proxy_count ?? Math.max(0, liveCount - liveDirectCount);
  const liveLoadedForTarget = liveState.targetKey === curTargetKey && liveState.loaded;
  const activeConns = liveLoadedForTarget ? liveState.items : EMPTY_LIVE_CONNS;
  const liveLoading = includeConnections && running && !liveLoadedForTarget && liveCount > 0;
  const totalBytes = history ? history.upload + history.download : 0;
  const last30dTotal = history ? history.last_30d.upload + history.last_30d.download : 0;
  const subtitleText =
    target.kind === "system" ? tr("包含未能关联到具体应用的系统进程与短连接流量")
      : target.kind === "other" ? tr("每日排名前 100 之外的长尾应用流量汇总")
        : history?.bundle_path || tr("按进程路径自动归类的独立应用流量分析");

  const FallbackIcon = target.kind === "system" ? Cpu : target.kind === "other" ? Layers : Terminal;
  const viewOrder: readonly ViewMode[] = ["analytics", "live"];

  return (
    <div className="tstats-stack tstats-detail-enter">
      <div className="tstats-back-nav">
        <button type="button" className="tstats-back-link" onClick={onBack}>
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{tr("返回流量统计")}</span>
        </button>
      </div>

      <header className="tstats-hero hig-card">
        <div className="tstats-hero-identity">
          {iconUrl
            ? <img src={iconUrl} alt="" className="tstats-hero-icon" draggable={false} />
            : <span className="tstats-hero-icon-fallback" aria-hidden="true"><FallbackIcon size={28} /></span>}
          <div className="min-w-0 flex-1">
            <h2 tabIndex={-1} className="tstats-hero-title truncate" title={displayName}>{displayName}</h2>
            <p className="tstats-hero-sub truncate" title={subtitleText}>{subtitleText}</p>
            {history && (
              <p className="tstats-hero-meta mono tabular-nums truncate">
                {tr("近 30 天累计 {0}", formatBytes(last30dTotal))} · {tr("活跃 {0} 天", history.active_days_30d)}
              </p>
            )}
          </div>
        </div>

        <div className="tstats-detail-actions">
          {target.kind !== "other" && (
            <div className="tstats-seg" role="tablist" aria-label={tr("详情视图")}>
              {viewOrder.map((mode, idx) => (
                <button
                  key={mode}
                  ref={el => { viewTabRefs.current[idx] = el; }}
                  id={`${tabBaseId}-view-${mode}`}
                  type="button"
                  role="tab"
                  aria-selected={viewMode === mode}
                  aria-controls={`${tabBaseId}-view-panel`}
                  tabIndex={viewMode === mode ? 0 : -1}
                  onClick={() => switchViewMode(mode)}
                  onKeyDown={e => {
                    const next = rovingArrowIndex(e, idx, viewOrder.length, { wrap: true });
                    if (next === null) return;
                    e.preventDefault();
                    switchViewMode(viewOrder[next]);
                    viewTabRefs.current[next]?.focus({ preventScroll: true });
                  }}
                >
                  {mode === "live" ? (
                    <>
                      <i className={"tstats-live-dot mr-1.5" + (running && liveCount > 0 ? "" : " is-idle")} aria-hidden="true" />
                      {tr("实时连接")}
                      <span className="tstats-tab-badge mono tabular-nums">{liveCount}</span>
                    </>
                  ) : tr("流量分析")}
                </button>
              ))}
            </div>
          )}
          <button
            type="button"
            className="tstats-icon-btn hig-bezel"
            disabled={refreshing}
            onClick={() => void load(target, range, true, includeConnections)}
            aria-label={tr("立即刷新应用详情")}
            title={tr("立即刷新应用详情")}
          >
            <RefreshCw className={"h-3.5 w-3.5" + (refreshing ? " animate-spin" : "")} aria-hidden="true" />
          </button>
        </div>
      </header>

      <div
        ref={viewFloor.ref}
        id={`${tabBaseId}-view-panel`}
        role={hasViewTabs ? "tabpanel" : undefined}
        aria-labelledby={hasViewTabs ? `${tabBaseId}-view-${viewMode}` : undefined}
        className="tstats-stack"
        style={viewFloor.style}
      >
        {includeConnections ? (
          <LiveConnectionsView
            targetKey={curTargetKey}
            running={running}
            hideIp={hideIp}
            loading={liveLoading}
            connections={activeConns}
            liveCount={liveCount}
            liveDownBps={detail?.live_down_bps ?? 0}
            liveUpBps={detail?.live_up_bps ?? 0}
            liveProxyCount={liveProxyCount}
            liveDirectCount={liveDirectCount}
            searchRef={liveSearchRef}
            onReload={reloadLive}
            onNotify={onNotify}
          />
        ) : (
          <>
            <div className="tstats-bento-row">
              <HeatmapCard visible={visible} targetKey={curTargetKey} history={history} />
              <LiveWaveCard
                gradId={tabBaseId}
                running={running}
                canOpenLive={hasViewTabs}
                liveDownBps={detail?.live_down_bps ?? 0}
                liveUpBps={detail?.live_up_bps ?? 0}
                liveSeries={detail?.live_series ?? EMPTY_LIVE_SERIES}
                liveCount={liveCount}
                liveProxyCount={liveProxyCount}
                liveDirectCount={liveDirectCount}
                onOpenLive={openLiveView}
              />
            </div>

            <div className="tstats-period-bar">
              <div className="tstats-period-title">
                <h3>{tr("周期统计")}</h3>
                {history?.rank != null && <span className="tstats-pill mono tabular-nums">#{history.rank}</span>}
                {history && history.period_total_bytes > 0 && (
                  <span className="tstats-pill tstats-pill-accent mono tabular-nums" title={tr("占同期总流量 {0}", pctLabel(totalBytes, history.period_total_bytes))}>
                    {pctLabel(totalBytes, history.period_total_bytes)}
                  </span>
                )}
              </div>
              <div className="tstats-seg" role="group" aria-label={tr("应用详情时间范围")}>
                {ranges.map(([id, label]) => (
                  <button key={id} type="button" aria-pressed={range === id} onClick={() => { breakdownFloor.lock(); onRangeChange(id); }}>
                    {label}
                  </button>
                ))}
              </div>
            </div>

            <PeriodKpiGrid rangeLabel={rangeLabel} history={history} />
            <BreakdownCard
              tabBaseId={tabBaseId}
              targetKey={curTargetKey}
              showProcesses={target.kind === "app"}
              hideIp={hideIp}
              history={history}
              cardRef={breakdownFloor.ref}
              cardStyle={breakdownFloor.style}
              onLockScroll={breakdownFloor.lock}
              onRestoreScroll={breakdownFloor.restore}
              searchRef={searchRef}
            />
          </>
        )}
      </div>
    </div>
  );
});
