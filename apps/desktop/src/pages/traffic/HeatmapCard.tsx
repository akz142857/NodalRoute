import { memo, useEffect, useMemo, useRef, useState } from "react";
import { ChevronLeft, ChevronRight } from "lucide-react";
import { formatBytes } from "../../api";
import { tr, useLanguage } from "../../interface";
import type { TrafficAppDetailSnapshot } from "../../types";
import { heatLevel, localYmd, parseYmd, rovingArrowMove } from "./logic";

type TrendGranularity = "daily" | "hourly";

const EN_MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"] as const;
const EN_WD_SHORT = ["S", "M", "T", "W", "T", "F", "S"] as const;
const ZH_WD_SHORT = ["日", "一", "二", "三", "四", "五", "六"] as const;
const EN_WD = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"] as const;
const ZH_WD = ["周日", "周一", "周二", "周三", "周四", "周五", "周六"] as const;

const formatHourRange = (h: number) => {
  const s = String(h).padStart(2, "0");
  return `${s}:00–${s}:59`;
};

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

export const HeatmapCard = memo(function HeatmapCard({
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
  const [clock, setClock] = useState(() => ({ day: localYmd(), hour: new Date().getHours() }));
  const matrixRef = useRef<HTMLDivElement>(null);
  const cellRefs = useRef<(HTMLButtonElement | null)[]>([]);

  useEffect(() => {
    setGranularity("daily");
    setActiveIdx(null);
    setMonthCursor(null);
  }, [targetKey]);

  // Keep current-hour highlight advancing across hour/day boundaries even when `history` is frozen.
  useEffect(() => {
    if (!visible || granularity !== "hourly") return;
    const syncClock = () => {
      const now = new Date();
      const day = localYmd(now);
      const hour = now.getHours();
      setClock(prev => (prev.day === day && prev.hour === hour ? prev : { day, hour }));
    };
    syncClock();
    const id = window.setInterval(syncClock, 30_000);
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

  const activeMonthIdx = Math.min(
    calendarMeta.months.length - 1,
    Math.max(0, monthCursor ?? calendarMeta.months.length - 1),
  );
  const viewMonth = calendarMeta.months[activeMonthIdx] ?? calendarMeta.today;

  const dailyCells = useMemo<HeatCell[]>(() => {
    if (!history) return [];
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
  }, [history, calendarMeta, viewMonth]);

  const hourlyCells = useMemo<HeatCell[]>(() => {
    if (!history) return [];
    // Only apply future-hour masking when local calendar day matches `history.today_date`.
    // Across a midnight rollover before the next poll, yesterday's hours remain past (not future).
    const sameDay = clock.day === history.today_date;
    return history.today_hourly.map(h => {
      const isFuture = sameDay && h.hour > clock.hour;
      const upload = isFuture ? 0 : h.upload;
      const download = isFuture ? 0 : h.download;
      const label = formatHourRange(h.hour);
      return {
        key: label,
        shortKey: label,
        dow: calendarMeta.today.dow,
        isCurrent: sameDay && h.hour === clock.hour,
        unavailable: isFuture ? "future" : undefined,
        upload,
        download,
        total: upload + download,
      };
    });
  }, [history, calendarMeta.today.dow, clock]);

  const cells = granularity === "hourly" ? hourlyCells : dailyCells;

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
          const { next, handled } = rovingArrowMove(e, idx, cells.length, { rowStep: granularity === "daily" ? 7 : 6 });
          if (!handled) return;
          e.preventDefault();
          if (next === null) return;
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

      {!history ? (
        <div className="tstats-heat-stage tstats-muted" role="status">{tr("加载中...")}</div>
      ) : !cells.length ? (
        <div className="tstats-heat-stage tstats-muted">{tr("暂无历史趋势数据")}</div>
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

          <div className="tstats-heat-readout">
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
