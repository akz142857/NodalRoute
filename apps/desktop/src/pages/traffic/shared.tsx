import { memo, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { Search, X } from "lucide-react";
import { formatBytes } from "../../api";
import { tr } from "../../interface";
import { endpoint } from "../activity/common";
import { modifier } from "../../platform";
import type { TrafficRange } from "../../types";
import { collapseUserHome, localYmd, pctLabel, rovingArrowMove, targetId } from "./logic";

export { collapseUserHome, localYmd, pctLabel, rovingArrowMove, targetId };

export const TRAFFIC_RANGE_IDS: readonly TrafficRange[] = [
  "today",
  "last_3d",
  "last_7d",
  "last_14d",
  "last_30d",
];

export function trafficRangeOptions(): readonly [TrafficRange, string][] {
  return [
    ["today", tr("今日")],
    ["last_3d", tr("近 3 天")],
    ["last_7d", tr("近 7 天")],
    ["last_14d", tr("近 14 天")],
    ["last_30d", tr("近 30 天")],
  ];
}

export function trafficRangeTitle(range: TrafficRange): string {
  switch (range) {
    case "today": return tr("今日流量");
    case "last_3d": return tr("近 3 天流量");
    case "last_7d": return tr("近 7 天流量");
    case "last_14d": return tr("近 14 天流量");
    default: return tr("近 30 天流量");
  }
}

export const formatRate = (bps: number) => `${formatBytes(bps)}/s`;

export function safeEndpoint(host: string | null | undefined, port: string | number | null | undefined, hideIp: boolean): string {
  const clean = host?.trim();
  if (!clean || clean === "-") return "—";
  return endpoint(clean, port ?? null, hideIp);
}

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
 * Memoizes `style` so `React.memo` consumers never re-render needlessly across live ticks.
 */
export function useScrollFloor<T extends HTMLElement = HTMLElement>(active: boolean) {
  const ref = useRef<T>(null);
  const pendingTop = useRef<number | null>(null);
  const minHeightRef = useRef(0);
  const [minHeight, setMinHeight] = useState(0);

  const lock = useCallback((onlyIfUnlocked = false) => {
    if (onlyIfUnlocked && minHeightRef.current > 0) return;
    const el = ref.current;
    const scroller = findScrollContainer(el);
    if (!el || !scroller) return;
    const st = scroller.scrollTop;
    if (st <= 0) {
      if (minHeightRef.current !== 0) {
        minHeightRef.current = 0;
        setMinHeight(0);
      }
      pendingTop.current = null;
      return;
    }
    const padBottom = parseFloat(getComputedStyle(scroller).paddingBottom) || 0;
    const topInView = el.getBoundingClientRect().top - scroller.getBoundingClientRect().top;
    const needed = Math.max(0, Math.ceil(scroller.clientHeight - topInView - padBottom) + 1);
    pendingTop.current = st;
    if (needed !== minHeightRef.current) {
      minHeightRef.current = needed;
      setMinHeight(needed);
    }
  }, []);

  const reset = useCallback(() => {
    pendingTop.current = null;
    if (minHeightRef.current !== 0) {
      minHeightRef.current = 0;
      setMinHeight(0);
    }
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
      if (scroller.scrollTop <= 2) {
        minHeightRef.current = 0;
        setMinHeight(0);
      }
    };
    scroller.addEventListener("scroll", onScroll, { passive: true });
    return () => scroller.removeEventListener("scroll", onScroll);
  }, [active, minHeight]);

  const style = useMemo<React.CSSProperties | undefined>(
    () => (minHeight > 0 ? { minHeight: `${minHeight}px` } : undefined),
    [minHeight],
  );

  return { ref, minHeight, style, lock, reset, restore };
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
          if (e.key === "Escape" && !e.nativeEvent.isComposing && e.keyCode !== 229) {
            if (value) {
              e.stopPropagation();
              onChange("");
            } else {
              e.currentTarget.blur();
            }
          }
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
          <X size={13} aria-hidden="true" />
        </button>
      )}
    </div>
  );
});

export const ShareBar = memo(function ShareBar({
  total,
  denom,
  proxyBytes,
  directBytes,
  showUnattributed = false,
}: {
  total: number;
  denom: number;
  proxyBytes: number;
  directBytes: number;
  showUnattributed?: boolean;
}) {
  const sharePct = denom > 0 ? Math.min(100, (total / denom) * 100) : 0;
  const routedSum = proxyBytes + directBytes;
  const barBase = showUnattributed ? Math.max(total, routedSum) : routedSum;
  const proxyPct = barBase > 0 ? (proxyBytes / barBase) * 100 : 0;
  const directPct = barBase > 0 ? (directBytes / barBase) * 100 : 0;
  const unattrPct = showUnattributed && barBase > routedSum ? ((barBase - routedSum) / barBase) * 100 : 0;
  const mutedOnly = total > 0 && routedSum === 0;

  return (
    <div className="tstats-share">
      <span className="tstats-share-bar" aria-hidden="true">
        {mutedOnly ? (
          <span className="tstats-share-muted" style={{ width: `${Math.max(2, sharePct)}%` }} />
        ) : total > 0 ? (
          <span className="tstats-share-fill" style={{ width: `${Math.max(2, sharePct)}%` }}>
            {proxyBytes > 0 && <span className="tstats-share-proxy" style={{ width: `${proxyPct}%` }} />}
            {directBytes > 0 && <span className="tstats-share-direct" style={{ width: `${directPct}%` }} />}
            {unattrPct > 0 && <span className="tstats-share-muted" style={{ width: `${unattrPct}%` }} />}
          </span>
        ) : null}
      </span>
      <span className="mono text-[11px] tabular-nums">{pctLabel(total, denom)}</span>
    </div>
  );
});
