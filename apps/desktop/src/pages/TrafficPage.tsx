import { memo, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import {
  BarChart3,
  ChevronRight,
  Cpu,
  Layers,
  RefreshCw,
  Terminal,
  Trash2,
} from "lucide-react";
import { api, formatBytes, formatError } from "../api";
import { ConfirmSheet } from "../components/ConfirmSheet";
import {
  FilterInput,
  TrafficAppDetailView,
  findScrollContainer,
  rovingArrowIndex,
  useScrollFloor,
} from "../components/TrafficAppDetailView";
import { tr, useLanguage } from "../interface";
import { primaryKey } from "../platform";
import type {
  AppTrafficBucket,
  TrafficAppTarget,
  TrafficRange,
  TrafficStatsSnapshot,
  TrafficTotals,
} from "../types";
import "./traffic.css";

type ChartMode = "7d" | "14d" | "30d";

// Bounded module-level icon cache (`null` = probed, no local .app bundle icon).
const MAX_CLIENT_ICON_CACHE = 512;
const appIconCache = new Map<string, string | null>();
const inFlightIcons = new Set<string>();

function cacheIcon(app: string, uri: string | null) {
  if (!appIconCache.has(app) && appIconCache.size >= MAX_CLIENT_ICON_CACHE) {
    const oldest = appIconCache.keys().next().value;
    if (oldest !== undefined) appIconCache.delete(oldest);
  }
  appIconCache.set(app, uri);
}

interface Props {
  visible: boolean;
  running: boolean;
  hideIp: boolean;
  onNotify: (message: string) => void;
}

function sumTotals(t: TrafficTotals) {
  return t.upload + t.download;
}

interface TrafficRow {
  rowKey: string;
  target: TrafficAppTarget;
  appName: string | null;
  iconKind: "app" | "system" | "other";
  displayName: string;
  upload: number;
  download: number;
  total: number;
  proxy_bytes: number;
  direct_bytes: number;
  connections: number;
  hasUnattributed: boolean;
  muted: boolean;
}

interface SelectedApp {
  rowKey: string;
  target: TrafficAppTarget;
  appName: string | null;
  displayName: string;
}

export const TrafficPage = memo(function TrafficPage({ visible, running, hideIp, onNotify }: Props) {
  const language = useLanguage();
  const [stats, setStats] = useState<TrafficStatsSnapshot | null>(null);
  const [range, setRange] = useState<TrafficRange>("today");
  const [chartMode, setChartMode] = useState<ChartMode>("14d");
  const [activeBarIdx, setActiveBarIdx] = useState<number | null>(null);
  const [query, setQuery] = useState("");
  const [refreshing, setRefreshing] = useState(false);
  const [confirmReset, setConfirmReset] = useState(false);
  const [iconBatchSeq, bumpIcons] = useState(0);
  const [selectedApp, setSelectedApp] = useState<SelectedApp | null>(null);

  // Monotonic generation counter guards against stale async responses overwriting
  // newer range selections or a freshly cleared state (Invariant T7 / I8 / I30).
  const reqGen = useRef(0);
  const resettingRef = useRef(false);
  const rangeRef = useRef(range);
  rangeRef.current = range;
  const searchRef = useRef<HTMLInputElement>(null);
  const chartRef = useRef<HTMLDivElement>(null);
  const barRefs = useRef<(HTMLButtonElement | null)[]>([]);
  const rowBtnRefs = useRef<Map<string, HTMLButtonElement | null>>(new Map());
  const pageRef = useRef<HTMLDivElement>(null);
  const listFloor = useScrollFloor<HTMLDivElement>(visible && selectedApp === null);
  const listScrollTop = useRef(0);
  const returnFocusRowRef = useRef<string | null>(null);
  const mountedRef = useRef(true);
  useEffect(() => {
    mountedRef.current = true;
    return () => { mountedRef.current = false; };
  }, []);

  const openDetail = useCallback((row: TrafficRow) => {
    listScrollTop.current = findScrollContainer(pageRef.current)?.scrollTop ?? 0;
    returnFocusRowRef.current = row.rowKey;
    setSelectedApp({
      rowKey: row.rowKey,
      target: row.target,
      appName: row.appName,
      displayName: row.displayName,
    });
  }, []);

  const closeDetail = useCallback(() => {
    setSelectedApp(null);
  }, []);

  // Restore focus to the app row button after drilling back from detail view.
  useLayoutEffect(() => {
    const page = pageRef.current;
    if (!page || !returnFocusRowRef.current) return;
    const scroller = findScrollContainer(page);
    if (scroller) scroller.scrollTop = selectedApp ? 0 : listScrollTop.current;
    if (selectedApp) {
      page.querySelector<HTMLElement>("h2")?.focus({ preventScroll: true });
      return;
    }
    const key = returnFocusRowRef.current;
    returnFocusRowRef.current = null;
    const btn = rowBtnRefs.current.get(key);
    if (btn && btn.isConnected) {
      btn.focus({ preventScroll: true });
    }
  }, [selectedApp]);

  const load = useCallback(async (targetRange: TrafficRange, manual = false) => {
    if (resettingRef.current && !manual) return;
    const gen = ++reqGen.current;
    if (manual) setRefreshing(true);
    try {
      const data = await api.getTrafficStats(targetRange);
      if (gen === reqGen.current) {
        setStats(data);
      }
    } catch (error) {
      if (manual && gen === reqGen.current) onNotify(formatError(error));
    } finally {
      if (manual && gen === reqGen.current) setRefreshing(false);
    }
  }, [onNotify]);

  useEffect(() => {
    if (!visible || selectedApp !== null) return;
    let cancelled = false;
    let timerId: number | undefined;
    const poll = async () => {
      await load(range, false);
      if (!cancelled) {
        timerId = window.setTimeout(() => void poll(), running ? 3000 : 15000);
      }
    };
    void poll();
    return () => {
      cancelled = true;
      if (timerId !== undefined) window.clearTimeout(timerId);
    };
  }, [visible, running, range, selectedApp, load]);

  // Wire Cmd/Ctrl+F to focus search, guarded by open modals/menus and IME composition (I8).
  useEffect(() => {
    if (!visible || selectedApp !== null) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (
        event.defaultPrevented ||
        !primaryKey(event) ||
        event.altKey ||
        event.shiftKey ||
        event.isComposing ||
        event.keyCode === 229 ||
        event.key.toLowerCase() !== "f" ||
        document.querySelector('dialog:modal, [role="menu"]')
      ) {
        return;
      }
      const input = searchRef.current;
      if (input) {
        event.preventDefault();
        input.focus();
        input.select();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [visible, selectedApp]);

  const handleReset = useCallback(async () => {
    resettingRef.current = true;
    const resetRange = range;
    const gen = ++reqGen.current;
    try {
      const next = await api.resetTrafficStats(resetRange);
      if (gen === reqGen.current && rangeRef.current === resetRange) {
        setStats(next);
      }
      onNotify(tr("已清零流量统计"));
    } finally {
      resettingRef.current = false;
      if (rangeRef.current !== resetRange) {
        void load(rangeRef.current, false);
      }
    }
  }, [range, onNotify, load]);

  const chartPoints = useMemo(() => {
    if (!stats) return [];
    const days = chartMode === "7d" ? 7 : chartMode === "14d" ? 14 : 30;
    return stats.daily_30d.slice(-days).map(p => ({ ...p, shortLabel: p.key.slice(5) }));
  }, [stats, chartMode]);

  const chartMax = useMemo(
    () => Math.max(1, ...chartPoints.map(p => p.upload + p.download)),
    [chartPoints],
  );

  const safeBarIdx = chartPoints.length
    ? Math.min(chartPoints.length - 1, Math.max(0, activeBarIdx ?? chartPoints.length - 1))
    : -1;
  const activeBar = safeBarIdx >= 0 ? chartPoints[safeBarIdx] : null;

  // Unify backend `unknown` and `unattributed` buckets into a single "系统" row in UI,
  // preserving backend T3 conservation invariants untouched.
  const rows = useMemo<TrafficRow[]>(() => {
    const items = stats?.apps ?? [];
    const out: TrafficRow[] = [];
    let systemRow: TrafficRow | null = null;
    for (const item of items as AppTrafficBucket[]) {
      const total = item.upload + item.download;
      if (item.kind.kind === "unknown" || item.kind.kind === "unattributed") {
        if (!systemRow) {
          systemRow = {
            rowKey: "system",
            target: { kind: "system" },
            appName: null,
            iconKind: "system",
            displayName: tr("系统"),
            upload: 0,
            download: 0,
            total: 0,
            proxy_bytes: 0,
            direct_bytes: 0,
            connections: 0,
            hasUnattributed: false,
            muted: true,
          };
        }
        systemRow.upload += item.upload;
        systemRow.download += item.download;
        systemRow.total += total;
        systemRow.proxy_bytes += item.proxy_bytes;
        systemRow.direct_bytes += item.direct_bytes;
        systemRow.connections += item.connections;
        if (item.kind.kind === "unattributed") systemRow.hasUnattributed = true;
      } else if (item.kind.kind === "app") {
        out.push({
          rowKey: `app:${item.kind.name}`,
          target: { kind: "app", name: item.kind.name },
          appName: item.kind.name,
          iconKind: "app",
          displayName: item.kind.name,
          upload: item.upload,
          download: item.download,
          total,
          proxy_bytes: item.proxy_bytes,
          direct_bytes: item.direct_bytes,
          connections: item.connections,
          hasUnattributed: false,
          muted: false,
        });
      } else {
        out.push({
          rowKey: "other",
          target: { kind: "other" },
          appName: null,
          iconKind: "other",
          displayName: tr("其他应用"),
          upload: item.upload,
          download: item.download,
          total,
          proxy_bytes: item.proxy_bytes,
          direct_bytes: item.direct_bytes,
          connections: item.connections,
          hasUnattributed: false,
          muted: true,
        });
      }
    }
    if (systemRow && systemRow.total > 0) out.push(systemRow);
    out.sort((a, b) => b.total - a.total || Number(a.muted) - Number(b.muted) || a.rowKey.localeCompare(b.rowKey));
    return out;
  }, [stats, language]);

  const term = query.trim().toLowerCase();
  const filteredRows = useMemo(
    () => (term ? rows.filter(r => r.displayName.toLowerCase().includes(term)) : rows),
    [rows, term],
  );

  useEffect(() => {
    if (!visible || !rows.length) return;
    const missing: string[] = [];
    for (const r of rows) {
      if (r.appName && !appIconCache.has(r.appName) && !inFlightIcons.has(r.appName)) {
        missing.push(r.appName);
        inFlightIcons.add(r.appName);
        if (missing.length >= 64) break;
      }
    }
    if (!missing.length) return;
    api.getAppIcons(missing).then(icons => {
      for (const app of missing) {
        cacheIcon(app, icons[app] ?? null);
      }
      if (mountedRef.current) bumpIcons(n => n + 1);
    }).catch(() => {}).finally(() => {
      for (const app of missing) inFlightIcons.delete(app);
    });
  }, [visible, rows, iconBatchSeq]);

  const periodTotals = useMemo<TrafficTotals>(() => {
    if (!stats) return { upload: 0, download: 0 };
    switch (stats.range) {
      case "today": return stats.today;
      case "last_3d": return stats.last_3d;
      case "last_7d": return stats.last_7d;
      case "last_14d": return stats.last_14d;
      case "last_30d": return stats.last_30d;
      case "all": return stats.lifetime;
    }
  }, [stats]);

  // Backend guarantees sum(apps) <= periodTotals (Invariant T3).
  const denomBytes = sumTotals(periodTotals);
  const hasAnyData = stats ? sumTotals(stats.lifetime) > 0 : false;
  const loading = stats === null;

  // Non-interactive KPI summary cards in canonical order: Today / 3d / 7d / 14d / 30d.
  const kpis: { key: TrafficRange; label: string; totals: TrafficTotals; foot?: string }[] = [
    {
      key: "today",
      label: tr("今日流量"),
      totals: stats?.today ?? { upload: 0, download: 0 },
      foot: stats && sumTotals(stats.session) > 0
        ? tr("本次会话 {0}", formatBytes(sumTotals(stats.session)))
        : (running ? tr("实时累计中") : tr("等待代理启动")),
    },
    {
      key: "last_3d",
      label: tr("近 3 天"),
      totals: stats?.last_3d ?? { upload: 0, download: 0 },
      foot: tr("含今日"),
    },
    {
      key: "last_7d",
      label: tr("近 7 天"),
      totals: stats?.last_7d ?? { upload: 0, download: 0 },
      foot: tr("含今日"),
    },
    {
      key: "last_14d",
      label: tr("近 14 天"),
      totals: stats?.last_14d ?? { upload: 0, download: 0 },
      foot: tr("含今日"),
    },
    {
      key: "last_30d",
      label: tr("近 30 天"),
      totals: stats?.last_30d ?? { upload: 0, download: 0 },
      foot: tr("最多保留 30 天"),
    },
  ];

  const ranges: readonly [TrafficRange, string][] = [
    ["today", tr("今日")],
    ["last_3d", tr("近 3 天")],
    ["last_7d", tr("近 7 天")],
    ["last_14d", tr("近 14 天")],
    ["last_30d", tr("近 30 天")],
  ];

  const handleBarKeyDown = (event: React.KeyboardEvent<HTMLButtonElement>, index: number) => {
    const next = rovingArrowIndex(event, index, chartPoints.length);
    if (next === null) return;
    event.preventDefault();
    setActiveBarIdx(next);
    barRefs.current[next]?.focus({ preventScroll: true });
  };

  if (selectedApp) {
    const selectedDisplayName =
      selectedApp.target.kind === "system"
        ? tr("系统")
        : selectedApp.target.kind === "other"
          ? tr("其他应用")
          : selectedApp.displayName;
    const selectedIconUrl = selectedApp.appName ? appIconCache.get(selectedApp.appName) ?? null : null;
    return (
      <div ref={pageRef} className="tstats-page">
        <TrafficAppDetailView
          visible={visible}
          running={running}
          hideIp={hideIp}
          target={selectedApp.target}
          displayName={selectedDisplayName}
          iconUrl={selectedIconUrl}
          range={range}
          onRangeChange={setRange}
          onBack={closeDetail}
          onNotify={onNotify}
        />
      </div>
    );
  }

  return (
    <div ref={pageRef} className="tstats-page">
      <div className="tstats-stack">
          {/* 5 non-interactive KPI summary cards */}
          <section className="tstats-kpi-grid" aria-label={tr("流量统计汇总")}>
            {kpis.map(kpi => (
              <div key={kpi.key} className="tstats-kpi hig-card">
                <span className="tstats-kpi-label">{kpi.label}</span>
                <span className="tstats-kpi-value mono tabular-nums">
                  {loading ? "—" : formatBytes(sumTotals(kpi.totals))}
                </span>
                <span className="tstats-kpi-split mono tabular-nums">
                  <span className="tstats-down">↓ {loading ? "—" : formatBytes(kpi.totals.download)}</span>
                  <span className="tstats-up">↑ {loading ? "—" : formatBytes(kpi.totals.upload)}</span>
                </span>
                {kpi.foot && <span className="tstats-kpi-foot truncate">{kpi.foot}</span>}
              </div>
            ))}
          </section>

          {/* Trend Bar Chart with roving tabindex */}
          <section className="tstats-card hig-card">
            <div className="tstats-chart-head">
              <h3>{tr("流量趋势")}</h3>
              <div className="tstats-seg" role="group" aria-label={tr("趋势粒度")}>
                {([
                  ["7d", tr("近 7 天")],
                  ["14d", tr("近 14 天")],
                  ["30d", tr("近 30 天")],
                ] as const).map(([id, label]) => (
                  <button
                    key={id}
                    type="button"
                    aria-pressed={chartMode === id}
                    onClick={() => { setChartMode(id); setActiveBarIdx(null); }}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>
            <p aria-live="polite" className="tstats-chart-readout tstats-muted mono tabular-nums">
              {activeBar ? (
                <>
                  {activeBar.key} · {tr("合计")} {formatBytes(activeBar.upload + activeBar.download)}
                  {" · "}
                  <span className="tstats-down">↓ {formatBytes(activeBar.download)}</span>
                  {" · "}
                  <span className="tstats-up">↑ {formatBytes(activeBar.upload)}</span>
                </>
              ) : (
                "\u00A0"
              )}
            </p>

            {chartPoints.length === 0 ? (
              <div className="tstats-muted py-6 text-center">{tr("暂无历史趋势数据")}</div>
            ) : (
              <div
                ref={chartRef}
                className="tstats-chart"
                onMouseLeave={() => {
                  if (!chartRef.current?.contains(document.activeElement)) {
                    setActiveBarIdx(null);
                  }
                }}
              >
                <div className="tstats-bars" data-mode={chartMode} role="group" aria-label={tr("流量趋势")}>
                  {chartPoints.map((pt, idx) => {
                    const total = pt.upload + pt.download;
                    const downPct = total > 0 ? (pt.download / chartMax) * 100 : 0;
                    const upPct = total > 0 ? (pt.upload / chartMax) * 100 : 0;
                    const isActive = idx === safeBarIdx;
                    const showTick =
                      chartPoints.length <= 14 ||
                      idx === 0 ||
                      idx === chartPoints.length - 1 ||
                      idx % 5 === 0;
                    return (
                      <button
                        key={pt.key}
                        ref={el => { barRefs.current[idx] = el; }}
                        type="button"
                        tabIndex={isActive ? 0 : -1}
                        aria-pressed={isActive}
                        className={"tstats-bar-col" + (isActive ? " is-active" : "")}
                        onMouseEnter={() => setActiveBarIdx(idx)}
                        onFocus={() => setActiveBarIdx(idx)}
                        onClick={() => setActiveBarIdx(idx)}
                        onKeyDown={e => handleBarKeyDown(e, idx)}
                        aria-label={`${pt.key}: ${formatBytes(total)}, ↓ ${formatBytes(pt.download)}, ↑ ${formatBytes(pt.upload)}`}
                      >
                        <span className="tstats-bar-track">
                          {total > 0 ? (
                            <span
                              className="tstats-bar-stack"
                              style={{ height: `${Math.max(4, downPct + upPct)}%` }}
                            >
                              {pt.upload > 0 && (
                                <span
                                  className="tstats-bar-up"
                                  style={{ height: `${(pt.upload / total) * 100}%` }}
                                />
                              )}
                              {pt.download > 0 && (
                                <span
                                  className="tstats-bar-down"
                                  style={{ height: `${(pt.download / total) * 100}%` }}
                                />
                              )}
                            </span>
                          ) : (
                            <span className="tstats-bar-zero" />
                          )}
                        </span>
                        <span className="tstats-bar-tick mono">{showTick ? pt.shortLabel : ""}</span>
                      </button>
                    );
                  })}
                </div>
                <div className="tstats-legend">
                  <span><i className="tstats-dot-down" />{tr("下载")}</span>
                  <span><i className="tstats-dot-up" />{tr("上传")}</span>
                </div>
              </div>
            )}
          </section>

          {/* Canonical Range Control + Search + Actions */}
          <div className="tstats-tools">
            <div className="tstats-seg" role="group" aria-label={tr("应用统计时间范围")}>
              {ranges.map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  aria-pressed={range === id}
                  onClick={() => { listFloor.lock(); setRange(id); }}
                >
                  {label}
                </button>
              ))}
            </div>
            <span className="tstats-count">
              {filteredRows.length !== rows.length && <>{filteredRows.length} / </>}
              {rows.length} {tr("项")}
            </span>
            <FilterInput
              inputRef={searchRef}
              value={query}
              onChange={v => { listFloor.lock(); setQuery(v); }}
              placeholder={tr("搜索应用或进程")}
              title={tr("在当前列表中查找 (⌘F)")}
            />
            <button
              type="button"
              className="tstats-btn hig-bezel"
              disabled={refreshing}
              onClick={() => void load(range, true)}
              title={tr("立即刷新流量统计")}
            >
              <RefreshCw className={"h-3.5 w-3.5" + (refreshing ? " animate-spin" : "")} />
              {tr("刷新")}
            </button>
            <button
              type="button"
              className="tstats-btn hig-bezel tstats-danger"
              disabled={!hasAnyData}
              onClick={() => setConfirmReset(true)}
            >
              <Trash2 className="h-3.5 w-3.5" />
              {tr("清零统计…")}
            </button>
          </div>

          {/* Per-App Breakdown Table */}
          <div ref={listFloor.ref} className="tstats-table-card hig-card" style={listFloor.style}>
            <table className="tstats-app-table" aria-label={tr("应用流量排行")}>
              <thead>
                <tr>
                  <th scope="col">{tr("应用")}</th>
                  <th scope="col">{tr("占比")}</th>
                  <th scope="col" className="tstats-route-col">{tr("代理 / 直连")}</th>
                  <th scope="col">{tr("上传 / 下载")}</th>
                  <th scope="col">{tr("合计")}</th>
                </tr>
              </thead>
              <tbody>
                {filteredRows.map(row => {
                  const sharePct = denomBytes > 0 ? Math.min(100, (row.total / denomBytes) * 100) : 0;
                  const routedSum = row.proxy_bytes + row.direct_bytes;
                  const unattrBytes = row.hasUnattributed ? Math.max(0, row.total - routedSum) : 0;
                  const barBase = row.hasUnattributed ? Math.max(row.total, routedSum) : routedSum;
                  const proxyPct = barBase > 0 ? (row.proxy_bytes / barBase) * 100 : 0;
                  const directPct = barBase > 0 ? (row.direct_bytes / barBase) * 100 : 0;
                  const unattrPct = row.hasUnattributed && barBase > routedSum
                    ? ((barBase - routedSum) / barBase) * 100
                    : 0;
                  const iconUrl = row.appName ? appIconCache.get(row.appName) : null;
                  return (
                    <tr
                      key={row.rowKey}
                      className={"tstats-clickable-row" + (row.muted ? " tstats-muted" : "")}
                      onClick={e => {
                        if (
                          (e.target as HTMLElement).closest("button") ||
                          !(window.getSelection()?.isCollapsed ?? true)
                        ) {
                          return;
                        }
                        openDetail(row);
                      }}
                    >
                      <th scope="row" className="font-normal">
                        <button
                          ref={el => {
                            if (el) rowBtnRefs.current.set(row.rowKey, el);
                            else rowBtnRefs.current.delete(row.rowKey);
                          }}
                          type="button"
                          className="tstats-row-trigger"
                          aria-label={tr("查看 {0} 的流量详情", row.displayName)}
                          onClick={() => openDetail(row)}
                        >
                          <div className="tstats-app-cell">
                            {iconUrl ? (
                              <img src={iconUrl} alt="" className="tstats-app-icon" draggable={false} />
                            ) : (
                              <span className="tstats-app-fallback" aria-hidden="true">
                                {row.iconKind === "system" ? (
                                  <Cpu size={14} />
                                ) : row.iconKind === "other" ? (
                                  <Layers size={14} />
                                ) : (
                                  <Terminal size={14} />
                                )}
                              </span>
                            )}
                            <div className="min-w-0 flex-1">
                              <div className="truncate font-medium" title={row.displayName}>
                                {row.displayName}
                              </div>
                              {row.connections > 0 ? (
                                <div className="tstats-muted text-[11px] tabular-nums">
                                  {tr("{0} 次连接", row.connections)}
                                </div>
                              ) : row.iconKind === "system" && (
                                <div className="tstats-muted text-[11px]">
                                  {tr("系统进程与短连接")}
                                </div>
                              )}
                            </div>
                          </div>
                        </button>
                      </th>
                      <td>
                        <div className="tstats-share">
                          <span className="tstats-share-bar" aria-hidden="true">
                            {row.hasUnattributed && routedSum === 0 ? (
                              <span
                                className="tstats-share-muted"
                                style={{ width: `${Math.max(2, sharePct)}%` }}
                              />
                            ) : (
                              <span
                                className="tstats-share-fill"
                                style={{ width: `${Math.max(2, sharePct)}%` }}
                              >
                                {row.proxy_bytes > 0 && (
                                  <span className="tstats-share-proxy" style={{ width: `${proxyPct}%` }} />
                                )}
                                {row.direct_bytes > 0 && (
                                  <span className="tstats-share-direct" style={{ width: `${directPct}%` }} />
                                )}
                                {unattrPct > 0 && (
                                  <span className="tstats-share-muted" style={{ width: `${unattrPct}%` }} />
                                )}
                              </span>
                            )}
                          </span>
                          <span className="mono text-[11px] tabular-nums">
                            {sharePct >= 0.1 ? `${sharePct.toFixed(1)}%` : "<0.1%"}
                          </span>
                        </div>
                      </td>
                      <td className="tstats-route-col mono text-[11px] tabular-nums">
                        {row.hasUnattributed && routedSum === 0 ? (
                          <span className="tstats-muted">—</span>
                        ) : (
                          <>
                            <div className="truncate">
                              <span className="tstats-up">{tr("代理")}</span> {formatBytes(row.proxy_bytes)}
                            </div>
                            <div className="truncate">
                              <span className="tstats-down">{tr("直连")}</span> {formatBytes(row.direct_bytes)}
                            </div>
                            {unattrBytes > 0 && (
                              <div className="tstats-muted truncate">
                                {tr("未归属")} {formatBytes(unattrBytes)}
                              </div>
                            )}
                          </>
                        )}
                      </td>
                      <td className="tstats-num mono tabular-nums">
                        <div>↑ {formatBytes(row.upload)}</div>
                        <div>↓ {formatBytes(row.download)}</div>
                      </td>
                      <td className="tstats-num mono font-medium tabular-nums">
                        <span className="tstats-total-cell">
                          <span>{formatBytes(row.total)}</span>
                          <ChevronRight className="tstats-row-chevron" size={14} aria-hidden="true" />
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            {!filteredRows.length && (
              <div role="status" className="tstats-empty">
                <BarChart3 />
                <span>
                  {loading
                    ? tr("加载工作区中...")
                    : term
                      ? tr("没有匹配的应用记录")
                      : hasAnyData
                        ? tr("当前时间范围暂无流量记录")
                        : tr("暂无流量统计记录")}
                </span>
                {!loading && (
                  <p>
                    {term
                      ? tr("尝试更换搜索关键词或切换时间范围。")
                      : running
                        ? tr("正在自动累计经过内核的全部流量，产生网络请求后会在此显示每个应用的明细。")
                        : tr("启动代理或开启 TUN 后，系统将按应用累计流量，数据最多保留 30 天。")}
                  </p>
                )}
              </div>
            )}
          </div>
        </div>

      {confirmReset && (
        <ConfirmSheet
          title={tr("清零全部流量统计？")}
          message={tr("将清空已保存的近 30 天流量统计、每日趋势及各应用排行。正在运行中的连接不受影响，之后的新流量将从零重新累计。")}
          action={tr("清零统计")}
          destructive
          onCancel={() => setConfirmReset(false)}
          onConfirm={handleReset}
        />
      )}
    </div>
  );
});
