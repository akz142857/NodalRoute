import { memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { BarChart3, Cpu, Layers, RefreshCw, Search, Terminal, Trash2, X } from "lucide-react";
import { api, formatBytes, formatError } from "../api";
import { ConfirmSheet } from "../components/ConfirmSheet";
import { tr, useLanguage } from "../interface";
import { modifier, primaryKey } from "../platform";
import type {
  AppTrafficBucket,
  TrafficAppKind,
  TrafficRange,
  TrafficStatsSnapshot,
  TrafficTotals,
} from "../types";
import "./traffic.css";

type ChartMode = "14d" | "30d" | "monthly";

// Bounded module-level icon cache (`null` = probed, no local .app bundle icon).
const MAX_CLIENT_ICON_CACHE = 512;
const appIconCache = new Map<string, string | null>();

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
  onNotify: (message: string) => void;
}

function sumTotals(t: TrafficTotals) {
  return t.upload + t.download;
}

function formatDateBadge(iso: string | null): string | null {
  if (!iso) return null;
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return null;
  const y = parsed.getFullYear();
  const m = String(parsed.getMonth() + 1).padStart(2, "0");
  const d = String(parsed.getDate()).padStart(2, "0");
  return `${y}-${m}-${d}`;
}

function appRowKey(kind: TrafficAppKind): string {
  return kind.kind === "app" ? `app:${kind.name}` : kind.kind;
}

function appDisplayName(kind: TrafficAppKind): string {
  switch (kind.kind) {
    case "app": return kind.name;
    case "unknown": return tr("系统 / 未知进程");
    case "other": return tr("其他应用");
    case "unattributed": return tr("短连接 / 后台未归属");
  }
}

export const TrafficPage = memo(function TrafficPage({ visible, running, onNotify }: Props) {
  useLanguage();
  const [stats, setStats] = useState<TrafficStatsSnapshot | null>(null);
  const [range, setRange] = useState<TrafficRange>("today");
  const [chartMode, setChartMode] = useState<ChartMode>("14d");
  const [activeBarIdx, setActiveBarIdx] = useState<number | null>(null);
  const [query, setQuery] = useState("");
  const [refreshing, setRefreshing] = useState(false);
  const [confirmReset, setConfirmReset] = useState(false);
  const [, bumpIcons] = useState(0);

  // Monotonic generation counter guards against stale async responses overwriting
  // newer range selections or a freshly cleared state (Invariant T7 / I8 / I30).
  const reqGen = useRef(0);
  const resettingRef = useRef(false);
  const rangeRef = useRef(range);
  rangeRef.current = range;
  const searchRef = useRef<HTMLInputElement>(null);
  const chartRef = useRef<HTMLDivElement>(null);
  const barRefs = useRef<(HTMLButtonElement | null)[]>([]);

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
    if (!visible) return;
    void load(range, false);
    const id = window.setInterval(() => void load(range, false), running ? 3000 : 15000);
    return () => window.clearInterval(id);
  }, [visible, running, range, load]);

  // Wire Cmd/Ctrl+F to focus search, guarded by open modals/menus and IME composition (I8).
  useEffect(() => {
    if (!visible) return;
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
  }, [visible]);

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
    if (chartMode === "monthly") {
      return stats.monthly.map(p => ({ ...p, shortLabel: p.key.slice(2) }));
    }
    const slice = chartMode === "14d" ? stats.daily_30d.slice(-14) : stats.daily_30d;
    return slice.map(p => ({ ...p, shortLabel: p.key.slice(5) }));
  }, [stats, chartMode]);

  const chartMax = useMemo(
    () => Math.max(1, ...chartPoints.map(p => p.upload + p.download)),
    [chartPoints],
  );

  const safeBarIdx = chartPoints.length
    ? Math.min(chartPoints.length - 1, Math.max(0, activeBarIdx ?? chartPoints.length - 1))
    : -1;
  const activeBar = safeBarIdx >= 0 ? chartPoints[safeBarIdx] : null;

  const rows = useMemo(() => {
    const items = stats?.apps ?? [];
    return items.map((item: AppTrafficBucket) => ({
      ...item,
      rowKey: appRowKey(item.kind),
      displayName: appDisplayName(item.kind),
      total: item.upload + item.download,
      muted: item.kind.kind !== "app",
    }));
  }, [stats]);

  const term = query.trim().toLowerCase();
  const filteredRows = useMemo(
    () => (term ? rows.filter(r => r.displayName.toLowerCase().includes(term)) : rows),
    [rows, term],
  );

  useEffect(() => {
    if (!visible || !rows.length) return;
    const missing: string[] = [];
    for (const r of rows) {
      if (r.kind.kind === "app" && !appIconCache.has(r.kind.name)) {
        missing.push(r.kind.name);
        if (missing.length >= 64) break;
      }
    }
    if (!missing.length) return;
    let cancelled = false;
    api.getAppIcons(missing).then(icons => {
      if (cancelled) return;
      for (const app of missing) {
        cacheIcon(app, icons[app] ?? null);
      }
      bumpIcons(n => n + 1);
    }).catch(() => {});
    return () => { cancelled = true; };
  }, [visible, rows]);

  const periodTotals = useMemo<TrafficTotals>(() => {
    if (!stats) return { upload: 0, download: 0 };
    switch (range) {
      case "today": return stats.today;
      case "last_7d": return stats.last_7d;
      case "last_30d": return stats.last_30d;
      case "all": return stats.lifetime;
    }
  }, [stats, range]);

  // Backend guarantees sum(apps) <= periodTotals (Invariant T3).
  const denomBytes = sumTotals(periodTotals);
  const sinceDate = formatDateBadge(stats?.first_recorded_at ?? null);
  const hasAnyData = stats ? sumTotals(stats.lifetime) > 0 : false;
  const loading = stats === null;

  // Non-interactive KPI summary cards in canonical order: Today / 7d / 30d / All.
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
      key: "last_7d",
      label: tr("近 7 天"),
      totals: stats?.last_7d ?? { upload: 0, download: 0 },
      foot: tr("含今日"),
    },
    {
      key: "last_30d",
      label: tr("近 30 天"),
      totals: stats?.last_30d ?? { upload: 0, download: 0 },
      foot: tr("含今日"),
    },
    {
      key: "all",
      label: tr("永久累计"),
      totals: stats?.lifetime ?? { upload: 0, download: 0 },
      foot: sinceDate ? tr("自 {0} 起", sinceDate) : tr("永久保留，手动清零"),
    },
  ];

  const ranges: readonly [TrafficRange, string][] = [
    ["today", tr("今日")],
    ["last_7d", tr("近 7 天")],
    ["last_30d", tr("近 30 天")],
    ["all", tr("全部永久")],
  ];

  const handleBarKeyDown = (event: React.KeyboardEvent<HTMLButtonElement>, index: number) => {
    const count = chartPoints.length;
    if (!count || event.metaKey || event.altKey || event.ctrlKey || event.nativeEvent.isComposing || event.keyCode === 229) {
      return;
    }
    const next = {
      ArrowLeft: Math.max(0, index - 1),
      ArrowRight: Math.min(count - 1, index + 1),
      Home: 0,
      End: count - 1,
    }[event.key];
    if (next === undefined || next === index) return;
    event.preventDefault();
    setActiveBarIdx(next);
    barRefs.current[next]?.focus();
  };

  return (
    <div className="traffic-page">
      <div className="traffic-scroll">
        <div className="traffic-stack">
          {/* 4 non-interactive KPI summary cards */}
          <section className="traffic-kpi-grid" aria-label={tr("流量统计汇总")}>
            {kpis.map(kpi => (
              <div key={kpi.key} className="traffic-kpi hig-card">
                <span className="traffic-kpi-label">{kpi.label}</span>
                <span className="traffic-kpi-value mono tabular-nums">
                  {loading ? "—" : formatBytes(sumTotals(kpi.totals))}
                </span>
                <span className="traffic-kpi-split mono tabular-nums">
                  <span className="traffic-down">↓ {loading ? "—" : formatBytes(kpi.totals.download)}</span>
                  <span aria-hidden="true">·</span>
                  <span className="traffic-up">↑ {loading ? "—" : formatBytes(kpi.totals.upload)}</span>
                </span>
                {kpi.foot && <span className="traffic-kpi-foot truncate">{kpi.foot}</span>}
              </div>
            ))}
          </section>

          {/* Trend Bar Chart with roving tabindex */}
          <section className="traffic-card hig-card">
            <div className="traffic-head">
              <div className="min-w-0">
                <h3>{tr("流量趋势")}</h3>
                {activeBar && (
                  <p aria-live="polite" className="traffic-muted mono mt-0.5 text-[11px] tabular-nums">
                    {activeBar.key} · {tr("合计")} {formatBytes(activeBar.upload + activeBar.download)}
                    {" · "}
                    <span className="traffic-down">↓ {formatBytes(activeBar.download)}</span>
                    {" · "}
                    <span className="traffic-up">↑ {formatBytes(activeBar.upload)}</span>
                  </p>
                )}
              </div>
              <div className="traffic-seg" role="group" aria-label={tr("趋势粒度")}>
                {([
                  ["14d", tr("近 14 天")],
                  ["30d", tr("近 30 天")],
                  ["monthly", tr("按月汇总")],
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

            {chartPoints.length === 0 ? (
              <div className="traffic-muted py-6 text-center">{tr("暂无历史趋势数据")}</div>
            ) : (
              <div
                ref={chartRef}
                className="traffic-chart"
                onMouseLeave={() => {
                  if (!chartRef.current?.contains(document.activeElement)) {
                    setActiveBarIdx(null);
                  }
                }}
              >
                <div className="traffic-bars" role="group" aria-label={tr("流量趋势")}>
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
                        className={"traffic-bar-col" + (isActive ? " is-active" : "")}
                        onMouseEnter={() => setActiveBarIdx(idx)}
                        onFocus={() => setActiveBarIdx(idx)}
                        onClick={() => setActiveBarIdx(idx)}
                        onKeyDown={e => handleBarKeyDown(e, idx)}
                        aria-label={`${pt.key}: ${formatBytes(total)}, ↓ ${formatBytes(pt.download)}, ↑ ${formatBytes(pt.upload)}`}
                      >
                        <span className="traffic-bar-track">
                          {total > 0 ? (
                            <span
                              className="traffic-bar-stack"
                              style={{ height: `${Math.max(4, downPct + upPct)}%` }}
                            >
                              {pt.upload > 0 && (
                                <span
                                  className="traffic-bar-up"
                                  style={{ height: `${(pt.upload / total) * 100}%` }}
                                />
                              )}
                              {pt.download > 0 && (
                                <span
                                  className="traffic-bar-down"
                                  style={{ height: `${(pt.download / total) * 100}%` }}
                                />
                              )}
                            </span>
                          ) : (
                            <span className="traffic-bar-zero" />
                          )}
                        </span>
                        <span className="traffic-bar-tick mono">{showTick ? pt.shortLabel : ""}</span>
                      </button>
                    );
                  })}
                </div>
                <div className="traffic-legend">
                  <span><i className="traffic-dot-down" />{tr("下载")}</span>
                  <span><i className="traffic-dot-up" />{tr("上传")}</span>
                </div>
              </div>
            )}
          </section>

          {/* Canonical Range Control + Search + Actions */}
          <div className="traffic-tools">
            <div className="traffic-seg" role="group" aria-label={tr("应用统计时间范围")}>
              {ranges.map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  aria-pressed={range === id}
                  onClick={() => setRange(id)}
                >
                  {label}
                </button>
              ))}
            </div>
            <span className="traffic-count">
              {filteredRows.length !== rows.length && <>{filteredRows.length} / </>}
              {rows.length} {tr("项")}
            </span>
            <div className="traffic-search" title={tr("在当前列表中查找 (⌘F)")}>
              <Search size={14} aria-hidden="true" />
              <input
                ref={searchRef}
                aria-label={tr("搜索应用或进程")}
                aria-keyshortcuts={`${modifier}+f`}
                placeholder={tr("搜索应用或进程")}
                value={query}
                onChange={e => setQuery(e.target.value)}
                spellCheck={false}
                onKeyDown={e => {
                  if (e.key === "Escape" && !e.nativeEvent.isComposing) setQuery("");
                }}
              />
              {query && (
                <button
                  type="button"
                  aria-label={tr("清除搜索")}
                  onClick={() => { setQuery(""); searchRef.current?.focus(); }}
                >
                  <X size={13} />
                </button>
              )}
            </div>
            <button
              type="button"
              className="traffic-btn hig-bezel"
              disabled={refreshing}
              onClick={() => void load(range, true)}
              title={tr("立即刷新流量统计")}
            >
              <RefreshCw className={"h-3.5 w-3.5" + (refreshing ? " animate-spin" : "")} />
              {tr("刷新")}
            </button>
            <button
              type="button"
              className="traffic-btn hig-bezel traffic-danger"
              disabled={!hasAnyData}
              onClick={() => setConfirmReset(true)}
            >
              <Trash2 className="h-3.5 w-3.5" />
              {tr("清零统计…")}
            </button>
          </div>

          {/* Per-App Breakdown Table */}
          <div className="traffic-table-card hig-card">
            <table className="traffic-app-table" aria-label={tr("应用流量排行")}>
              <thead>
                <tr>
                  <th>{tr("应用")}</th>
                  <th>{tr("占比")}</th>
                  <th className="traffic-route-col">{tr("代理 / 直连")}</th>
                  <th>{tr("上传 / 下载")}</th>
                  <th>{tr("合计")}</th>
                </tr>
              </thead>
              <tbody>
                {filteredRows.map(row => {
                  const sharePct = denomBytes > 0 ? (row.total / denomBytes) * 100 : 0;
                  const routedSum = row.proxy_bytes + row.direct_bytes;
                  const proxyPct = routedSum > 0 ? (row.proxy_bytes / routedSum) * 100 : 0;
                  const isUnattributed = row.kind.kind === "unattributed";
                  const iconUrl = row.kind.kind === "app" ? appIconCache.get(row.kind.name) : null;
                  return (
                    <tr key={row.rowKey} className={row.muted ? "traffic-muted" : undefined}>
                      <td>
                        <div className="traffic-app-cell">
                          {iconUrl ? (
                            <img src={iconUrl} alt="" className="traffic-app-icon" draggable={false} />
                          ) : (
                            <span className="traffic-app-fallback" aria-hidden="true">
                              {row.kind.kind === "unknown" ? (
                                <Cpu size={14} />
                              ) : row.kind.kind === "other" || isUnattributed ? (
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
                            {row.connections > 0 && (
                              <div className="traffic-muted text-[11px] tabular-nums">
                                {tr("{0} 次连接", row.connections)}
                              </div>
                            )}
                            {isUnattributed && (
                              <div className="traffic-muted text-[11px]">
                                {tr("短连接或后台期间产生")}
                              </div>
                            )}
                          </div>
                        </div>
                      </td>
                      <td>
                        <div className="traffic-share">
                          <span className="traffic-share-bar" aria-hidden="true">
                            {isUnattributed ? (
                              <span
                                className="traffic-share-muted"
                                style={{ width: `${Math.max(2, sharePct)}%` }}
                              />
                            ) : (
                              <span
                                className="traffic-share-fill"
                                style={{ width: `${Math.max(2, sharePct)}%` }}
                              >
                                {row.proxy_bytes > 0 && (
                                  <span className="traffic-share-proxy" style={{ width: `${proxyPct}%` }} />
                                )}
                                {row.direct_bytes > 0 && (
                                  <span
                                    className="traffic-share-direct"
                                    style={{ width: `${100 - proxyPct}%` }}
                                  />
                                )}
                              </span>
                            )}
                          </span>
                          <span className="mono text-[11px] tabular-nums">
                            {sharePct >= 0.1 ? `${sharePct.toFixed(1)}%` : "<0.1%"}
                          </span>
                        </div>
                      </td>
                      <td className="traffic-route-col mono text-[11px] tabular-nums">
                        {isUnattributed ? (
                          <span className="traffic-muted">—</span>
                        ) : (
                          <>
                            <div className="truncate">
                              <span className="traffic-up">{tr("代理")}</span> {formatBytes(row.proxy_bytes)}
                            </div>
                            <div className="truncate">
                              <span className="traffic-down">{tr("直连")}</span> {formatBytes(row.direct_bytes)}
                            </div>
                          </>
                        )}
                      </td>
                      <td className="traffic-num mono tabular-nums">
                        <div>↑ {formatBytes(row.upload)}</div>
                        <div>↓ {formatBytes(row.download)}</div>
                      </td>
                      <td className="traffic-num mono font-medium tabular-nums">
                        {formatBytes(row.total)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            {!filteredRows.length && (
              <div role="status" className="traffic-empty">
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
                        : tr("启动代理或开启 TUN 后，系统将永久累计全部流量并按应用归类。")}
                  </p>
                )}
              </div>
            )}
          </div>
        </div>
      </div>

      {confirmReset && (
        <ConfirmSheet
          title={tr("清零全部流量统计？")}
          message={tr("将永久清空历史累计总流量、每日/每月趋势及各应用排行。正在运行中的连接不受影响，之后的新流量将从零重新累计。")}
          action={tr("清零统计")}
          destructive
          onCancel={() => setConfirmReset(false)}
          onConfirm={handleReset}
        />
      )}
    </div>
  );
});
