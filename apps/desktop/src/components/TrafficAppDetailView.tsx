import { memo, useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ArrowLeft, Cpu, Layers, RefreshCw, Terminal } from "lucide-react";
import { api, formatBytes, formatError } from "../api";
import { tr, useLanguage } from "../interface";
import { primaryKey } from "../platform";
import { BreakdownCard, PeriodKpiGrid } from "../pages/traffic/BreakdownCard";
import { HeatmapCard } from "../pages/traffic/HeatmapCard";
import { LiveConnectionsView } from "../pages/traffic/LiveConnectionsView";
import { LiveWaveCard } from "../pages/traffic/LiveWaveCard";
import { historyUnchanged } from "../pages/traffic/logic";
import {
  collapseUserHome,
  pctLabel,
  rovingArrowMove,
  targetId,
  trafficRangeOptions,
  trafficRangeTitle,
  useScrollFloor,
} from "../pages/traffic/shared";
import type {
  TrafficAppDetailSnapshot,
  TrafficAppLiveConnection,
  TrafficAppTarget,
  TrafficLivePoint,
  TrafficRange,
} from "../types";

type ViewMode = "analytics" | "live";

interface Props {
  visible: boolean;
  running: boolean;
  controllerId: string | null;
  hideIp: boolean;
  target: TrafficAppTarget;
  displayName: string;
  iconUrl: string | null;
  range: TrafficRange;
  onRangeChange: (next: TrafficRange) => void;
  onBack: () => void;
  onNotify: (message: string) => void;
}

const EMPTY_LIVE_SERIES: TrafficLivePoint[] = [];
const EMPTY_LIVE_CONNS: TrafficAppLiveConnection[] = [];
const MAX_HERO_ICON_CACHE = 64;
const heroIconCache = new Map<string, string | null>();

function cacheHeroIcon(app: string, uri: string | null) {
  if (!heroIconCache.has(app) && heroIconCache.size >= MAX_HERO_ICON_CACHE) {
    const oldest = heroIconCache.keys().next().value;
    if (oldest !== undefined) heroIconCache.delete(oldest);
  }
  heroIconCache.set(app, uri);
}

export const TrafficAppDetailView = memo(function TrafficAppDetailView({
  visible, running, controllerId, hideIp, target, displayName, iconUrl, range, onRangeChange, onBack, onNotify,
}: Props) {
  const language = useLanguage();
  const tabBaseId = useId();
  const curTargetKey = targetId(target);

  const [lastDetail, setDetail] = useState<TrafficAppDetailSnapshot | null>(null);
  const detail = lastDetail?.controller_id === controllerId ? lastDetail : null;
  const [history, setHistory] = useState<TrafficAppDetailSnapshot | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [viewState, setViewState] = useState<{ targetKey: string; mode: ViewMode }>({
    targetKey: curTargetKey,
    mode: "analytics",
  });
  const [refreshing, setRefreshing] = useState(false);
  const [heroIcon, setHeroIcon] = useState<string | null>(() =>
    target.kind === "app" ? heroIconCache.get(target.name) ?? null : null,
  );
  const [liveState, setLiveState] = useState<{
    targetKey: string;
    loaded: boolean;
    items: TrafficAppLiveConnection[];
  }>({ targetKey: curTargetKey, loaded: false, items: EMPTY_LIVE_CONNS });

  // Synchronously derive viewMode for current target so target switches never fire a stale `live` poll.
  const hasViewTabs = target.kind !== "other";
  const viewMode: ViewMode =
    hasViewTabs && viewState.targetKey === curTargetKey ? viewState.mode : "analytics";
  const includeConnections = hasViewTabs && viewMode === "live";

  const reqGen = useRef(0);
  const controllerRef = useRef(controllerId);
  controllerRef.current = controllerId;
  // Track manual refreshes independently of `reqGen` so background polls never strand `refreshing=true` (T15).
  const manualInFlightRef = useRef(0);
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

  useEffect(() => {
    mountedRef.current = true;
    return () => { mountedRef.current = false; };
  }, []);

  // Reset per-target state and invalidate any in-flight IPC when switching apps.
  useEffect(() => {
    reqGen.current += 1;
    setHistory(null);
    setViewState({ targetKey: curTargetKey, mode: "analytics" });
    viewFloor.reset();
    breakdownFloor.reset();
  }, [curTargetKey, viewFloor.reset, breakdownFloor.reset]);

  // Keep the selected tab and history while discarding the detached controller's live data.
  useEffect(() => {
    reqGen.current += 1;
    setDetail(null);
    setLoadError(null);
    setLiveState({ targetKey: curTargetKey, loaded: false, items: EMPTY_LIVE_CONNS });
  }, [controllerId, curTargetKey]);

  // Upgrade the single opened detail hero icon to 128px @2x Retina on demand (list uses fast 48px).
  useEffect(() => {
    if (target.kind !== "app") {
      setHeroIcon(null);
      return;
    }
    const appName = target.name;
    if (heroIconCache.has(appName)) {
      setHeroIcon(heroIconCache.get(appName) ?? null);
      return;
    }
    setHeroIcon(null);
    let cancelled = false;
    api.getAppIcons([appName], 128).then(icons => {
      const uri = icons[appName] ?? null;
      cacheHeroIcon(appName, uri);
      if (!cancelled && mountedRef.current) setHeroIcon(uri);
    }).catch(() => {});
    return () => { cancelled = true; };
  }, [target]);

  // Invalidate live snapshot when leaving the Live tab or hiding the window (Invariant T16).
  useEffect(() => {
    if (!visible || !includeConnections) {
      setLiveState(prev =>
        prev.loaded || prev.items.length > 0
          ? { targetKey: curTargetKey, loaded: false, items: EMPTY_LIVE_CONNS }
          : prev,
      );
    }
  }, [visible, includeConnections, curTargetKey]);

  useLayoutEffect(viewFloor.restore, [viewMode, viewFloor.restore]);

  const switchViewMode = useCallback((next: ViewMode) => {
    if (next === viewModeRef.current) return;
    viewFloor.lock(false);
    if (next === "live") breakdownFloor.reset();
    setLoadError(null);
    setViewState({ targetKey: targetKeyRef.current, mode: next });
  }, [viewFloor.lock, breakdownFloor.reset]);

  const openLiveView = useCallback(() => switchViewMode("live"), [switchViewMode]);

  const load = useCallback(async (
    targetVal: TrafficAppTarget,
    targetRange: TrafficRange,
    manual = false,
    withConnections = false,
  ) => {
    if (controllerRef.current !== controllerId) return;
    const gen = ++reqGen.current;
    const expectedKey = targetId(targetVal);
    const isCurrent = () =>
      mountedRef.current && gen === reqGen.current && controllerRef.current === controllerId &&
      targetKeyRef.current === expectedKey && rangeRef.current === targetRange;
    if (manual) {
      manualInFlightRef.current += 1;
      setRefreshing(true);
    }
    try {
      const data = await api.getTrafficAppDetail(targetVal, targetRange, manual, withConnections, controllerId);
      if (isCurrent()) {
        if (data.controller_id !== controllerId) throw new Error(tr("流量会话已变化，请重试。"));
        setLoadError(null);
        setDetail(data);
        setHistory(prev => (historyUnchanged(prev, data) ? prev : data));
        if (withConnections) {
          setLiveState({ targetKey: expectedKey, loaded: true, items: data.active_connections });
        }
      }
    } catch (error) {
      if (isCurrent()) {
        const msg = formatError(error);
        if (withConnections) {
          setLiveState({ targetKey: expectedKey, loaded: false, items: EMPTY_LIVE_CONNS });
          setDetail(null);
          setLoadError(msg);
        } else if (manual) onNotify(msg);
        else setLoadError(msg);
      }
    } finally {
      if (manual) {
        manualInFlightRef.current = Math.max(0, manualInFlightRef.current - 1);
        if (mountedRef.current && manualInFlightRef.current === 0) {
          setRefreshing(false);
        }
      }
    }
  }, [controllerId, onNotify]);

  // Single-connection close reloads live list without toggling the global manual refresh spinner.
  const reloadLive = useCallback(() => load(target, rangeRef.current, false, true), [load, target]);

  useEffect(() => {
    if (!visible) return;
    let cancelled = false;
    let timerId: number | undefined;
    const poll = async () => {
      await load(target, range, false, includeConnections);
      if (!cancelled) timerId = window.setTimeout(() => void poll(), running ? 3000 : 15000);
    };
    void poll();
    return () => {
      cancelled = true;
      reqGen.current += 1;
      if (timerId !== undefined) window.clearTimeout(timerId);
    };
  }, [visible, running, target, range, includeConnections, load]);

  useEffect(() => {
    if (!visible) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (
        event.defaultPrevented ||
        event.isComposing ||
        event.keyCode === 229 ||
        document.querySelector('dialog:modal, [role="dialog"], [role="menu"]')
      ) {
        return;
      }
      if (primaryKey(event) && !event.altKey && !event.shiftKey && event.key.toLowerCase() === "f") {
        const input = viewModeRef.current === "live" ? liveSearchRef.current : searchRef.current;
        if (input) { event.preventDefault(); input.focus(); input.select(); }
        return;
      }
      if (event.key === "Escape" && !event.metaKey && !event.ctrlKey && !event.altKey && !event.shiftKey) {
        const active = document.activeElement;
        if (
          active instanceof HTMLInputElement ||
          active instanceof HTMLTextAreaElement ||
          active instanceof HTMLSelectElement ||
          (active instanceof HTMLElement && active.isContentEditable)
        ) {
          return;
        }
        event.preventDefault();
        onBack();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [visible, onBack]);

  const ranges = useMemo(trafficRangeOptions, [language]);
  const displayRange = history?.range ?? range;
  const rangeLabel = trafficRangeTitle(displayRange);

  const liveCount = detail?.live_count ?? 0;
  const liveDirectCount = detail?.live_direct_count ?? 0;
  const liveProxyCount = detail?.live_proxy_count ?? Math.max(0, liveCount - liveDirectCount);
  const liveLoadedForTarget = detail !== null && liveState.targetKey === curTargetKey && liveState.loaded;
  const activeConns = liveLoadedForTarget ? liveState.items : EMPTY_LIVE_CONNS;
  const liveLoading = includeConnections && running && !liveLoadedForTarget;
  const totalBytes = history ? history.upload + history.download : 0;
  const last30dTotal = history ? history.last_30d.upload + history.last_30d.download : 0;
  const resolvedIconUrl = heroIcon ?? iconUrl;

  const subtitleText =
    target.kind === "system"
      ? tr("包含未能关联到具体应用的系统进程与短连接流量")
      : target.kind === "other"
        ? tr("每日排名前 100 之外的长尾应用流量汇总")
        : history?.bundle_path
          ? collapseUserHome(history.bundle_path)
          : tr("按进程路径自动归类的独立应用流量分析");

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
          {resolvedIconUrl
            ? <img src={resolvedIconUrl} alt="" className="tstats-hero-icon" draggable={false} />
            : <span className="tstats-hero-icon-fallback" aria-hidden="true"><FallbackIcon size={28} /></span>}
          <div className="min-w-0 flex-1">
            <h2 tabIndex={-1} className="tstats-hero-title truncate" title={displayName}>{displayName}</h2>
            <p className="tstats-hero-sub truncate" title={subtitleText}>{subtitleText}</p>
            <p className="tstats-hero-meta mono tabular-nums truncate">
              {history
                ? `${tr("近 30 天累计 {0}", formatBytes(last30dTotal))} · ${tr("活跃 {0} 天", history.active_days_30d)}`
                : "\u00A0"}
            </p>
          </div>
        </div>

        <div className="tstats-detail-actions">
          {hasViewTabs && (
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
                    const { next, handled } = rovingArrowMove(e, idx, viewOrder.length, { wrap: true });
                    if (!handled) return;
                    e.preventDefault();
                    if (next === null) return;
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

      {loadError && (!history || includeConnections) && (
        <div role="alert" className="tstats-error-bar hig-card">
          <span className="truncate">{tr("加载应用详情失败")}：{loadError}</span>
          <button
            type="button"
            className="tstats-btn hig-bezel"
            onClick={() => void load(target, range, true, includeConnections)}
          >
            {tr("重试")}
          </button>
        </div>
      )}

      <div
        ref={viewFloor.ref}
        id={`${tabBaseId}-view-panel`}
        role={hasViewTabs ? "tabpanel" : undefined}
        aria-labelledby={hasViewTabs ? `${tabBaseId}-view-${viewMode}` : undefined}
        className="tstats-stack"
        style={viewFloor.style}
      >
        {includeConnections ? (
          !loadError && <LiveConnectionsView
            key={controllerId}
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
            <div className={"tstats-bento-row" + (hasViewTabs ? "" : " tstats-bento-single")}>
              <HeatmapCard visible={visible} targetKey={curTargetKey} history={history} />
              {hasViewTabs && (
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
              )}
            </div>

            <div className="tstats-period-bar">
              <div className="tstats-period-title">
                <h3>{tr("周期统计")}</h3>
                {history?.rank != null && <span className="tstats-pill mono tabular-nums">#{history.rank}</span>}
                {history && history.period_total_bytes > 0 && (
                  <span
                    className="tstats-pill tstats-pill-accent mono tabular-nums"
                    title={tr("占同期总流量 {0}", pctLabel(totalBytes, history.period_total_bytes))}
                  >
                    {pctLabel(totalBytes, history.period_total_bytes)}
                  </span>
                )}
              </div>
              <div className="tstats-seg" role="group" aria-label={tr("应用详情时间范围")}>
                {ranges.map(([id, label]) => (
                  <button
                    key={id}
                    type="button"
                    aria-pressed={range === id}
                    onClick={() => { breakdownFloor.lock(false); onRangeChange(id); }}
                  >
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
