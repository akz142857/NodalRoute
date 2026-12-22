import { memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Activity, Info, X } from "lucide-react";
import { api, formatBytes, formatError, maskIp, maskNodeName } from "../../api";
import { AppleSheet } from "../../components/AppleSheet";
import { tr, useLanguage } from "../../interface";
import { scrubIpAddresses } from "../../ipPrivacy";
import { connectionRule } from "../activity/common";
import type { TrafficAppLiveConnection } from "../../types";
import { compareLiveConnections } from "./logic";
import { FilterInput, formatRate, safeEndpoint } from "./shared";

const rawConnRule = (c: TrafficAppLiveConnection) => [c.rule, c.rule_payload].filter(Boolean).join(" ");

const sameChains = (a: string[], b: string[]) => a.length === b.length && a.every((v, i) => v === b[i]);

interface LiveRowProps {
  c: TrafficAppLiveConnection;
  hideIp: boolean;
  closing: boolean;
  language: string;
  onInspect: (c: TrafficAppLiveConnection) => void;
  onClose: (c: TrafficAppLiveConnection) => void;
}

const LiveConnRow = memo(
  function LiveConnRow({ c, hideIp, closing, onInspect, onClose }: LiveRowProps) {
    const addr = safeEndpoint(c.host || c.destination_ip, c.destination_port, hideIp);
    const raw = rawConnRule(c);
    const scrubbedRaw = scrubIpAddresses(raw, hideIp);
    const ruleLabel = scrubIpAddresses(connectionRule(raw), hideIp);
    const chains = hideIp ? c.chains.map(ch => maskNodeName(ch, true)) : c.chains;
    const chainText = chains.join(" → ") || "—";
    const procBase = c.process ? scrubIpAddresses(c.process.split(/[\\/]/).pop() ?? "", hideIp) : "";

    return (
      <tr>
        <th scope="row" className="font-normal">
          <button type="button" className="tstats-conn-target" title={addr} aria-haspopup="dialog" onClick={() => onInspect(c)}>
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
            <button type="button" aria-label={tr("查看 {0} 的连接详情", addr)} title={tr("查看连接详情")} onClick={() => onInspect(c)}>
              <Info size={14} aria-hidden="true" />
            </button>
            <button type="button" disabled={closing} aria-label={tr("断开 {0}", addr)} title={tr("断开此连接")} onClick={() => onClose(c)}>
              <X size={14} aria-hidden="true" />
            </button>
          </div>
        </td>
      </tr>
    );
  },
  (a, b) =>
    a.hideIp === b.hideIp &&
    a.closing === b.closing &&
    a.language === b.language &&
    a.onInspect === b.onInspect &&
    a.onClose === b.onClose &&
    a.c.id === b.c.id &&
    a.c.host === b.c.host &&
    a.c.destination_ip === b.c.destination_ip &&
    a.c.destination_port === b.c.destination_port &&
    a.c.network === b.c.network &&
    a.c.process === b.c.process &&
    a.c.rule === b.c.rule &&
    a.c.rule_payload === b.c.rule_payload &&
    a.c.direct === b.c.direct &&
    a.c.upload === b.c.upload &&
    a.c.download === b.c.download &&
    sameChains(a.c.chains, b.c.chains),
);

export const LiveConnectionsView = memo(function LiveConnectionsView({
  targetKey,
  running,
  hideIp,
  loading,
  connections,
  liveCount,
  liveDownBps,
  liveUpBps,
  liveProxyCount,
  liveDirectCount,
  searchRef,
  onReload,
  onNotify,
}: {
  targetKey: string;
  running: boolean;
  hideIp: boolean;
  loading: boolean;
  connections: TrafficAppLiveConnection[];
  liveCount: number;
  liveDownBps: number;
  liveUpBps: number;
  liveProxyCount: number;
  liveDirectCount: number;
  searchRef: React.RefObject<HTMLInputElement | null>;
  onReload: () => Promise<void>;
  onNotify: (msg: string) => void;
}) {
  const language = useLanguage();
  const [liveQuery, setLiveQuery] = useState("");
  const [inspectedConn, setInspectedConn] = useState<TrafficAppLiveConnection | null>(null);
  const [closingIds, setClosingIds] = useState<ReadonlySet<string>>(() => new Set());
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => { mountedRef.current = false; };
  }, []);
  useEffect(() => {
    setLiveQuery("");
    setInspectedConn(null);
  }, [targetKey]);

  const sorted = useMemo(() => [...connections].sort(compareLiveConnections), [connections]);
  const term = liveQuery.trim().toLowerCase();

  // Only build search blobs when a filter query is actually active.
  const filtered = useMemo(() => {
    if (!term) return sorted;
    return sorted.filter(c => {
      const addr = safeEndpoint(c.host || c.destination_ip, c.destination_port, hideIp);
      const raw = rawConnRule(c);
      const scrubbedRaw = scrubIpAddresses(raw, hideIp);
      const ruleLabel = scrubIpAddresses(connectionRule(raw), hideIp);
      const chains = hideIp ? c.chains.map(ch => maskNodeName(ch, true)) : c.chains;
      const proc = c.process ? scrubIpAddresses(c.process, hideIp) : "";
      const ip = c.destination_ip ? maskIp(c.destination_ip, hideIp) : "";
      const blob = [addr, ip, c.network, proc, scrubbedRaw, ruleLabel, ...chains].join("\0").toLowerCase();
      return blob.includes(term);
    });
  }, [sorted, term, hideIp, language]);

  const handleClose = useCallback(async (conn: TrafficAppLiveConnection) => {
    setClosingIds(prev => {
      const next = new Set(prev);
      next.add(conn.id);
      return next;
    });
    try {
      await api.closeConnection(conn.id);
      if (!mountedRef.current) return;
      setInspectedConn(prev => (prev?.id === conn.id ? null : prev));
      await onReload();
    } catch (error) {
      if (mountedRef.current) onNotify(formatError(error));
    } finally {
      if (mountedRef.current) {
        setClosingIds(prev => {
          if (!prev.has(conn.id)) return prev;
          const next = new Set(prev);
          next.delete(conn.id);
          return next;
        });
      }
    }
  }, [onNotify, onReload]);

  const handleCopy = useCallback(async (conn: TrafficAppLiveConnection) => {
    try {
      await navigator.clipboard.writeText(safeEndpoint(conn.host || conn.destination_ip, conn.destination_port, hideIp));
      if (mountedRef.current) onNotify(tr("已复制目标地址"));
    } catch {
      if (mountedRef.current) onNotify(tr("无法访问剪贴板，请在连接详情中手动复制"));
    }
  }, [hideIp, onNotify]);

  const shownTotal = loading ? liveCount : Math.max(liveCount, connections.length);
  const pillText = term
    ? `${filtered.length} / ${shownTotal}`
    : shownTotal > connections.length && !loading
      ? tr("前 {0} / 共 {1}", connections.length, shownTotal)
      : String(shownTotal);

  return (
    <>
      <section className="tstats-live-banner hig-card" aria-label={tr("实时速率")}>
        <div className="flex items-center gap-3 min-w-0 flex-wrap">
          <span className="inline-flex items-center gap-2 font-medium">
            <i className={"tstats-live-dot" + (running && shownTotal > 0 ? "" : " is-idle")} aria-hidden="true" />
            {!running
              ? tr("代理未运行")
              : loading
                ? tr("加载中...")
                : shownTotal > 0
                  ? tr("当前共 {0} 条实时连接", shownTotal)
                  : tr("当前无活跃连接")}
          </span>
          {running && !loading && shownTotal > 0 && (
            <span className="tstats-muted mono text-[11px] tabular-nums">
              {tr("代理")} {liveProxyCount} · {tr("直连")} {liveDirectCount}
            </span>
          )}
        </div>
        <div className="tstats-live-rates mono tabular-nums">
          <span className="tstats-down">↓ {running ? formatRate(liveDownBps) : "—"}</span>
          <span className="tstats-up">↑ {running ? formatRate(liveUpBps) : "—"}</span>
        </div>
      </section>

      <section className="tstats-table-card hig-card" aria-label={tr("该应用的实时连接")}>
        <div className="tstats-detail-toolbar">
          <div className="flex items-center gap-2 min-w-0">
            <h3 className="m-0 text-[13px] font-semibold">{tr("连接列表")}</h3>
            <span className="tstats-pill mono tabular-nums">{pillText}</span>
          </div>
          <FilterInput
            inputRef={searchRef}
            value={liveQuery}
            onChange={setLiveQuery}
            placeholder={tr("筛选实时连接")}
            title={tr("在当前列表中查找 (⌘F)")}
          />
        </div>

        <div className="tstats-live-panel">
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
              {filtered.map(c => (
                <LiveConnRow
                  key={c.id}
                  c={c}
                  hideIp={hideIp}
                  closing={closingIds.has(c.id)}
                  language={language}
                  onInspect={setInspectedConn}
                  onClose={handleClose}
                />
              ))}
            </tbody>
          </table>
          {!filtered.length && (
            <div role="status" className="tstats-empty">
              <Activity aria-hidden="true" />
              <span>
                {loading
                  ? tr("加载中...")
                  : term
                    ? tr("没有匹配的实时连接")
                    : running
                      ? tr("该应用当前暂无活跃连接")
                      : tr("内核尚未就绪")}
              </span>
              {!loading && (
                <p>
                  {term
                    ? tr("请尝试更换筛选关键词。")
                    : running
                      ? tr("该应用发起新连接后会自动显示在这里。")
                      : tr("启动代理或开启 TUN 后可查看该应用的实时连接。")}
                </p>
              )}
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
              <button type="button" className="tstats-btn hig-bezel" onClick={() => void handleCopy(inspectedConn)}>
                {tr("复制目标地址")}
              </button>
              <button
                type="button"
                className="tstats-btn hig-bezel tstats-danger"
                disabled={closingIds.has(inspectedConn.id)}
                onClick={() => void handleClose(inspectedConn)}
              >
                {tr("断开此连接")}
              </button>
            </>
          }
        >
          <dl className="tstats-facts">
            {[
              [tr("目标"), safeEndpoint(inspectedConn.host || inspectedConn.destination_ip, inspectedConn.destination_port, hideIp)],
              [tr("目标 IP"), inspectedConn.destination_ip ? maskIp(inspectedConn.destination_ip, hideIp) : "—"],
              [tr("协议"), inspectedConn.network.toUpperCase() || "—"],
              [tr("进程"), inspectedConn.process ? scrubIpAddresses(inspectedConn.process, hideIp) : "—"],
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
