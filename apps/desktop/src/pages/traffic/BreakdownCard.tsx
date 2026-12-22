import { memo, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { BarChart3, Globe, Server, Shield, Terminal } from "lucide-react";
import { formatBytes, maskNodeName } from "../../api";
import { tr, useLanguage } from "../../interface";
import { scrubIpAddresses } from "../../ipPrivacy";
import { connectionRule } from "../activity/common";
import type { TrafficAppDetailSnapshot, TrafficBreakdownItem } from "../../types";
import { FilterInput, ShareBar, pctLabel, rovingArrowMove, safeEndpoint } from "./shared";

export const PeriodKpiGrid = memo(function PeriodKpiGrid({
  rangeLabel,
  history,
}: {
  rangeLabel: string;
  history: TrafficAppDetailSnapshot | null;
}) {
  const language = useLanguage();
  const total = history ? history.upload + history.download : 0;
  const routed = history ? history.proxy_bytes + history.direct_bytes : 0;
  const proto = history ? history.tcp_bytes + history.udp_bytes : 0;
  const udpDom = !!history && history.udp_bytes > history.tcp_bytes;
  const connText = history
    ? history.connections.toLocaleString(language === "en" ? "en-US" : "zh-CN")
    : "—";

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
      foot: !history
        ? tr("加载中...")
        : history.period_total_bytes > 0
          ? tr("占同期总流量 {0}", pctLabel(total, history.period_total_bytes))
          : tr("当前时间范围暂无流量"),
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
      foot: !history
        ? "—"
        : history.unattributed_bytes > 0
          ? tr("含未归属短连接 {0}", formatBytes(history.unattributed_bytes))
          : routed > 0
            ? tr("直连占比 {0}", pctLabel(history.direct_bytes, routed))
            : tr("暂无路径明细"),
    },
    {
      label: "TCP / UDP",
      value: history && proto > 0
        ? (udpDom ? `UDP ${pctLabel(history.udp_bytes, proto)}` : `TCP ${pctLabel(history.tcp_bytes, proto)}`)
        : "—",
      split: (
        <>
          <span className="tstats-tcp">TCP {history ? formatBytes(history.tcp_bytes) : "—"}</span>
          <span className="tstats-udp">UDP {history ? formatBytes(history.udp_bytes) : "—"}</span>
        </>
      ),
      foot: !history
        ? "—"
        : proto > 0
          ? (udpDom ? tr("TCP 占比 {0}", pctLabel(history.tcp_bytes, proto)) : tr("UDP 占比 {0}", pctLabel(history.udp_bytes, proto)))
          : tr("暂无协议明细"),
    },
    {
      label: tr("连接统计"),
      value: connText,
      split: (
        <span>
          {!history || history.connections === 0
            ? tr("均次 —")
            : tr("均次 {0}", formatBytes(Math.round(total / history.connections)))}
        </span>
      ),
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

type DetailTab = "hosts" | "outbounds" | "rules" | "processes";

interface BreakdownRow {
  rowKey: string;
  primary: string;
  secondary?: string;
  titleText: string;
  searchLower: string;
  upload: number;
  download: number;
  total: number;
  proxy_bytes: number;
  direct_bytes: number;
  tcp_bytes: number;
  udp_bytes: number;
  connections: number;
  muted?: boolean;
}

export const BreakdownCard = memo(function BreakdownCard({
  tabBaseId,
  targetKey,
  showProcesses,
  hideIp,
  history,
  cardRef,
  cardStyle,
  onLockScroll,
  onRestoreScroll,
  searchRef,
}: {
  tabBaseId: string;
  targetKey: string;
  showProcesses: boolean;
  hideIp: boolean;
  history: TrafficAppDetailSnapshot | null;
  cardRef: React.RefObject<HTMLElement | null>;
  cardStyle: React.CSSProperties | undefined;
  onLockScroll: (onlyIfUnlocked?: boolean) => void;
  onRestoreScroll: () => void;
  searchRef: React.RefObject<HTMLInputElement | null>;
}) {
  const language = useLanguage();
  const [tab, setTab] = useState<DetailTab>("hosts");
  const [query, setQuery] = useState("");
  const tabRefs = useRef<(HTMLButtonElement | null)[]>([]);

  useEffect(() => { setTab("hosts"); setQuery(""); }, [targetKey]);
  useLayoutEffect(onRestoreScroll, [tab, query, onRestoreScroll]);

  const tabs = useMemo(() => {
    const list: { id: DetailTab; label: string; count: number; hasOther: boolean }[] = [
      { id: "hosts", label: tr("目标主机"), count: history?.hosts.length ?? 0, hasOther: !!history?.hosts_other },
      { id: "outbounds", label: tr("出口节点"), count: history?.outbounds.length ?? 0, hasOther: !!history?.outbounds_other },
      { id: "rules", label: tr("分流规则"), count: history?.rules.length ?? 0, hasOther: !!history?.rules_other },
    ];
    if (showProcesses || (history?.processes.length ?? 0) > 0) {
      list.push({ id: "processes", label: tr("子进程"), count: history?.processes.length ?? 0, hasOther: !!history?.processes_other });
    }
    return list;
  }, [history, showProcesses, language]);

  const activeTab: DetailTab = tabs.some(t => t.id === tab) ? tab : "hosts";

  const rows = useMemo<BreakdownRow[]>(() => {
    if (!history) return [];
    const mapItems = (
      items: TrafficBreakdownItem[],
      other: TrafficBreakdownItem | null,
      otherLabel: string,
      fmt: (key: string) => { primary: string; secondary?: string; title: string },
    ): BreakdownRow[] => {
      const out: BreakdownRow[] = items.map(item => {
        const f = fmt(item.key);
        return {
          rowKey: `item:${item.key}`,
          primary: f.primary,
          secondary: f.secondary,
          titleText: f.title,
          searchLower: `${f.primary}\0${f.secondary ?? ""}`.toLowerCase(),
          upload: item.upload,
          download: item.download,
          total: item.upload + item.download,
          proxy_bytes: item.proxy_bytes,
          direct_bytes: item.direct_bytes,
          tcp_bytes: item.tcp_bytes ?? 0,
          udp_bytes: item.udp_bytes ?? 0,
          connections: item.connections,
        };
      });
      if (other && other.upload + other.download > 0) {
        out.push({
          rowKey: "other",
          primary: otherLabel,
          titleText: otherLabel,
          searchLower: otherLabel.toLowerCase(),
          upload: other.upload,
          download: other.download,
          total: other.upload + other.download,
          proxy_bytes: other.proxy_bytes,
          direct_bytes: other.direct_bytes,
          tcp_bytes: other.tcp_bytes ?? 0,
          udp_bytes: other.udp_bytes ?? 0,
          connections: other.connections,
          muted: true,
        });
      }
      return out;
    };
    switch (activeTab) {
      case "hosts":
        return mapItems(history.hosts, history.hosts_other, tr("其余目标主机"), k => {
          const m = safeEndpoint(k, null, hideIp);
          return { primary: m, title: m };
        });
      case "outbounds":
        return mapItems(history.outbounds, history.outbounds_other, tr("其余出口节点"), k => {
          const m = maskNodeName(k, hideIp);
          return { primary: m, title: m };
        });
      case "rules":
        return mapItems(history.rules, history.rules_other, tr("其余命中规则"), k => {
          const s = scrubIpAddresses(k, hideIp);
          const f = scrubIpAddresses(connectionRule(k), hideIp);
          return { primary: f, secondary: f !== s ? s : undefined, title: s };
        });
      case "processes":
        return mapItems(history.processes, history.processes_other, tr("其余子进程"), k => {
          const s = scrubIpAddresses(k, hideIp);
          return { primary: s, title: s };
        });
    }
  }, [history, activeTab, hideIp, language]);

  const term = query.trim().toLowerCase();
  const filtered = useMemo(() => (term ? rows.filter(r => r.searchLower.includes(term)) : rows), [rows, term]);
  const totalBytes = history ? history.upload + history.download : 0;
  const denom = useMemo(() => Math.max(totalBytes, rows.reduce((s, r) => s + r.total, 0)), [rows, totalBytes]);
  const heading = tabs.find(t => t.id === activeTab)?.label ?? tr("目标主机");
  const DimIcon = activeTab === "hosts" ? Globe : activeTab === "outbounds" ? Server : activeTab === "rules" ? Shield : Terminal;
  const selectTab = (next: DetailTab) => { onLockScroll(false); setTab(next); setQuery(""); };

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
                const { next, handled } = rovingArrowMove(e, idx, tabs.length, { wrap: true });
                if (!handled) return;
                e.preventDefault();
                if (next === null) return;
                selectTab(tabs[next].id);
                tabRefs.current[next]?.focus({ preventScroll: true });
              }}
            >
              {t.label}
              {t.count > 0 && (
                <span className="tstats-tab-badge mono tabular-nums">
                  {t.hasOther ? `${t.count}+` : t.count}
                </span>
              )}
            </button>
          ))}
        </div>
        <FilterInput
          inputRef={searchRef}
          value={query}
          onChange={v => { onLockScroll(true); setQuery(v); }}
          placeholder={tr("筛选当前明细")}
          title={tr("在当前明细中查找 (⌘F)")}
        />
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
            {filtered.map(row => (
              <tr key={row.rowKey} className={row.muted ? "tstats-muted" : undefined}>
                <th scope="row" className="font-normal">
                  <div className="tstats-dim-cell">
                    <span className="tstats-dim-icon" aria-hidden="true"><DimIcon size={13} /></span>
                    <div className="min-w-0 flex-1">
                      <div className={"truncate font-medium" + (activeTab === "hosts" ? " mono" : "")} title={row.titleText}>
                        {row.primary}
                      </div>
                      {row.secondary && (
                        <div className="tstats-muted mono truncate text-[10.5px]" title={row.secondary}>
                          {row.secondary}
                        </div>
                      )}
                      {row.connections > 0 && (
                        <div className="tstats-muted text-[11px] tabular-nums">
                          {tr("{0} 次连接", row.connections)}
                        </div>
                      )}
                    </div>
                  </div>
                </th>
                <td>
                  <ShareBar
                    total={row.total}
                    denom={denom}
                    proxyBytes={row.proxy_bytes}
                    directBytes={row.direct_bytes}
                  />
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
            ))}
          </tbody>
        </table>
        {!filtered.length && (
          <div role="status" className="tstats-empty">
            <BarChart3 aria-hidden="true" />
            <span>
              {!history
                ? tr("加载中...")
                : term
                  ? tr("没有匹配的明细记录")
                  : totalBytes > 0
                    ? tr("当前范围暂无此维度的细粒度记录")
                    : tr("当前时间范围暂无流量记录")}
            </span>
            {history && (
              <p>
                {term
                  ? tr("请尝试更换筛选关键词。")
                  : totalBytes > 0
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
