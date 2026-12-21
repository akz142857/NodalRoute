import { tr, useLanguage } from "../../interface";
import { memo, useLayoutEffect, useMemo, useRef, useState } from "react";
import { Activity, FlaskConical, Search, X } from "lucide-react";
import { api, formatBytes, formatError, maskIp, maskNodeName } from "../../api";
import { scrubIpAddresses } from "../../ipPrivacy";
import { AppleSheet } from "../../components/AppleSheet";
import { ConfirmSheet } from "../../components/ConfirmSheet";
import { ContextMenu, type ContextMenuItem } from "../../components/ContextMenu";
import type { ConnectionRecord, RuleLabInput } from "../../types";
import { connectionRule, Count, Empty, endpoint, FilterField, type Filter } from "./common";

interface Props extends Filter {
  running: boolean;
  records: ConnectionRecord[];
  hideIp: boolean;
  onRefresh: () => void;
  onNotify: (message: string) => void;
  onInspect: (input: RuleLabInput) => void;
  onIntel: (target: string) => void;
}

function address(c: ConnectionRecord, hidden: boolean) {
  return endpoint(c.host || c.destination_ip, c.destination_port, hidden);
}
function rawRule(c: ConnectionRecord) {
  return [c.rule, c.rule_payload].filter(Boolean).join(" ");
}

interface RowActions {
  context: (e: React.MouseEvent, c: ConnectionRecord) => void;
  detail: (c: ConnectionRecord) => void;
  inspect: (c: ConnectionRecord) => void;
  intel: (target: string) => void;
  close: (c: ConnectionRecord) => void;
}

const sameChains = (a: string[], b: string[]) => a.length === b.length && a.every((v, i) => v === b[i]);

// Each poll delivers fresh objects. Compare only what a row displays so idle
// connections skip reconciliation; the click handlers read the latest record.
const sameRow = (a: RowProps, b: RowProps) => a.hideIp === b.hideIp && a.language === b.language &&
  a.actions === b.actions && a.c.id === b.c.id && a.c.host === b.c.host &&
  a.c.destination_ip === b.c.destination_ip && a.c.destination_port === b.c.destination_port &&
  a.c.network === b.c.network && a.c.process === b.c.process && a.c.rule === b.c.rule &&
  a.c.rule_payload === b.c.rule_payload && a.c.upload === b.c.upload &&
  a.c.download === b.c.download && sameChains(a.c.chains, b.c.chains);

interface RowProps { c: ConnectionRecord; hideIp: boolean; language: string; actions: RowActions }

const ConnectionRow = memo(function ConnectionRow({ c, hideIp, actions }: RowProps) {
  const target = address(c, hideIp);
  const displayChains = hideIp ? c.chains.map(ch => maskNodeName(ch, true)) : c.chains;
  const chain = displayChains.join(" → ") || "—";
  const rule = scrubIpAddresses(rawRule(c), hideIp);
  return <tr onContextMenu={e => actions.context(e, c)}>
    <td>
      <button className="act-target" title={target} aria-haspopup="dialog" onClick={() => actions.detail(c)}>
        <span className="block truncate font-medium">{target}</span>
        <span className="act-muted block truncate text-[11px]">
          {c.network?.toUpperCase() || "—"}<span className="act-combined">{c.process && " · " + c.process}</span>
        </span>
      </button>
    </td>
    <td className="act-process truncate" title={c.process || undefined}>{c.process || "—"}</td>
    <td><button className="act-target truncate" title={rule} onClick={() => actions.detail(c)}>{scrubIpAddresses(connectionRule(rawRule(c)), hideIp)}</button></td>
    <td title={chain}>
      <div className="truncate">{displayChains[0] || "—"}<span className="act-wide-chain">
        {displayChains.length > 1 && " → " + displayChains.slice(1).join(" → ")}
      </span></div>
      {displayChains.length > 1 && <span className="act-compact-chain hidden truncate">→ {displayChains.slice(1).join(" → ")}</span>}
    </td>
    <td className="act-traffic mono">
      <div title={tr("上传 ") + formatBytes(c.upload)}>↑ {formatBytes(c.upload)}</div>
      <div title={tr("下载 ") + formatBytes(c.download)}>↓ {formatBytes(c.download)}</div>
    </td>
    <td>
      <div className="act-actions">
        <button title={tr("在分流推演中调试")} aria-label={tr("在分流推演中调试")} onClick={() => actions.inspect(c)}><FlaskConical /></button>
        <button title={tr("查询目标 IP 情报")} aria-label={tr("查询目标 IP 情报")} onClick={() => actions.intel(c.destination_ip || c.host)}><Search /></button>
        <button title={tr("断开此连接")} aria-label={tr("断开此连接")} onClick={() => actions.close(c)}><X /></button>
      </div>
    </td>
  </tr>;
}, sameRow);

export function Connections({ records, running, query, change, hideIp, onRefresh, onNotify, onInspect, onIntel }: Props) {
  const [menu, setMenu] = useState<{ x: number; y: number; items: ContextMenuItem[] } | null>(null);
  const [detail, setDetail] = useState<ConnectionRecord | null>(null);
  const [confirm, setConfirm] = useState(false);
  const language = useLanguage();
  const term = query.trim().toLowerCase();
  // Keep the search index local to this snapshot. Never reuse unmasked
  // values after changing privacy mode or language. Skip it for an empty query.
  const searching = Boolean(term);
  const scrollRef = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    if (scrollRef.current) scrollRef.current.scrollTop = 0;
  }, [term]);
  const fields = useMemo(() => searching ? records.map(c => {
    const rule = scrubIpAddresses(rawRule(c), hideIp);
    const chains = hideIp ? c.chains.map(ch => maskNodeName(ch, true)) : c.chains;
    return [address(c, hideIp), maskIp(c.destination_ip, hideIp), c.network, c.process, rule,
      scrubIpAddresses(connectionRule(rawRule(c)), hideIp), ...chains].map(value => value?.toLowerCase());
  }) : null, [records, searching, hideIp, language]);
  const shown = useMemo(() => fields
    ? records.filter((_, i) => fields[i].some(value => value?.includes(term)))
    : records, [records, fields, term]);

  function inspect(c: ConnectionRecord) {
    onInspect({ target: c.host || c.destination_ip, port: Number(c.destination_port) || null,
      network: c.network?.toLowerCase() === "udp" ? "udp" : "tcp", process_name: c.process });
  }
  async function close(c: ConnectionRecord) {
    try { await api.closeConnection(c.id); onRefresh(); }
    catch (error) { onNotify(formatError(error)); }
  }
  async function copy(c: ConnectionRecord) {
    try { await navigator.clipboard.writeText(address(c, hideIp)); onNotify(tr("已复制目标地址")); }
    catch { onNotify(tr("无法访问剪贴板，请在连接详情中手动复制")); }
  }
  function context(e: React.MouseEvent, c: ConnectionRecord) {
    e.preventDefault();
    setMenu({ x: e.clientX, y: e.clientY, items: [
      { id: "details", label: tr("查看连接详情"), onSelect: () => setDetail(c) },
      { id: "copy", label: tr("复制目标地址"), onSelect: () => void copy(c) },
      { id: "lab", label: tr("在分流推演中调试"), onSelect: () => inspect(c) },
      { id: "intel", label: tr("查询目标 IP 情报"), onSelect: () => onIntel(c.destination_ip || c.host) },
      { id: "close", label: tr("断开此连接"), danger: true, separatorBefore: true, onSelect: () => void close(c) },
    ] });
  }

  const latest = useRef<RowActions>(null!);
  latest.current = { context, detail: setDetail, inspect, intel: onIntel, close: c => void close(c) };
  const actions = useMemo<RowActions>(() => ({
    context: (e, c) => latest.current.context(e, c),
    detail: c => latest.current.detail(c),
    inspect: c => latest.current.inspect(c),
    intel: target => latest.current.intel(target),
    close: c => latest.current.close(c),
  }), []);

  return <>
    <div className="act-tools">
      <Count shown={shown.length} total={records.length} unit={tr("个连接")} />
      <FilterField query={query} change={change} label={tr("搜索目标、进程或规则")} />
      <button className="act-button hig-bezel act-danger" disabled={!records.length} onClick={() => setConfirm(true)}>{tr("全部断开…")}</button>
    </div>
    <div ref={scrollRef} className={"act-scroll act-list hig-card" + (!shown.length ? " act-empty-table" : "")}>
      <table className="act-connections" aria-label={tr("实时连接")}>
        <thead><tr>
          <th>{tr("目标")}<span className="act-combined">{tr(" / 进程")}</span></th>
          <th className="act-process">{tr("进程")}</th><th>{tr("命中规则")}</th><th>{tr("策略链")}</th><th>{tr("流量")}</th><th>{tr("操作")}</th>
        </tr></thead>
        <tbody>
          {shown.map(c => <ConnectionRow key={c.id} c={c} hideIp={hideIp} language={language} actions={actions} />)}
        </tbody>
      </table>
      {!shown.length && (records.length
        ? <Empty icon={<Search />} hint={tr("请尝试其他关键词或清除搜索。")}>{tr("没有匹配的连接")}</Empty>
        : <Empty icon={<Activity />} hint={running ? tr("有新连接时，列表会自动更新。") : tr("在「全局概览」启动代理后，可在这里查看实时连接。")}>
            {running ? tr("暂无活跃连接") : tr("内核尚未就绪")}
          </Empty>)}
    </div>
    {detail && <AppleSheet open title={tr("连接详情")} subtitle={tr("打开详情时的连接快照")} onClose={() => setDetail(null)}
      footer={<button className="act-button hig-bezel" onClick={() => void copy(detail)}>{tr("复制目标地址")}</button>}>
      <dl className="act-facts">
        {[[tr("目标"), address(detail, hideIp)], [tr("目标 IP"), maskIp(detail.destination_ip, hideIp)],
          [tr("协议"), detail.network.toUpperCase()], [tr("进程"), detail.process], [tr("命中规则"), scrubIpAddresses(rawRule(detail), hideIp)],
          [tr("策略链"), detail.chains.map(ch => maskNodeName(ch, hideIp)).join(" → ")], [tr("上传 / 下载"), formatBytes(detail.upload) + " / " + formatBytes(detail.download)],
          [tr("开始时间"), detail.start]].map(([label, value]) =>
          <div key={label}><dt>{label}</dt><dd>{value || "—"}</dd></div>)}
      </dl>
    </AppleSheet>}
    {confirm && <ConfirmSheet title={tr("断开全部连接？")} action={tr("全部断开")} onCancel={() => setConfirm(false)}
      message={tr("所有活跃连接都会断开，包括被筛选隐藏的连接。正在进行的下载或通话可能会中断。")}
      onConfirm={async () => { await api.closeAllConnections(); onRefresh(); onNotify(tr("已断开全部活跃连接")); }} />}
    {menu && <ContextMenu {...menu} onClose={() => setMenu(null)} />}
  </>;
}
