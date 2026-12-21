import { tr, useLanguage } from "../../interface";
import { memo, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ChevronRight, Pause, Play, RefreshCw, ScrollText, Search, Trash2 } from "lucide-react";
import { api, formatError, formatOrigin } from "../../api";
import { scrubIpAddresses } from "../../ipPrivacy";
import { RuleList } from "../../components/RuleList";
import { recentLogs } from "../../logRetention";
import type { LogEntry, RuleProvenance } from "../../types";
import { Count, describeRule, Empty, FilterField, RawRule, type Filter } from "./common";

function RuleRow({ rule }: { rule: RuleProvenance }) {
  const [expanded, setExpanded] = useState(false);
  const origin = formatOrigin(rule.origin);
  return <details className="act-rule" onToggle={e => setExpanded(e.currentTarget.open)}>
    <summary>
      <ChevronRight aria-hidden size={13} />
      <span className="act-muted mono text-[11px]">#{rule.index}</span>
      <span className="truncate">{describeRule(rule.summary)}</span>
      <span className="act-origin truncate" title={origin}>{origin}</span>
    </summary>
    {expanded && <div className="act-rule-detail">
      <div className="act-muted">{origin} · {rule.section}</div>
      <RawRule value={rule.summary} />
    </div>}
  </details>;
}
const row = (rule: RuleProvenance) => <RuleRow key={rule.index} rule={rule} />;

export function Rules({ visible, profileId, query, change }: Filter & { visible: boolean; profileId?: string }) {
  const [rules, setRules] = useState<RuleProvenance[]>([]);
  const [refresh, setRefresh] = useState(0);
  const [loading, setLoading] = useState(!!profileId);
  const [error, setError] = useState("");
  useEffect(() => {
    if (!visible || !profileId) return;
    let cancelled = false;
    setLoading(true);
    setError("");
    api.previewCompile(profileId).then(result => {
      if (!cancelled) setRules(result.provenance);
    }).catch(reason => {
      if (!cancelled) setError(formatError(reason));
    }).finally(() => { if (!cancelled) setLoading(false); });
    return () => { cancelled = true; };
  }, [visible, profileId, refresh]);

  const term = query.trim().toLowerCase();
  const language = useLanguage();
  const searching = !!term;
  const index = useMemo(() => searching ? rules.map(r =>
    [r.summary, r.section, formatOrigin(r.origin), "#" + r.index, describeRule(r.summary)].join("\n").toLowerCase()
  ) : null, [rules, searching, language]);
  const shown = useMemo(() => index ? rules.filter((_, i) => index[i].includes(term)) : rules, [rules, index, term]);
  return <>
    <div className="act-tools">
      {profileId && !error && !loading ? <Count total={rules.length} shown={shown.length} unit={tr("条路由规则")} />
        : <span className="act-count">{tr("配置预览")}</span>}
      <FilterField query={query} change={change} label={tr("搜索规则或来源")} />
      <button className="act-button hig-bezel" disabled={loading || !profileId} onClick={() => setRefresh(n => n + 1)}>
        <RefreshCw size={13} />{tr("重新编译刷新")}
      </button>
    </div>
    {!profileId || loading || error || !rules.length ?
      <Empty>{!profileId ? tr("请先导入配置") : loading ? tr("正在编译配置…") : error || tr("此配置没有路由规则")}</Empty>
      : !shown.length ? <Empty icon={<Search />} hint={tr("请尝试其他关键词或清除搜索。")}>{tr("没有匹配的规则")}</Empty>
      : <RuleList resetKey={term} rules={shown} renderRow={row} />}
  </>;
}

const time = new Intl.DateTimeFormat([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" });
const LogLine = memo(function LogLine({ entry, hideIp }: { entry: LogEntry; hideIp: boolean }) {
  const timestamp = Date.parse(entry.timestamp);
  return <div className="act-log">
    <time title={entry.timestamp} dateTime={entry.timestamp}>{Number.isFinite(timestamp) ? time.format(timestamp) : "—"}</time>
    <span data-level={entry.level.toLowerCase()}>{entry.level}</span>
    <span>{scrubIpAddresses(entry.message, hideIp)}</span>
  </div>;
});

interface LogProps extends Filter {
  logs: LogEntry[];
  hideIp: boolean;
  level: string;
  setLevel: (level: string) => void;
  onClear: () => void;
}

const searchableLogs = new WeakMap<LogEntry, string>();
const searchableMaskedLogs = new WeakMap<LogEntry, string>();
function matchesLog(entry: LogEntry, term: string, hideIp: boolean) {
  const cache = hideIp ? searchableMaskedLogs : searchableLogs;
  let folded = cache.get(entry);
  if (folded === undefined) {
    folded = (hideIp ? scrubIpAddresses(entry.message, true) : entry.message).toLowerCase();
    cache.set(entry, folded);
  }
  return folded.includes(term);
}

export function Logs({ logs, hideIp, level, setLevel, query, change, onClear }: LogProps) {
  const [paused, setPaused] = useState<LogEntry[] | null>(null);
  useEffect(() => {
    if (!paused) return;
    const id = window.setInterval(() => setPaused(prev => prev && recentLogs(prev)), 60_000);
    return () => window.clearInterval(id);
  }, [paused]);
  const source = paused ?? logs;
  const term = query.trim().toLowerCase();
  const shown = useMemo(() => source.filter(l =>
    (level === "all" || l.level.toLowerCase() === level) && (!term || matchesLog(l, term, hideIp))),
    [source, level, term, hideIp]);
  const list = useRef<HTMLDivElement>(null);
  // The log buffer rolls over at 400 lines. Keep keys stable when the head is evicted.
  const lines = useMemo(() => {
    const occurrences = new Map<string, number>();
    return shown.map(entry => {
      const n = occurrences.get(entry.timestamp) ?? 0;
      occurrences.set(entry.timestamp, n + 1);
      return <LogLine key={entry.timestamp + "-" + n} entry={entry} hideIp={hideIp} />;
    });
  }, [shown, hideIp]);
  useLayoutEffect(() => {
    if (list.current && !paused) list.current.scrollTop = list.current.scrollHeight;
  }, [shown, paused]);
  useLayoutEffect(() => {
    const el = list.current;
    if (!el || paused) return;
    const observer = new ResizeObserver(() => { el.scrollTop = el.scrollHeight; });
    observer.observe(el);
    return () => observer.disconnect();
  }, [paused]);

  return <>
    <div className="act-tools">
      <Count total={source.length} shown={shown.length} unit={tr("条日志")} />
      <select className="act-field" aria-label={tr("日志级别")} value={level} onChange={e => setLevel(e.target.value)}>
        <option value="all">{tr("全部级别")}</option>
        {["trace", "debug", "info", "warn", "error", "fatal"].map(item =>
          <option value={item} key={item}>{item.toUpperCase()}</option>)}
      </select>
      <FilterField query={query} change={change} label={tr("搜索日志")} />
      <button className="act-button hig-bezel" title={paused ? tr("回到最新日志") : tr("暂停显示，后台继续接收日志")}
        onClick={() => setPaused(paused ? null : logs)}>
        {paused ? <><Play size={13} />{tr("继续")}</> : <><Pause size={13} />{tr("暂停")}</>}
      </button>
      <button className="act-button hig-bezel" disabled={!source.length && !logs.length}
        onClick={() => { setPaused(null); onClear(); }}><Trash2 size={13} />{tr("清空")}</button>
    </div>
    <div className="act-list act-scroll act-logs hig-card mono" ref={list} aria-label={tr("内核日志内容")}
      onScroll={e => {
        const el = e.currentTarget;
        if (!paused && el.scrollHeight - el.scrollTop - el.clientHeight > 8) setPaused(logs);
      }}>
      {shown.length ? lines : source.length
        ? <Empty icon={<Search />} hint={tr("请更改日志级别或清除搜索。")}>{tr("没有匹配的日志")}</Empty>
        : <Empty icon={<ScrollText />} hint={paused ? tr("点按「继续」查看最新日志。") : tr("收到内核消息后，列表会自动更新。")}>
            {paused ? tr("已暂停显示日志") : tr("暂无内核日志")}
          </Empty>}
    </div>
  </>;
}
