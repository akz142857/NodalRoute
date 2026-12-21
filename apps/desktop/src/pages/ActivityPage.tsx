import { primaryKey } from "../platform";
import { tr, useLanguage } from "../interface";
import { memo, useEffect, useRef, useState } from "react";
import { useActivityConnections, useActivityLogs } from "../activityStore";
import type {
  ProfileMeta, RuleLabInput, RuntimeSnapshot,
} from "../types";
import { NetworkProbePanel, type ProbeSection } from "../components/NetworkProbePanel";
import { Connections } from "./activity/Connections";
import { Logs, Rules } from "./activity/Lists";
import { RuleLab } from "./activity/RuleLab";
import { Doctor } from "./activity/Doctor";
import "./activity/activity.css";

const sections = [
  ["connections", "实时连接"], ["rules", "配置规则"], ["logs", "内核日志"],
  ["rulelab", "分流推演"], ["doctor", "网络医生"], ["probe", "网络体检"],
] as const;
export type ActivitySubtab = typeof sections[number][0];

interface Props {
  active: boolean;
  visible: boolean;
  onTabChange: (tab: ActivitySubtab) => void;
  session: string | null;
  routingMode: RuntimeSnapshot['routing_mode'];
  profiles: ProfileMeta[];
  activeProfileId: string | null;
  hideIp: boolean;
  onToggleHideIp: () => void;
  requestedSubtab?: ActivitySubtab;
  requestedProbeSection?: ProbeSection;
  navNonce?: number;
  onRefresh: () => void;
  onClearLogs: () => void;
  onPanicReset: (afterReset?: () => void) => void;
  onNotify: (msg: string) => void;
  onSnapshotUpdate: (snap: RuntimeSnapshot) => void;
}

const ConnectionsSlot = memo(function ConnectionsSlot(props: Omit<React.ComponentProps<typeof Connections>, "records">) {
  const conns = useActivityConnections();
  return <Connections {...props} records={conns.connections} />;
});

const LogsSlot = memo(function LogsSlot(props: Omit<React.ComponentProps<typeof Logs>, "logs">) {
  const logs = useActivityLogs();
  return <Logs {...props} logs={logs} />;
});

export const ActivityPage = memo(function ActivityPage({
  active, visible, onTabChange, session, routingMode, profiles, activeProfileId, hideIp, onToggleHideIp, onSnapshotUpdate,
  requestedSubtab, requestedProbeSection, navNonce, onRefresh, onClearLogs, onPanicReset, onNotify,
}: Props) {
  useLanguage();
  const [tab, setTab] = useState<ActivitySubtab>(requestedSubtab ?? "connections");
  useEffect(() => onTabChange(tab), [tab, onTabChange]);
  const [probe, setProbe] = useState<{ section: ProbeSection; query?: string; nonce: number }>(
    { section: requestedProbeSection ?? "exit", nonce: 0 },
  );
  const [inspection, setInspection] = useState<{ input?: RuleLabInput; nonce: number }>({ nonce: 0 });
  const [filters, setFilters] = useState({ connections: "", logs: "", rules: "" });
  const [level, setLevel] = useState("all");
  const [visitedProbe, setVisitedProbe] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const pid = activeProfileId ?? profiles[0]?.id;
  useEffect(() => { if (tab === "probe") setVisitedProbe(true); }, [tab]);

  useEffect(() => {
    if (requestedSubtab) setTab(requestedSubtab);
    if (requestedProbeSection) {
      setProbe(prev => ({ section: requestedProbeSection, nonce: prev.nonce + 1 }));
    }
  }, [requestedSubtab, requestedProbeSection, navNonce]);

  useEffect(() => {
    if (!visible) return;
    const find = (event: KeyboardEvent) => {
      if (event.defaultPrevented || !primaryKey(event) || event.altKey || event.shiftKey ||
          event.isComposing || event.keyCode === 229 || event.key.toLowerCase() !== "f" ||
          document.querySelector('dialog:modal, .activity [role="menu"]')) return;
      const input = root.current?.querySelector<HTMLInputElement>(".act-search input");
      if (input) {
        event.preventDefault();
        input.focus();
        input.select();
      }
    };
    window.addEventListener("keydown", find);
    return () => window.removeEventListener("keydown", find);
  }, [visible]);

  function openProbe(section: ProbeSection, query?: string) {
    setProbe(prev => ({ section, query, nonce: prev.nonce + 1 }));
    setTab("probe");
  }
  function filterProps(key: keyof typeof filters) {
    return { query: filters[key], change: (query: string) => setFilters(prev => ({ ...prev, [key]: query })) };
  }
  return (
    <div className="activity" ref={root}>
      <div className="act-tabs" role="group" aria-label={tr("网络活动视图")}>
        {sections.map(([id, label], index) => (
          <button key={id} aria-pressed={tab === id} tabIndex={tab === id ? 0 : -1}
            onClick={() => setTab(id)}
            onKeyDown={e => {
              const count = sections.length;
              const next = { ArrowLeft: (index + count - 1) % count, ArrowRight: (index + 1) % count,
                Home: 0, End: count - 1 }[e.key];
              if (next === undefined || e.metaKey || e.altKey || e.ctrlKey || e.nativeEvent.isComposing || e.keyCode === 229) return;
              e.preventDefault();
              setTab(sections[next][0]);
              e.currentTarget.parentElement?.querySelectorAll("button")[next].focus();
            }}>{tr(label)}</button>
        ))}
      </div>
      {tab === "connections" && (
        <ConnectionsSlot key={session} running={!!session} hideIp={hideIp} {...filterProps(tab)}
          onRefresh={onRefresh} onNotify={onNotify} onIntel={ip => openProbe("intel", ip)}
          onInspect={input => {
            setInspection(prev => ({ input, nonce: prev.nonce + 1 }));
            setTab("rulelab");
          }} />
      )}
      {tab === "rules" && (
        <Rules key={pid} visible={visible} profileId={pid} {...filterProps(tab)} />
      )}
      {tab === "logs" && (
        <LogsSlot key={session} hideIp={hideIp} level={level} setLevel={setLevel} onClear={onClearLogs} {...filterProps(tab)} />
      )}
      <div className={tab === "rulelab" ? "act-scroll" : "hidden"} key={inspection.nonce}>
        <RuleLab context={JSON.stringify([session,routingMode,pid])} visible={visible && tab === "rulelab"} profiles={profiles} defaultProfile={pid} initial={inspection.input} hideIp={hideIp} />
      </div>
      {tab === "doctor" && (
        <Doctor visible={visible} onLeaks={() => openProbe("leaks")} onReset={onPanicReset} hideIp={hideIp} />
      )}
      {(visitedProbe || tab === "probe") && (
        <Probe embedded active={active && tab === "probe"} visible={visible && tab === "probe"} activeProfileId={activeProfileId} onSnapshotUpdate={onSnapshotUpdate}
          hideIp={hideIp} onToggleHideIp={onToggleHideIp} initialSection={probe.section}
          initialIntelQuery={probe.query} navNonce={probe.nonce} onNotify={onNotify} />
      )}
    </div>
  );
});

// Incoming log batches and connection polls don't change the diagnostic report.
const Probe = memo(NetworkProbePanel);
