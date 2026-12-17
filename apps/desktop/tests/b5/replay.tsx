// Experiment only. Never persisted or wired into normal desktop builds.
import { createContext, useContext, useLayoutEffect, useMemo, useState, type ReactNode } from "react";
import { useRouteKey } from "../../src/evalStore";
import { runningSession } from "../../src/runtime";
import { useLanguage } from "../../src/interface";
import type { ChainPreview } from "../../src/chain";
import type { AiServiceReadiness, ExitService, PathTarget, RuntimeSnapshot, TargetPath } from "../../src/types";
import { evidence } from "./evidence";

type Check = { target: "default" | PathTarget; result?: TargetPath; error?: string };
type History = {
  key: string; profile: string | null; port?: number | null; tun: string | null;
  last?: Check; pending?: NonNullable<ChainPreview["recovery"]>; previewAt?: string;
};
const Scope = createContext<History | null>(null);
const OverviewActive = createContext(false);
function useHistory() {
  const history = useContext(Scope);
  if (!history) throw Error("Missing B5 session");
  return history;
}

export function Session({ snapshot, onOverview, children }: {
  snapshot: RuntimeSnapshot; onOverview: boolean; children: ReactNode;
}) {
  const route = useRouteKey();
  const session = runningSession(snapshot);
  const { instance_id, active_profile_id: profile, routing_mode, kernel, tun } = snapshot;
  const port = tun.status === "active" ? tun.mixed_port : kernel.status === "running" ? kernel.mixed_port : null;
  const iface = tun.status === "active" ? tun.interface_name : null;
  const valid = session && !snapshot.tun_issue && route.startsWith((instance_id ?? "") + "/");
  const key = JSON.stringify([instance_id, session, profile, port, routing_mode, route, !!valid]);
  // A → B → A allocates a new object. Pending replies keep their old scope.
  const history = useMemo<History>(() => ({ key, profile: valid ? profile : null, port, tun: iface }), [key]);
  return <Scope.Provider value={history}>
    <OverviewActive.Provider value={onOverview}>{children}</OverviewActive.Provider>
  </Scope.Provider>;
}

export function usePathScope() {
  return { key: useHistory().key, onOverview: useContext(OverviewActive) };
}

const hosts = { gpt: "chatgpt.com", claude: "claude.ai", gemini: "gemini.google.com" };

export function useReplay(open: boolean) {
  const scope = useHistory();
  const en = useLanguage() === "en";
  const [check, update] = useState<Check>(() => open && scope.last ? scope.last : {target:"default"});
  const [restored, setRestored] = useState(() => open && !!scope.last);
  const { result } = check;
  // WebKit may hide an occluded window during a request. Keep that panel
  // mounted, but label the observation as historical when the user returns.
  useLayoutEffect(() => {
    if (!open) return;
    const markPrevious = () => { if (document.hidden) setRestored(true); };
    document.addEventListener("visibilitychange", markPrevious);
    return () => document.removeEventListener("visibilitychange", markPrevious);
  }, [open]);
  useLayoutEffect(() => {
    if (open && scope.profile && result && check.target !== "direct") scope.last = check;
  }, [scope, check, open, result]);
  function setCheck(next: Check) {
    // Only the user starting a check or resetting the target invalidates
    // history. A reply from an unmounted panel must not clear another panel.
    if (!next.result && next.error === undefined) {
      scope.last = undefined;
      setRestored(document.hidden);
    }
    const { target, result: response } = next;
    if (response && target !== "direct" && target !== "default") {
      const at = Date.parse(response.checked_at);
      if (response.path.host !== hosts[target] || response.port !== scope.port || response.tun_interface !== scope.tun
          || !Number.isFinite(at) || at > Date.now() + 5000) {
        update({ target, error: en ? "Check details do not match. Retest." : "检测记录不匹配，请重新检测。" });
        return;
      }
    }
    update(next);
  }
  const banner = restored && result ? <div role="status" style={{marginBottom:10}}>
    <strong>{en ? "Previous check" : "上次检测"} · {result.path.host}</strong>
    {" · "}{new Date(result.checked_at).toLocaleString(en ? "en" : "zh-CN", {hour12:false})}
    {" · "}{en ? "Check again for the current route." : "查看当前路径请重新检测。"}
  </div> : null;
  return [check, setCheck, banner] as const;
}

export function useRememberRecovery() {
  const scope = useHistory();
  return (pending: ChainPreview["recovery"]) => {
    scope.pending = pending && pending.profile === scope.profile ? pending : undefined;
    scope.previewAt = scope.pending ? new Date().toISOString() : undefined;
  };
}

export function ServiceEvidence({ service, sample }: {
  service: ExitService; sample?: AiServiceReadiness | null;
}) {
  const context = useHistory();
  const locale = useLanguage();
  const en = locale === "en";
  if (!context.profile || service === "antigravity") return null;
  const path = context.last?.result;
  const view = evidence({ context, service, profile: context.profile,
    report: sample ? { context, data: sample } : undefined,
    path: path ? { context, data: path } : undefined,
    recovery: context.pending ? { context, data: context.pending } : undefined,
  });
  const { route, exit, pending } = view;
  const stamp = (time: string) => new Date(time).toLocaleString(locale, {hour12:false});
  const labels = route.labels.map(label => en ? label.replace(/^策略组 /, "Group ").replace(/^节点 /, "Node ").replace(/^直连$/, "Direct") : label);
  return <details key={context.key} style={{marginTop:6, wordBreak:"normal", overflowWrap:"anywhere", lineHeight:1.6}}>
    <summary style={{cursor:"pointer", color:"var(--ds-accent)"}}>{en ? "Review evidence" : "核对记录"}</summary>
    <div>{view.host} · {en ? "Previous path" : "上次路径"} · {route.time
      ? <>{labels.join(" → ") || (en ? "Unknown" : "未确认")} · HTTP {route.status} · {stamp(route.time)}</>
      : en ? "No record" : "无记录"}</div>
    <div>{en ? "Independent exit" : "独立出口"} · {exit.value ?? (en ? "Unconfirmed" : exit.reason)}
      {exit.time && " · " + stamp(exit.time)}</div>
    {route.time && exit.time && <div>{en ? "Separate requests. The exit cannot be attributed to this node." : "两次请求独立，无法据此将出口归因于该节点。"}</div>}
    <div>{en ? "Profile change" : "本订阅变更"} · {pending && context.previewAt
      ? <>{pending.group} · {en ? "Previous" : "原选择"} {pending.previous} · {en ? "At last check" : "上次核对时"} {pending.current ?? "—"} · {stamp(context.previewAt)}</>
      : en ? "No saved observation" : "暂无回看记录"}</div>
  </details>;
}
