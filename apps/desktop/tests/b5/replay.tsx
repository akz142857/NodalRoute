// Experiment only. Never persisted or wired into normal desktop builds.
import { createContext, useContext, useLayoutEffect, useMemo, type ReactNode } from "react";
import { useRouteKey } from "../../src/evalStore";
import { pathScope } from "../../src/pathObservation";
import { runningSession } from "../../src/runtime";
import { useLanguage } from "../../src/interface";
import type { ChainPreview } from "../../src/chain";
import type { AiServiceReadiness, ExitService, PathTarget, RuntimeSnapshot, TargetPath } from "../../src/types";
import { evidence } from "./evidence";

type History = {
  key: string; profile: string | null;
  last?: TargetPath; pending?: NonNullable<ChainPreview["recovery"]>; previewAt?: string;
};
const Scope = createContext<History | null>(null);
function useHistory() {
  const history = useContext(Scope);
  if (!history) throw Error("Missing B5 session");
  return history;
}

export function Session({ snapshot, children }: { snapshot: RuntimeSnapshot; children: ReactNode }) {
  const route = useRouteKey();
  const { key, canReplay } = pathScope(snapshot, runningSession(snapshot), route);
  const profile = canReplay ? snapshot.active_profile_id : null;
  const history = useMemo<History>(() => ({ key, profile }), [key, profile]);
  return <Scope.Provider value={history}>{children}</Scope.Provider>;
}

export function useRememberPath(open: boolean, target: PathTarget | "default", result?: TargetPath) {
  const scope = useHistory();
  useLayoutEffect(() => {
    if (open || target === "default") scope.last = scope.profile && target !== "direct" ? result : undefined;
  }, [scope, open, target, result]);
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
  const path = context.last;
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
