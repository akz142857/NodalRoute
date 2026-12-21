import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { observeExit, type ExitBaseline } from "./serviceExit";
import { api } from "./api";
import { useEvalExitInputs } from "./evalStore";
import { tr } from "./interface";
import { pushToast } from "./toastStore";
import type { ExitPolicy, ExitService, ExitStatus, RuntimeSnapshot } from "./types";

export const serviceNames = {
  openai: "OpenAI · ChatGPT · Codex",
  claude: "Claude · Claude Code",
  gemini: "Gemini · AI Studio",
  antigravity: "Antigravity",
};
export const services = Object.keys(serviceNames) as ExitService[];
export const modes = { notify: "提示", confirm: "确认", block: "拦截" } as const;

export function different(a: ExitPolicy, b: ExitPolicy) {
  return a.mode !== b.mode || services.some(s => a.services.includes(s) !== b.services.includes(s));
}

type Note = { at: number; type: "denied" | "direct" | "mixed" | "changed" | "lease" | "restored" | "uncertain"; mode: ExitPolicy["mode"]; affected: ExitService[] };

export function describe(note: Note) {
  if (note.type === "denied") {
    const name = serviceNames[note.affected[0]].split(" · ")[0];
    return note.mode === "confirm" ? tr("已拦截 {0} 连接，无法保证走代理。需要时可在「出口保护」临时放行。", name) :
      tr("已拦截 {0} 连接，无法保证走代理。请在「出口保护」检查分流。", name);
  }
  if (note.type === "lease") return tr("已临时放行，原有分流规则仍然生效。");
  if (note.type === "restored") return tr("临时放行已结束。");
  if (note.type === "changed") return tr("检测到出口 IP 变化，仅提醒。");
  if (note.type === "uncertain") return tr("无法核实保护状态，请检查内核。");
  const reason = note.type === "direct" ? tr("预计直连") : tr("策略组含直连或未知出口");
  const action = note.mode === "notify" ? tr("仅提示，连接不受影响") :
    note.mode === "confirm" ? tr("新连接将被拒绝，可在「出口保护」临时放行") : tr("将拦截匹配的新连接");
  return reason + " · " + action;
}

// Observe actual backend transitions even when the page isn't open. Never
// sample the network here or count predictions as intercepted requests.
export function useExitProtection(snapshot: RuntimeSnapshot, viewing: boolean) {
  const { report: latest, routeKey, lastError } = useEvalExitInputs();
  const [status, setStatus] = useState<ExitStatus | null>(null);
  const [failed, setFailed] = useState(false);
  const [history, setHistory] = useState<Note[]>([]);
  const [changes, setChanges] = useState<ExitService[]>([]);
  const prior = useRef(new Map<string, ExitBaseline>());
  const last = useRef("");
  const lastToast = useRef(0);
  const generation = useRef(0);
  const accept = useCallback((next: ExitStatus) => {
    setFailed(false);
    setStatus(prev => prev && prev.revision > next.revision ? prev : next);
  }, []);
  const refresh = useCallback(async () => {
    const id = ++generation.current;
    try {
      const next = await api.exitProtection();
      if (id === generation.current && next) accept(next);
    } catch { if (id === generation.current) setFailed(true); }
  }, [accept]);
  useEffect(() => {
    void refresh();
    return () => { generation.current++; };
  }, [refresh, snapshot.revision, snapshot.instance_id, routeKey]);
  const viewingRef = useRef(viewing);
  viewingRef.current = viewing;
  const record = useCallback((note: Note) => {
    setHistory(prev => [note, ...prev.slice(0, 19)]);
    if (viewingRef.current || (note.at - lastToast.current < 3000 && note.type !== "uncertain" && note.type !== "denied")) return;
    lastToast.current = note.at;
    pushToast(tr("出口保护") + "\n" + describe(note), { tone: note.type === "restored" || note.type === "lease" ? "info" : "warning" });
  }, []);
  const [unread, setUnread] = useState(false);
  useEffect(() => { if (viewing) setUnread(false); }, [viewing]);
  useEffect(() => {
    let disposed = false;
    const listening = api.onExitDenied(event => {
      if (disposed) return;
      if (!viewingRef.current) setUnread(true);
      record({type:"denied", mode:event.mode, at:Date.parse(event.at), affected:[event.service]});
    });
    return () => {
      disposed = true;
      void listening.then(stop => stop()).catch(() => {});
    };
  }, [record]);

  const active = status?.applied;
  const risks = useMemo(
    () =>
      status?.paths.filter(
        p =>
          active?.services.includes(p.service) &&
          p.service !== status.lease?.service &&
          (p.path === "direct" || p.path === "mixed"),
      ) ?? [],
    [status, active],
  );
  const key = status?.uncertain ? "uncertain" : status?.lease ? "lease" :
    risks.length ? risks.map(p => p.service + p.path).join() + active?.mode : "";
  useEffect(() => {
    if (!status || last.current === key) return;
    const prev = last.current;
    last.current = key;
    const type = status.uncertain ? "uncertain" : status.lease ? "lease" :
      risks.some(p => p.path === "direct") ? "direct" : risks.length ? "mixed" : prev === "lease" ? "restored" : null;
    if (prev === "lease" && type && type !== "restored" && type !== "uncertain") {
      record({at: Date.now(), type:"restored", affected:[], mode:status.policy.mode});
    }
    if (type) record({ at: Date.now(), type, mode: status.tun && active?.mode === "confirm" ? "block" : active?.mode ?? status.policy.mode,
      affected: status.lease ? [status.lease.service] : risks.map(r => r.service) });
  }, [key, status, risks, active, record]);

  // Observations are local to one runtime/route and active policy.
  // Exit status and evaluation arrive over independent IPC channels.
  const report = active && !failed && !lastError && !status.uncertain &&
    routeKey === `${snapshot.instance_id ?? ""}/${status.route}` ? latest : null;
  const scope = JSON.stringify([routeKey, active?.mode, active?.services]);
  useEffect(() => { prior.current.clear(); }, [scope]);
  useEffect(() => {
    if (!active || !report?.via_proxy) {
      setChanges(prev => (prev.length ? [] : prev));
      return;
    }
    const changed = active.services.filter(service => {
      const sample = report.services?.find(s => s.id === service);
      return sample && observeExit(prior.current, sample);
    });
    setChanges(prev =>
      prev.length === changed.length && prev.every((v, i) => v === changed[i]) ? prev : changed,
    );
    if (changed.length) record({at: Date.now(), type:"changed", affected: changed, mode: active.mode});
  }, [report?.generated_at, scope, record]);

  const clear = useCallback(() => setHistory([]), []);
  const attention = Boolean(unread || key || changes.length);
  return useMemo(
    () => ({ status, accept, refresh, failed, history, changes, risks, report, attention, clear }),
    [status, accept, refresh, failed, history, changes, risks, report, attention, clear],
  );
}
