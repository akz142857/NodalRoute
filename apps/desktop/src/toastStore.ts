import { useSyncExternalStore } from "react";

export type ToastTone = "success" | "info" | "warning" | "error";

export interface ToastItem {
  id: string;
  tone: ToastTone;
  title: string;
  detail: string | null;
  count: number;
  durationMs: number;
  createdAt: number;
  paused: boolean;
}

export interface ToastHistoryItem {
  id: string;
  tone: ToastTone;
  title: string;
  detail: string | null;
  createdAt: number;
}

interface ToastState {
  active: ToastItem[];
  history: ToastHistoryItem[];
  announcement: string;
}

const MAX_VISIBLE = 4;
const MAX_HISTORY = 30;

let state: ToastState = {
  active: [],
  history: [],
  announcement: "",
};

const listeners = new Set<() => void>();
const timers = new Map<string, { timerId: number; startedAt: number; remainingMs: number }>();

function emit() {
  for (const fn of listeners) fn();
}

function setState(next: ToastState) {
  state = next;
  emit();
}

function classifyTone(raw: string): ToastTone {
  const s = raw.trim();
  if (
    /^\[[^\]]+\]/.test(s) ||
    /(失败|错误|无法|拒绝|崩溃|超时|冲突|异常|error|failed|could not|cannot|unable to|timed out|denied)/i.test(s)
  ) {
    return "error";
  }
  if (/(未启动|尚未|警告|注意|回滚|受限|风险|取消|暂未|没有远程|rolled back|restricted|unavailable|warning|no remote)/i.test(s)) {
    return "warning";
  }
  if (
    /(成功|已复制|已刷新|已保存|已导入|已更新|已启用|已开启|已关闭|已切换|已还原|已完成|通过|已删除|已安装|已下载|已应用|已停止|已启动|已重置|已恢复|copied|updated|saved|enabled|disabled|imported|started|stopped|restored|downloaded|deleted|switched)/i.test(
      s,
    )
  ) {
    return "success";
  }
  return "info";
}

function splitTitleDetail(raw: string): { title: string; detail: string | null } {
  const lines = raw
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length === 0) {
    return { title: "", detail: null };
  }
  if (lines.length === 1) {
    return { title: lines[0], detail: null };
  }
  return {
    title: lines[0],
    detail: lines.slice(1).join("\n"),
  };
}

function defaultDuration(tone: ToastTone, hasDetail: boolean): number {
  if (tone === "error") return hasDetail ? 7200 : 5600;
  if (tone === "warning") return 4800;
  if (tone === "success") return 3400;
  return 3800;
}

function scheduleDismiss(id: string, ms: number) {
  clearTimer(id);
  const timerId = window.setTimeout(() => {
    dismissToast(id);
  }, ms);
  timers.set(id, { timerId, startedAt: Date.now(), remainingMs: ms });
}

function clearTimer(id: string) {
  const entry = timers.get(id);
  if (entry) {
    window.clearTimeout(entry.timerId);
    timers.delete(id);
  }
}

function announceToScreenReader(text: string) {
  const doc = document as Document & {
    ariaNotify?: (message: string, options?: { priority?: "normal" | "high" }) => void;
  };
  if (typeof doc.ariaNotify === "function") {
    try {
      doc.ariaNotify(text, { priority: "normal" });
      return;
    } catch {
      // fall back to live region
    }
  }
  state = { ...state, announcement: text };
}

export function pushToast(
  rawMessage: string,
  opts?: { tone?: ToastTone; title?: string; detail?: string | null; durationMs?: number },
): string {
  const trimmed = rawMessage.trim();
  if (!trimmed && !opts?.title) return "";

  const parsed = splitTitleDetail(trimmed);
  const title = opts?.title ?? parsed.title;
  const detail = opts?.detail !== undefined ? opts.detail : parsed.detail;
  const tone = opts?.tone ?? classifyTone(trimmed);
  const durationMs = opts?.durationMs ?? defaultDuration(tone, !!detail);
  const now = Date.now();

  // Deduplicate rapid identical notifications within 1.8s
  const existing = state.active.find(
    (t) => t.title === title && t.detail === detail && now - t.createdAt < 1800,
  );
  if (existing) {
    const updated: ToastItem = {
      ...existing,
      count: existing.count + 1,
      createdAt: now,
      durationMs,
      paused: false,
    };
    const nextActive = [updated, ...state.active.filter((t) => t.id !== existing.id)];
    setState({ ...state, active: nextActive });
    scheduleDismiss(updated.id, durationMs);
    return updated.id;
  }

  const id = `toast-${now}-${Math.random().toString(36).slice(2, 7)}`;
  const item: ToastItem = {
    id,
    tone,
    title,
    detail,
    count: 1,
    durationMs,
    createdAt: now,
    paused: false,
  };

  const nextActive = [item, ...state.active];
  if (nextActive.length > MAX_VISIBLE) {
    const dropped = nextActive.splice(MAX_VISIBLE);
    for (const d of dropped) clearTimer(d.id);
  }

  const nextHistory: ToastHistoryItem[] = [
    { id, tone, title, detail, createdAt: now },
    ...state.history,
  ].slice(0, MAX_HISTORY);

  announceToScreenReader(detail ? `${title}。${detail}` : title);
  setState({
    ...state,
    active: nextActive,
    history: nextHistory,
  });
  scheduleDismiss(id, durationMs);
  return id;
}

export function dismissToast(id: string) {
  clearTimer(id);
  if (!state.active.some((t) => t.id === id)) return;
  setState({
    ...state,
    active: state.active.filter((t) => t.id !== id),
  });
}

export function pauseToast(id: string) {
  const entry = timers.get(id);
  if (entry) {
    const elapsed = Date.now() - entry.startedAt;
    const remainingMs = Math.max(600, entry.remainingMs - elapsed);
    window.clearTimeout(entry.timerId);
    timers.set(id, { timerId: 0, startedAt: 0, remainingMs });
  }
  const idx = state.active.findIndex((t) => t.id === id);
  if (idx === -1 || state.active[idx].paused) return;
  const nextActive = state.active.slice();
  nextActive[idx] = { ...nextActive[idx], paused: true };
  setState({ ...state, active: nextActive });
}

export function resumeToast(id: string) {
  const entry = timers.get(id);
  const item = state.active.find((t) => t.id === id);
  if (!item) return;
  const remaining = entry && entry.remainingMs > 0 ? entry.remainingMs : item.durationMs;
  scheduleDismiss(id, remaining);
  if (!item.paused) return;
  setState({
    ...state,
    active: state.active.map((t) => (t.id === id ? { ...t, paused: false } : t)),
  });
}

export function clearToastHistory() {
  setState({ ...state, history: [] });
}

export const toast = {
  notify: (msg: string) => pushToast(msg),
  success: (title: string, detail?: string | null) =>
    pushToast(title, { tone: "success", title, detail }),
  info: (title: string, detail?: string | null) =>
    pushToast(title, { tone: "info", title, detail }),
  warning: (title: string, detail?: string | null) =>
    pushToast(title, { tone: "warning", title, detail }),
  error: (title: string, detail?: string | null) =>
    pushToast(title, { tone: "error", title, detail }),
  dismiss: dismissToast,
};

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

function getSnapshot(): ToastState {
  return state;
}

export function useToastStore(): ToastState {
  return useSyncExternalStore(subscribe, getSnapshot, getSnapshot);
}

export function useToastHistory(): ToastHistoryItem[] {
  return useSyncExternalStore(subscribe, () => state.history, () => state.history);
}
