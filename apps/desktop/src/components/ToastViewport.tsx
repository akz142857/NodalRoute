import { tr } from "../interface";
import React, { useEffect, useRef, useState } from "react";
import { AlertCircle, AlertTriangle, Bell, CheckCircle2, Info, Trash2, X } from "lucide-react";
import {
  clearToastHistory,
  dismissToast,
  pauseToast,
  resumeToast,
  useToastHistory,
  useToastStore,
  type ToastTone,
} from "../toastStore";
import { formatRelativeTime } from "../api";

function toneVisual(tone: ToastTone): {
  icon: React.ReactNode;
  badgeBg: string;
  barColor: string;
} {
  switch (tone) {
    case "success":
      return {
        icon: <CheckCircle2 className="h-3.5 w-3.5" />,
        badgeBg: "bg-[var(--ds-green)]/15 text-[var(--ds-green)]",
        barColor: "bg-[var(--ds-green)]/70",
      };
    case "warning":
      return {
        icon: <AlertTriangle className="h-3.5 w-3.5" />,
        badgeBg: "bg-[var(--ds-amber)]/16 text-[var(--ds-amber)]",
        barColor: "bg-[var(--ds-amber)]/75",
      };
    case "error":
      return {
        icon: <AlertCircle className="h-3.5 w-3.5" />,
        badgeBg: "bg-[var(--ds-red)]/15 text-[var(--ds-red)]",
        barColor: "bg-[var(--ds-red)]/80",
      };
    default:
      return {
        icon: <Info className="h-3.5 w-3.5" />,
        badgeBg: "bg-[var(--ds-accent)]/15 text-[var(--ds-accent)]",
        barColor: "bg-[var(--ds-accent)]/75",
      };
  }
}

/**
 * Global Apple macOS Notification Viewport.
 * Uses popover="manual" top-layer stacking (zero layout shift) with hover/focus
 * pause, smart deduplication badges, keyboard dismiss, and screen-reader fallback.
 */
export const ToastViewport: React.FC = () => {
  const { active, announcement } = useToastStore();
  const popoverRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const el = popoverRef.current as
      | (HTMLDivElement & { showPopover?: () => void; hidePopover?: () => void })
      | null;
    if (!el || typeof el.showPopover !== "function") return;
    try {
      if (active.length > 0 && !el.matches(":popover-open")) {
        el.showPopover();
      } else if (active.length === 0 && el.matches(":popover-open")) {
        el.hidePopover?.();
      }
    } catch {
      // Safe progressive fallback to fixed z-index positioning
    }
  }, [active.length]);

  const handleDismiss = (id: string, idx: number) => {
    dismissToast(id);
    // Focus management: move focus to next remaining toast close button if dismissing via keyboard
    const remaining = active.filter((t) => t.id !== id);
    if (remaining.length > 0) {
      const nextTarget = remaining[Math.min(idx, remaining.length - 1)];
      requestAnimationFrame(() => {
        document.getElementById(`toast-close-${nextTarget.id}`)?.focus();
      });
    }
  };

  return (
    <>
      {/* Persistent visually-hidden ARIA live region fallback for ariaNotify() */}
      <div className="sr-only" aria-live="polite" aria-atomic="true">
        {announcement}
      </div>

      <div
        ref={popoverRef}
        {...({ popover: "manual" } as Record<string, string>)}
        role="region"
        aria-label={tr("系统通知")}
        className={`hig-toast-viewport ${active.length === 0 ? "pointer-events-none" : ""}`}
      >
        <div className="flex flex-col gap-2">
          {active.map((item, idx) => {
            const v = toneVisual(item.tone);
            return (
              <div
                key={item.id}
                onMouseEnter={() => pauseToast(item.id)}
                onMouseLeave={() => resumeToast(item.id)}
                onFocus={() => pauseToast(item.id)}
                onBlur={(e) => {
                  if (!e.currentTarget.contains(e.relatedTarget as Node | null)) {
                    resumeToast(item.id);
                  }
                }}
                className="hig-toast-banner pointer-events-auto relative overflow-hidden rounded-2xl border border-[var(--ds-separator)] px-3.5 py-3"
              >
                <div className="flex items-start gap-2.5">
                  <div
                    className={`mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-[7px] ${v.badgeBg}`}
                  >
                    {v.icon}
                  </div>

                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5">
                      <span className="break-words text-[12.5px] font-semibold leading-snug tracking-[-0.01em] text-[var(--ds-text-primary)]">
                        {item.title}
                      </span>
                      {item.count > 1 && (
                        <span className="mono shrink-0 rounded-full bg-black/8 px-1.5 py-0.5 text-[10px] font-medium text-[var(--ds-text-secondary)] dark:bg-white/12">
                          ×{item.count}
                        </span>
                      )}
                    </div>
                    {item.detail && (
                      <p className="mono mt-1 max-h-20 overflow-y-auto whitespace-pre-wrap break-all text-[11px] leading-relaxed text-[var(--ds-text-secondary)]">
                        {item.detail}
                      </p>
                    )}
                  </div>

                  <button
                    id={`toast-close-${item.id}`}
                    type="button"
                    aria-label={tr("关闭通知")}
                    onClick={() => handleDismiss(item.id, idx)}
                    className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full text-[var(--ds-text-secondary)]/75 transition hover:bg-black/8 hover:text-[var(--ds-text-primary)] dark:hover:bg-white/12"
                  >
                    <X className="h-3 w-3" />
                  </button>
                </div>

                {/* Subtle lifetime hairline progress bar (pauses cleanly on hover/focus) */}
                <div className="absolute inset-x-0 bottom-0 h-[2px] bg-black/5 dark:bg-white/6">
                  <div
                    key={`${item.id}-${item.count}`}
                    className={`hig-toast-progress h-full ${v.barColor}`}
                    style={{
                      animationDuration: `${item.durationMs}ms`,
                      animationPlayState: item.paused ? "paused" : "running",
                    }}
                  />
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </>
  );
};

/**
 * Compact Apple Notification History trigger for the top titlebar so users
 * can always review recently dismissed notifications without cluttering pages.
 */
export const NotificationHistoryButton: React.FC = () => {
  const history = useToastHistory();
  const [open, setOpen] = useState(false);
  const [lastSeenAt, setLastSeenAt] = useState(0);
  const containerRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);

  const unreadCount = history.filter((h) => h.createdAt > lastSeenAt).length;
  const hasUnreadError = history.some((h) => h.createdAt > lastSeenAt && h.tone === "error");

  useEffect(() => {
    if (!open) return;
    const onDocDown = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.isComposing || e.keyCode === 229) return;
      if (e.key === "Escape") {
        e.stopPropagation();
        setOpen(false);
        triggerRef.current?.focus({ preventScroll: true });
      }
    };
    document.addEventListener("mousedown", onDocDown);
    window.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDocDown);
      window.removeEventListener("keydown", onKey);
    };
  }, [open]);

  const toggle = () => {
    const next = !open;
    setOpen(next);
    if (next && history.length > 0) {
      setLastSeenAt(history[0].createdAt);
    }
  };

  return (
    <div ref={containerRef} className="relative">
      <button
        ref={triggerRef}
        type="button"
        onClick={toggle}
        aria-expanded={open}
        aria-haspopup="dialog"
        aria-label={tr("通知记录")}
        title={tr("查看近期通知记录")}
        className="hig-toolbar-btn relative"
      >
        <Bell aria-hidden="true" className="h-[15px] w-[15px]" />
        {unreadCount > 0 && (
          <span
            aria-hidden="true"
            className={`absolute right-1.5 top-1.5 h-1.5 w-1.5 rounded-full ${
              hasUnreadError ? "bg-[var(--ds-red)]" : "bg-[var(--ds-accent)]"
            }`}
          />
        )}
      </button>

      {open && (
        <div
          role="dialog"
          aria-label={tr("通知记录")}
          className="hig-glass absolute right-0 top-full z-50 mt-2 w-80 overflow-hidden rounded-2xl border border-[var(--ds-separator)] shadow-2xl"
        >
          <div className="flex items-center justify-between border-b border-[var(--ds-separator)] px-3.5 py-2.5">
            <span className="text-[12px] font-semibold">{tr("近期通知 (")}{history.length})</span>
            {history.length > 0 && (
              <button
                type="button"
                onClick={() => clearToastHistory()}
                className="inline-flex items-center gap-1 text-[11px] text-[var(--ds-text-secondary)] hover:text-[var(--ds-red)]"
              >
                <Trash2 className="h-3 w-3" />
                {tr("清空")}
              </button>
            )}
          </div>

          <div className="max-h-72 divide-y divide-[var(--ds-separator)] overflow-y-auto">
            {history.length > 0 ? (
              history.map((item) => {
                const v = toneVisual(item.tone);
                return (
                  <div key={item.id} className="flex items-start gap-2.5 px-3.5 py-2.5">
                    <span
                      className={`mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-[6px] ${v.badgeBg}`}
                    >
                      {v.icon}
                    </span>
                    <div className="min-w-0 flex-1">
                      <div className="flex items-baseline justify-between gap-2">
                        <span className="truncate text-[12px] font-medium">{item.title}</span>
                        <span className="shrink-0 text-[10px] text-[var(--ds-text-secondary)] tabular-nums">
                          {formatRelativeTime(new Date(item.createdAt).toISOString())}
                        </span>
                      </div>
                      {item.detail && (
                        <p className="mono mt-0.5 line-clamp-2 whitespace-pre-wrap break-all text-[10.5px] text-[var(--ds-text-secondary)]">
                          {item.detail}
                        </p>
                      )}
                    </div>
                  </div>
                );
              })
            ) : (
              <div className="py-8 text-center text-[11.5px] text-[var(--ds-text-secondary)]">
                {tr("暂无历史通知")}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
