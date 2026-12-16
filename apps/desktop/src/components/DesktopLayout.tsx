import { useEffect, useState, type CSSProperties, type ReactNode } from "react";
import { tr, useLanguage } from "../interface";

const storageKey = "nodalroute.sidebarWidth";
// Leave room for the TUN status and memory reading on the same line.
const min = 188;
// Reserve the same workspace as the original 216px sidebar at the 880px window minimum.
const maxWidth = () => Math.min(320, window.innerWidth - 664);

function loadWidth() {
  try {
    const value = Number(localStorage.getItem(storageKey));
    if (Number.isFinite(value) && value > 0) return value;
  } catch { /* Storage may be disabled. */ }
  return null;
}

// Keep resize updates local so dragging doesn't re-render the mounted workspaces.
export function DesktopLayout({ children }: { children: ReactNode }) {
  useLanguage();
  const [max, setMax] = useState(maxWidth);
  const [preferred, setPreferred] = useState(loadWidth);
  const [drag, setDrag] = useState<{ id: number; offset: number; width: number } | null>(null);
  const clamp = (value: number) => Math.max(min, Math.min(Math.round(value), max));
  const restingWidth = clamp(preferred ?? min);
  const width = drag ? clamp(drag.width) : restingWidth;

  useEffect(() => {
    // Shrinking the window only clamps the visible width, preserving the user's choice.
    const resize = () => setMax(maxWidth());
    window.addEventListener("resize", resize);
    return () => window.removeEventListener("resize", resize);
  }, []);

  function save(value: number | null) {
    setPreferred(value);
    try {
      if (value === null) localStorage.removeItem(storageKey);
      else localStorage.setItem(storageKey, String(value));
    } catch { /* Keep the width for this window. */ }
  }

  return (
    <div className="relative flex size-full overflow-hidden select-none bg-[var(--ds-surface)] text-[var(--ds-text-primary)]"
      style={{ "--sidebar-width": width + "px" } as CSSProperties}>
      <div role="separator" aria-orientation="vertical" tabIndex={0}
        aria-label={tr("调整侧栏宽度")} title={tr("拖动调整侧栏宽度，双击恢复默认宽度")}
        aria-valuenow={width} aria-valuemin={min} aria-valuemax={max}
        className="sidebar-resizer"
        onPointerDown={e => {
          if (!e.isPrimary || e.button !== 0) return;
          e.currentTarget.setPointerCapture(e.pointerId);
          setDrag({ id: e.pointerId, offset: e.clientX - width, width });
        }}
        onPointerMove={e => {
          if (drag?.id === e.pointerId) setDrag({ ...drag, width: e.clientX - drag.offset });
        }}
        onPointerUp={e => {
          if (drag?.id !== e.pointerId) return;
          const next = clamp(e.clientX - drag.offset);
          if (next !== restingWidth) save(next);
          setDrag(null);
        }}
        onLostPointerCapture={() => setDrag(null)}
        onDoubleClick={() => save(null)}
        onKeyDown={e => {
          const step = e.shiftKey ? 32 : 8;
          if (e.key === "ArrowLeft") save(clamp(width - step));
          else if (e.key === "ArrowRight") save(clamp(width + step));
          else if (e.key === "Home") save(min);
          else if (e.key === "End") save(max);
          else if (e.key === "Enter") save(null);
          else return;
          e.preventDefault();
        }}
      />
      {children}
    </div>
  );
}
