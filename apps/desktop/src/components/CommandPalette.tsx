import React, { useEffect, useMemo, useRef, useState } from "react";
import { Search } from "lucide-react";

export interface CommandPaletteItem {
  id: string;
  section: string;
  label: string;
  keywords?: string;
  shortcut?: string;
  danger?: boolean;
  icon?: React.ReactNode;
  run: () => void;
}

interface Props {
  open: boolean;
  items: CommandPaletteItem[];
  onClose: () => void;
}

export const CommandPalette: React.FC<Props> = React.memo(({ open, items, onClose }) => {
  const [query, setQuery] = useState("");
  const [selectedIdx, setSelectedIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items;
    return items.filter((item) => {
      const hay = `${item.label} ${item.section} ${item.keywords ?? ""}`.toLowerCase();
      return q.split(/\s+/).every((part) => hay.includes(part));
    });
  }, [items, query]);

  useEffect(() => {
    if (!open) {
      setQuery("");
      setSelectedIdx(0);
      return;
    }
    requestAnimationFrame(() => inputRef.current?.focus());
  }, [open]);

  useEffect(() => {
    setSelectedIdx(0);
  }, [query]);

  if (!open) return null;

  const execute = (item: CommandPaletteItem | undefined) => {
    if (!item) return;
    onClose();
    item.run();
  };

  return (
    <div
      onClick={onClose}
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/40 pt-20 backdrop-blur-xs"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        onKeyDown={(e) => {
          if (e.nativeEvent.isComposing || e.keyCode === 229) return;
          if (e.key === "Escape") {
            e.preventDefault();
            onClose();
          } else if (e.key === "ArrowDown") {
            e.preventDefault();
            setSelectedIdx((i) => (filtered.length > 0 ? (i + 1) % filtered.length : 0));
          } else if (e.key === "ArrowUp") {
            e.preventDefault();
            setSelectedIdx((i) =>
              filtered.length > 0 ? (i - 1 + filtered.length) % filtered.length : 0,
            );
          } else if (e.key === "Enter") {
            e.preventDefault();
            execute(filtered[selectedIdx]);
          }
        }}
        className="hig-menu w-full max-w-lg overflow-hidden shadow-2xl"
      >
        <div className="flex items-center gap-2 border-b hig-hairline px-3 py-2">
          <Search className="h-4 w-4 shrink-0 text-[var(--ds-text-secondary)]" />
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="搜索命令、页面、Tailscale、分流模式或检测工具..."
            className="w-full bg-transparent text-[13px] text-[var(--ds-text-primary)] placeholder:text-[var(--ds-text-secondary)] focus:outline-none"
          />
          <span className="mono shrink-0 rounded bg-black/6 px-1.5 py-0.5 text-[10px] text-[var(--ds-text-secondary)] dark:bg-white/10">
            ESC
          </span>
        </div>

        <div className="max-h-80 overflow-auto p-1">
          {filtered.map((item, idx) => {
            const active = idx === selectedIdx;
            const prevSection = idx > 0 ? filtered[idx - 1].section : null;
            return (
              <React.Fragment key={item.id}>
                {item.section !== prevSection && (
                  <div className="px-2.5 pb-1 pt-2 text-[10px] font-medium text-[var(--ds-text-secondary)]">
                    {item.section}
                  </div>
                )}
                <button
                  type="button"
                  onMouseEnter={() => setSelectedIdx(idx)}
                  onClick={() => execute(item)}
                  className={`flex h-7 w-full items-center justify-between rounded-md px-2.5 text-left text-[13px] transition ${
                    active
                      ? "bg-[var(--ds-accent-fill)] text-[var(--ds-on-accent)]"
                      : item.danger
                        ? "text-[var(--ds-red)] hover:bg-rose-500/10"
                        : "text-[var(--ds-text-primary)]"
                  }`}
                >
                  <span className="flex items-center gap-2 truncate">
                    {item.icon}
                    <span className="truncate">{item.label}</span>
                  </span>
                  {item.shortcut && (
                    <span className="mono ml-2 shrink-0 text-[11px] opacity-70">
                      {item.shortcut}
                    </span>
                  )}
                </button>
              </React.Fragment>
            );
          })}
          {filtered.length === 0 && (
            <div className="px-3 py-6 text-center text-xs text-[var(--ds-text-secondary)]">
              未找到匹配「{query}」的命令
            </div>
          )}
        </div>
      </div>
    </div>
  );
});
