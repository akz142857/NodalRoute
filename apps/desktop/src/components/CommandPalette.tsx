import { tr, useLanguage } from "../interface";
import React, { useEffect, useId, useMemo, useState } from "react";
import { Search } from "lucide-react";
import { ModalDialog } from "./AppleSheet";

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
  useLanguage();
  const [query, setQuery] = useState("");
  const [selectedIdx, setSelectedIdx] = useState(0);
  const listId = useId();

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items;
    const terms = q.split(/\s+/);
    return items.filter((item) => {
      const hay = `${item.label} ${item.section} ${item.keywords ?? ""}`.toLowerCase();
      return terms.every((part) => hay.includes(part));
    });
  }, [items, query]);

  const activeIndex = Math.min(selectedIdx, Math.max(0, filtered.length - 1));
  const activeId = filtered.length ? `${listId}-${activeIndex}` : undefined;

  useEffect(() => {
    if (open && activeId) document.getElementById(activeId)?.scrollIntoView({ block: "nearest" });
  }, [open, activeId]);

  useEffect(() => {
    if (!open) {
      setQuery("");
      setSelectedIdx(0);
    }
  }, [open]);

  if (!open) return null;

  const execute = (item: CommandPaletteItem | undefined) => {
    if (!item) return;
    onClose();
    item.run();
  };

  return (
    <ModalDialog
      open={open}
      label={{ text: tr("命令面板") }}
      onClose={onClose}
      className="hig-sheet hig-command-palette w-[min(512px,calc(100vw-2rem))]"
    >
      <div className="flex items-center gap-2 border-b hig-hairline px-3 py-2">
        <Search className="h-4 w-4 shrink-0 text-[var(--ds-text-secondary)]" />
        <input
          data-initial-focus=""
          aria-label={tr("搜索命令")}
          role="combobox"
          aria-expanded={true}
          aria-controls={listId}
          aria-activedescendant={activeId}
          value={query}
          onChange={(event) => {
            setQuery(event.target.value);
            setSelectedIdx(0);
          }}
          onKeyDown={(event) => {
            if (event.nativeEvent.isComposing || event.keyCode === 229) return;
            if (event.key === "ArrowDown" || event.key === "ArrowUp") {
              if (!filtered.length) return;
              event.preventDefault();
              const offset = event.key === "ArrowDown" ? 1 : -1;
              setSelectedIdx((activeIndex + offset + filtered.length) % filtered.length);
            } else if (event.key === "Enter") {
              event.preventDefault();
              if (!event.repeat) execute(filtered[activeIndex]);
            }
          }}
          placeholder={tr("搜索命令、页面、Tailscale、分流模式或检测工具...")}
          className="w-full bg-transparent text-[13px] text-[var(--ds-text-primary)] placeholder:text-[var(--ds-text-secondary)] focus:outline-none"
        />
        <span className="mono shrink-0 rounded bg-black/6 px-1.5 py-0.5 text-[10px] text-[var(--ds-text-secondary)] dark:bg-white/10">
          ESC
        </span>
      </div>

      <div id={listId} role="listbox" aria-label={tr("可用命令")} className="max-h-[min(20rem,65vh)] overflow-auto p-1">
        {filtered.map((item, idx) => {
          const active = idx === activeIndex;
          const prevSection = idx > 0 ? filtered[idx - 1].section : null;
          return (
            <React.Fragment key={item.id}>
              {item.section !== prevSection && (
                <div aria-hidden="true" className="px-2.5 pb-1 pt-2 text-[10px] font-medium text-[var(--ds-text-secondary)]">
                  {item.section}
                </div>
              )}
              <button
                id={`${listId}-${idx}`}
                type="button"
                role="option"
                aria-selected={active}
                tabIndex={-1}
                onMouseDown={(event) => event.preventDefault()}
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
            {tr("未找到匹配「")}{query}{tr("」的命令")}
          </div>
        )}
      </div>
    </ModalDialog>
  );
});
