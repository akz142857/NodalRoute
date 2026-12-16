import { isWindows } from "../platform";
import type { AppUpdateController } from "../hooks/useAppUpdate";
import { tr } from "../interface";

export function SidebarVersion({ update, onOpen }: { update: AppUpdateController; onOpen: () => void }) {
  const { currentVersion, availableVersion } = update;
  const label = [
    tr("当前版本 · {0}", currentVersion),
    availableVersion ? tr("可更新至 {0}", availableVersion) : tr("应用更新"),
  ].join(" · ");

  return (
    <div data-tauri-drag-region className={`flex h-[48px] shrink-0 items-center pr-1.5 ${isWindows ? "pl-3" : "pl-[84px]"}`}>
      <button type="button" onClick={onOpen} title={label} aria-label={label}
        className="flex h-6 min-w-0 items-center gap-[3px] rounded-md text-[11px] font-medium tracking-tight text-[var(--ds-text-secondary)] hover:bg-[var(--ds-row-hover)] hover:text-[var(--ds-text-primary)]">
        <span className="truncate">v{currentVersion}</span>
        {availableVersion && <span aria-hidden="true" className="size-1.5 shrink-0 rounded-full bg-[var(--ds-accent)]" />}
      </button>
    </div>
  );
}
