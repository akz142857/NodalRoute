import { tr, useLanguage } from "../interface";
import { memo, useEffect, useLayoutEffect, useRef, useState } from "react";
import type { RuleProvenance } from "../types";
import { formatOrigin } from "../api";

const PAGE_SIZE = 100;

export const RuleList = memo(function RuleList({ rules, loading = false, renderRow, resetKey }: {
  rules: RuleProvenance[];
  loading?: boolean;
  renderRow?: (rule: RuleProvenance) => React.ReactNode;
  resetKey?: string;
}) {
  useLanguage();
  const [page, setPage] = useState(0);
  const scrollRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    setPage(0);
  }, [resetKey]);
  useLayoutEffect(() => {
    if (scrollRef.current) scrollRef.current.scrollTop = 0;
  }, [resetKey, page]);
  const last = Math.max(0, Math.ceil(rules.length / PAGE_SIZE) - 1);
  const current = Math.min(page, last);
  const start = current * PAGE_SIZE;
  const end = Math.min(start + PAGE_SIZE, rules.length);
  return (
    <div className={renderRow ? "act-list act-rules hig-card" : "rounded-xl border hig-hairline bg-[var(--ds-surface-elevated)]/65 text-xs"}>
      {last > 0 && (
        <div className="flex items-center justify-end gap-3 border-b hig-hairline px-3 py-2">
          <span aria-live="polite">{start + 1}–{end} / {rules.length}</span>
          <button className="text-[var(--ds-accent)] disabled:opacity-40" disabled={!current}
            onClick={() => setPage(current - 1)}>{tr("上一页")}</button>
          <button className="text-[var(--ds-accent)] disabled:opacity-40" disabled={current >= last}
            onClick={() => setPage(current + 1)}>{tr("下一页")}</button>
        </div>
      )}
      <div ref={scrollRef} className={renderRow ? "act-scroll" : "max-h-[32rem] divide-y divide-[var(--ds-separator)] overflow-auto"}>
        {rules.slice(start, end).map(r => renderRow ? renderRow(r) : (
          <div key={r.index} className="flex items-center justify-between gap-3 px-3.5 py-2 hover:bg-[var(--ds-row-hover)]">
            <div className="mono min-w-0 flex-1 truncate">
              <span className="mr-2 text-[var(--ds-text-secondary)]">#{r.index}</span>
              <span title={r.summary}>{r.summary}</span>
            </div>
            <span title={formatOrigin(r.origin)} className="max-w-[45%] truncate rounded-md bg-[var(--ds-accent)]/12 px-2 py-0.5 text-[10.5px] font-medium text-[var(--ds-accent)]">
              {formatOrigin(r.origin)}
            </span>
          </div>
        ))}
        {!rules.length && (
          <div className="p-10 text-center text-[var(--ds-text-secondary)]">
            {loading ? tr("正在加载配置规则…") : tr("暂无匹配的配置规则")}
          </div>
        )}
      </div>
    </div>
  );
});
