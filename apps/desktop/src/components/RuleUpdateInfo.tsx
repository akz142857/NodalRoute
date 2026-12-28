import { memo } from "react";
import { tr, useLanguage } from "../interface";
import { formatRuleSize, parseRuleFailure } from "../offlineIp";
import type { RuleSetStatus } from "../types";

function reason(code: string) {
  const parsed = parseRuleFailure(code);
  switch (parsed.kind) {
    case "certificate": return tr("证书校验失败，请检查节点和系统时间");
    case "invalid": return tr("规则文件无效，请检查来源格式");
    case "too_large": return tr("规则文件超过 64 MB");
    case "storage": return tr("无法保存缓存，请检查可用空间");
    case "timeout": return tr("下载超时，请检查代理连接");
    case "http": return tr("来源返回 HTTP {0}", parsed.status);
    default: return tr("下载失败，请检查网络和代理");
  }
}

export const RuleUpdateInfo = memo(function RuleUpdateInfo({ rule }: { rule: RuleSetStatus }) {
  const language = useLanguage();
  const state = rule.runtime;
  const source = state?.source === "initial" ? (rule.bundled ? tr("正在使用内置规则") : tr("正在使用初始文件"))
    : state?.source === "cache" ? tr("正在使用缓存")
    : state?.source === "previous" ? tr("正在使用上一有效版本")
    : state?.source === "remote" ? tr("已加载远程规则")
    : rule.bundled ? tr("有内置副本") : tr("尚无运行数据");

  const dotTone = state?.source === "remote" || state?.source === "cache"
    ? "bg-[var(--ds-green)]"
    : state?.source === "previous"
    ? "bg-[var(--ds-amber)]"
    : "bg-[var(--ds-text-secondary)]/55";
  const sourceTone = state?.source === "previous" ? "text-[var(--ds-amber)] font-medium" : "";
  const sizeLabel = state ? formatRuleSize(state.size) : null;

  const date = (seconds: number) => new Date(seconds * 1000).toLocaleString(
    language === "en" ? "en-US" : "zh-CN",
    { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" },
  );

  return (
    <div className="mt-1 space-y-0.5 text-[11px] leading-relaxed text-[var(--ds-text-secondary)] tabular-nums">
      <div className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5">
        <span aria-hidden="true" className={`inline-block h-1.5 w-1.5 shrink-0 rounded-full ${dotTone}`} />
        <span className={sourceTone}>{source}</span>
        {state && state.updated > 0 && <span>· {tr("上次更新 {0}", date(state.updated))}</span>}
        {sizeLabel && <span>· {sizeLabel}</span>}
      </div>
      {state && state.next > 0 && (
        <div>
          {state.next * 1000 <= Date.now()
            ? tr("等待检查结果")
            : state.failure && state.failure !== "storage"
            ? tr("下次重试 {0}", date(state.next))
            : tr("下次检查 {0}", date(state.next))}
        </div>
      )}
      {state?.failure && (
        <div role="alert" className="text-[var(--ds-red)]">
          {reason(state.failure)}
        </div>
      )}
    </div>
  );
});
