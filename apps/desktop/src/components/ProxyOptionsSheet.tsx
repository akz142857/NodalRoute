import { tr } from "../interface";
import { useState } from "react";
import { AppleSheet } from "./AppleSheet";

type Props = {
  summary: string;
  kernelReady: boolean;
  onClose: () => void;
  onApply: (choice: "keep" | "takeover") => Promise<void>;
};

export function ProxyOptionsSheet({ summary, kernelReady, onClose, onApply }: Props) {
  const [takeover, setTakeover] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");

  const apply = async () => {
    if (pending || (takeover && !kernelReady)) return;
    setPending(true);
    setError("");
    try {
      await onApply(takeover ? "takeover" : "keep");
    } catch {
      setError(takeover ? tr("未能接管系统代理，请检查网络设置后重试。") : tr("未能清除还原记录，请重试。"));
      setPending(false);
    }
  };

  return (
    <AppleSheet
      open
      title={tr("系统代理选项")}
      subtitle={summary}
      maxWidthClass="w-[min(430px,calc(100vw-2rem))]"
      onClose={() => { if (!pending) onClose(); }}
      footer={
        <>
          <button type="button" disabled={pending} onClick={onClose}
            className="hig-bezel rounded-lg px-4 py-1.5 text-xs">{tr("取消")}</button>
          <button type="button" disabled={pending || (takeover && !kernelReady)} onClick={apply}
            className="rounded-lg bg-[var(--ds-accent)] px-4 py-1.5 text-xs font-medium text-[var(--ds-on-accent)] disabled:opacity-50">
            {pending ? tr("处理中…") : takeover ? tr("切换代理") : tr("保留设置")}
          </button>
        </>
      }
    >
      <fieldset disabled={pending} className="space-y-4">
        <legend className="sr-only">{tr("选择系统代理的处理方式")}</legend>
        <label className="flex items-start gap-2.5">
          <input type="radio" name="proxy-choice" checked={!takeover}
            aria-labelledby="proxy-keep" aria-describedby="proxy-keep-description"
            onChange={() => { setTakeover(false); setError(""); }} className="mt-1 accent-[var(--ds-accent)]" />
          <span className="text-[13px] font-medium">
            <span id="proxy-keep">{tr("保留当前设置")}</span>
            <span id="proxy-keep-description" className="mt-0.5 block text-xs font-normal leading-relaxed text-[var(--ds-text-secondary)]">
              {tr("不更改系统代理。NodalRoute 会清除上次接管时保存的还原记录。")}
            </span>
          </span>
        </label>
        <label className="flex items-start gap-2.5">
          <input type="radio" name="proxy-choice" checked={takeover} disabled={!kernelReady}
            aria-labelledby="proxy-takeover" aria-describedby="proxy-takeover-description"
            onChange={() => { setTakeover(true); setError(""); }} className="mt-1 accent-[var(--ds-accent)]" />
          <span className="text-[13px] font-medium">
            <span id="proxy-takeover" className={!kernelReady ? "text-[var(--ds-text-secondary)]" : undefined}>{tr("改用 NodalRoute")}</span>
            <span id="proxy-takeover-description" className="mt-0.5 block text-xs font-normal leading-relaxed text-[var(--ds-text-secondary)]">
              {kernelReady ? tr("替换当前系统代理。使用原代理的连接可能会中断。") : tr("请先在概览中点按「启动代理」，再切换系统代理。")}
            </span>
          </span>
        </label>
      </fieldset>
      {error && <p role="alert" className="mt-3 text-xs text-[var(--ds-red)]">{error}</p>}
    </AppleSheet>
  );
}
