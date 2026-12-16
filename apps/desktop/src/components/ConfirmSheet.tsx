import { tr } from "../interface";
import { useState } from "react";
import { formatError } from "../api";
import { AppleSheet } from "./AppleSheet";

interface Props {
  title: string;
  message: string;
  action: string;
  onCancel: () => void;
  onConfirm: () => Promise<void>;
  destructive?: boolean;
}

export function ConfirmSheet({ title, message, action, onCancel, onConfirm, destructive = true }: Props) {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const submit = async () => {
    if (pending) return;
    setPending(true);
    setError("");
    try {
      await onConfirm();
      onCancel();
    } catch (reason) {
      setError(formatError(reason));
      setPending(false);
    }
  };

  return (
    <AppleSheet
      open
      title={title}
      onClose={() => { if (!pending) onCancel(); }}
      dismissOnBackdrop={false}
      maxWidthClass="w-[min(410px,calc(100vw-2rem))]"
      footer={
        <>
          <button type="button" data-initial-focus disabled={pending} onClick={onCancel}
            className="hig-bezel rounded-lg px-4 py-1.5 text-xs">{tr("取消")}</button>
          <button type="button" disabled={pending} onClick={submit}
            className={`rounded-lg px-4 py-1.5 text-xs font-medium text-white disabled:opacity-50 ${destructive ? "bg-[var(--ds-red)]" : "bg-[var(--ds-accent)]"}`}>
            {pending ? tr("处理中…") : action}
          </button>
        </>
      }
    >
      <p className="break-words text-[13px] leading-relaxed">{message}</p>
      {error && <p role="alert" className="mt-3 break-words text-xs text-[var(--ds-red)]">{error}</p>}
    </AppleSheet>
  );
}
