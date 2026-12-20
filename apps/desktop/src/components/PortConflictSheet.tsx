import { useEffect, useId, useRef, useState } from "react";
import { AppWindow, CircleCheck, LoaderCircle, RefreshCw, TriangleAlert } from "lucide-react";
import { api } from "../api";
import { tr, useLanguage } from "../interface";
import type { PortConflict, PortInspection } from "../types";
import { ModalDialog } from "./AppleSheet";

type Props = {
  conflict: PortConflict;
  onClose: () => void;
  onEdit: () => void;
  onRetry: () => void;
};

const secondary = "hig-bezel rounded-lg px-3.5 py-1.5 text-[13px] font-medium disabled:opacity-50";
const primary = "rounded-lg px-4 py-1.5 text-[13px] text-white font-medium transition hover:brightness-95 disabled:opacity-50";

export function PortConflictSheet({ conflict, onClose, onEdit, onRetry }: Props) {
  useLanguage();
  const titleId = useId();
  const [view, setView] = useState<PortInspection>();
  const [confirm, setConfirm] = useState(false);
  const [pending, setPending] = useState(true);
  const [error, setError] = useState(false);
  const locked = useRef(false);
  const cancel = useRef<HTMLButtonElement>(null);
  const status = view?.status;
  const force = status === "force";
  const available = status === "available";
  const owner = view?.owners[0];
  const name = owner?.process;
  const protocol = (view?.tcp ?? conflict.tcp) ? "TCP" : "UDP";

  useEffect(() => {
    let live = true;
    api.inspectPortConflict(conflict.id)
      .then(result => { if (live) setView(result); })
      .catch(() => { if (live) setError(true); })
      .finally(() => { if (live) setPending(false); });
    return () => { live = false; };
  }, [conflict.id]);

  const run = async (release: boolean) => {
    if (locked.current || pending) return;
    if (release && (!confirm || !view?.ticket)) return;
    locked.current = true;
    setPending(true);
    setError(false);
    try {
      const result = release && view?.ticket
        ? await api.releasePortConflict(conflict.id, view.ticket, force)
        : await api.inspectPortConflict(conflict.id);
      setView(result);
      if (result.status === "available") onRetry();
    } catch {
      setView(undefined);
      setError(true);
    } finally {
      setConfirm(false);
      setPending(false);
      locked.current = false;
    }
  };

  const changeStep = (next: boolean) => {
    setConfirm(next);
    cancel.current?.focus();
  };
  const close = () => {
    if (locked.current) return;
    if (confirm) changeStep(false);
    else onClose();
  };
  const title = confirm
    ? (force ? tr("强制终止 {0}？", name) : tr("停止进程 {0} 并接管端口？", name))
    : available ? tr("端口 {0} 已可用", conflict.port) : tr("代理端口 {0} 已被占用", conflict.port);
  const summary = confirm
    ? (force ? tr("强制终止可能导致未保存的数据丢失，并中断该进程的所有连接。")
      : tr("正在使用此进程的网络连接可能会中断。"))
    : available ? tr("可以使用原端口重新启动。")
    : tr("NodalRoute 无法使用此端口，未切换到其他端口。");
  const detail = error ? tr("检测失败或确认已过期，请重新检测。")
    : pending ? (confirm ? tr("正在等待进程退出并检查端口…") : tr("正在检测端口…"))
    : confirm ? tr("端口 {0} 释放后，NodalRoute 将自动重试启动。", conflict.port)
    : status === "unknown" ? tr("未找到占用程序，端口可能还在释放。请稍后重新检测。")
    : status === "protected" ? tr("无法安全停止该端口上的进程。请在对应应用中手动关闭代理。")
    : status === "changed" ? tr("端口占用情况已变化。请重新检测或重新启动。")
    : status === "failed" ? tr("未能释放端口。请手动退出对应应用后重新检测。")
    : force ? tr("进程没有响应退出请求。你可以手动退出应用，或确认强制终止。")
    : available ? "" : tr("可以先退出占用程序再重新检测，或由 NodalRoute 请求它退出。");
  const Icon = pending ? LoaderCircle : available ? CircleCheck : TriangleAlert;

  return <ModalDialog open label={{ titleId }} onClose={close} dismissOnBackdrop={false}
    className="hig-sheet w-[min(480px,calc(100vw-2rem))]">
    <div className="max-h-[calc(100vh-3rem)] overflow-auto rounded-2xl">
      <div className="px-6 pt-6 pb-5">
        <div className="flex items-center gap-3.5">
          <div className={`grid size-11 shrink-0 place-items-center rounded-[13px] ${available
            ? "bg-emerald-500/12 text-emerald-600 dark:text-emerald-400"
            : confirm ? "bg-red-500/10 text-red-600 dark:text-red-400" : "bg-amber-500/13 text-amber-600 dark:text-amber-400"}`}>
            <Icon aria-hidden className={`size-6 ${pending ? "motion-safe:animate-spin" : ""}`} />
          </div>
          <div className="min-w-0">
            <h1 id={titleId} className="break-words text-[17px] leading-6 font-semibold tracking-tight">{title}</h1>
            <p className="mt-1 text-[13px] leading-5 text-[var(--ds-text-secondary)]">{summary}</p>
          </div>
        </div>
        {view?.owners.map(o => <div key={o.pid + o.address}
          className="mt-5 rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-control-bg)] px-4">
          <div className="flex items-center gap-3 py-3.5">
            <span className="grid size-9 shrink-0 place-items-center rounded-[10px] border border-[var(--ds-separator)] bg-[var(--ds-card-bg)] text-[var(--ds-accent)] shadow-xs">
              <AppWindow aria-hidden className="size-5" />
            </span>
            <div className="min-w-0 flex-1">
              <p className="break-words text-sm font-semibold"><bdi>{o.application || o.process}</bdi></p>
              <p className="mt-0.5 break-all text-xs text-[var(--ds-text-secondary)]">{o.application ? <bdi>{o.process}</bdi> : tr("进程")}</p>
            </div>
            <span className="font-mono text-xs text-[var(--ds-text-secondary)]">PID {o.pid}</span>
          </div>
          <div className="flex items-center gap-2 border-t border-[var(--ds-separator)] py-3 text-xs">
            <span className="mr-auto text-[var(--ds-text-secondary)]">{tr("监听地址")}</span>
            <span className="select-text font-mono text-[13px]">{o.address}</span>
            <span className="rounded-md bg-[var(--ds-control-hover)] px-1.5 py-0.5 text-[10px] font-semibold">{protocol}</span>
          </div>
        </div>)}
        {detail && <p role={error || force ? "alert" : "status"} className="mt-4 text-[13px] leading-5 text-[var(--ds-text-secondary)]">{detail}</p>}
      </div>
      <div className="flex flex-wrap items-center justify-end gap-2 border-t border-[var(--ds-separator)] px-5 py-4">
        <button type="button" ref={cancel} data-initial-focus disabled={pending && !!view} className={confirm ? secondary + " order-last" : secondary} onClick={close}>{tr("取消")}</button>
        {confirm ? <button type="button" className={primary + " mr-auto bg-red-600"} disabled={pending} onClick={() => void run(true)}>
          {pending ? tr("处理中…") : force ? tr("确认强制终止") : tr("确认接管")}
        </button> : <>
          <button type="button" disabled={pending} className="mr-auto px-2 py-1.5 text-[13px] text-[var(--ds-accent)] disabled:opacity-50"
            onClick={onEdit}>{tr("修改端口")}</button>
          <button type="button" disabled={pending} className={secondary + " inline-flex items-center gap-1.5"} onClick={() => void run(false)}>
            <RefreshCw aria-hidden className="size-3.5" />{available ? tr("重试启动") : tr("重新检测")}
          </button>
          {!available && <button type="button" disabled={pending || !view?.ticket}
            className={primary + (force ? " bg-red-600" : " bg-[var(--ds-accent)]")} onClick={() => changeStep(true)}>
            {force ? tr("强制终止…") : tr("释放并接管")}
          </button>}
        </>}
      </div>
    </div>
  </ModalDialog>;
}
