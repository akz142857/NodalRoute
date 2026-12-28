import { isWindows } from "../platform";
import { invoke } from "@tauri-apps/api/core";
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { RefreshCw } from "lucide-react";
import { ConfirmSheet } from "./ConfirmSheet";
import { statusLabel, tr, useLanguage } from "../interface";
import type { RuleSetStatus } from "../types";

interface Source { identity: string; host: string; tag: string; proxy: boolean }
interface Version { sha256: string; bytes: number; hit: string; miss: string; verified_at: number }
interface Status {
  sources: Source[];
  running: boolean;
  loaded: boolean;
  tun_busy: boolean;
  route: number;
  record?: {
    token: string; source: Source; automatic: boolean; checked_at: number; failures: number; next_check: number; last_failure?: string;
    current?: Version; previous?: Version; staged?: Version;
  };
}

const button = "hig-bezel rounded-lg px-2.5 py-1.5 disabled:opacity-50";
const caption = "text-[var(--ds-text-secondary)]";
const primary = "rounded-lg bg-[var(--ds-accent)] px-3 py-1.5 font-medium text-white disabled:opacity-50";
const field = "hig-input w-full min-w-0 rounded-lg px-2 py-1.5";

function versionRow(label: string, locale: string, version?: Version) {
  if (!version) return null;
  return (
    <div className="flex min-w-0 flex-wrap items-baseline gap-x-3 gap-y-1 tabular-nums">
      <span className="font-medium">{label}</span>
      <span className="mono select-text break-all text-[11px]" title={version.sha256}>
        SHA-256 {version.sha256.slice(0, 12)}…
      </span>
      <span className={caption}>{version.bytes.toLocaleString(locale)} B · {new Date(version.verified_at * 1000).toLocaleString(locale)}</span>
    </div>
  );
}

function message(reason: unknown) {
  if (typeof reason === "object" && reason && "message" in reason && typeof reason.message === "string") {
    // Never display kernel stderr, a download URL, or subscription credentials.
    if (!reason.message.includes("://") && reason.message.length < 160) return statusLabel(reason.message);
  }
  return tr("规则集操作失败，请刷新状态后重试");
}

export function ManagedRules({ profileId, sources, children, onRefresh }: {
  onRefresh: (pid: string) => Promise<void>;
  profileId: string;
  sources: RuleSetStatus[];
  children: (managed?: string) => ReactNode;
}) {
  const language = useLanguage();
  const locale = language === "en" ? "en-US" : "zh-CN";
  const [status, setStatus] = useState<Status>();
  const [source, setSource] = useState("");
  const [hit, setHit] = useState("");
  const [miss, setMiss] = useState("control.invalid");
  const [automatic, setAutomatic] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState<{ action: "apply" | "undo" | "remove"; token: string; route: number; running: boolean }>();
  const editor = useRef<HTMLDetailsElement>(null);
  const generation = useRef(0);
  const sourceKey = JSON.stringify(sources.map(s => [s.tag, s.url, s.download_detour]));
  const load = useCallback(async (resetForm = true) => {
    const request = ++generation.current;
    const next = await invoke<Status>("managed_rule_status", { profileId });
    if (generation.current !== request) return;
    if (!Array.isArray(next?.sources)) throw new Error();
    setConfirm(current => current && current.route === next.route && current.token === next.record?.token &&
      current.running === next.running && !next.tun_busy ? current : undefined);
    setStatus(next);
    if (!resetForm) return;
    const record = next.record;
    const sample = record?.staged ?? record?.current;
    setSource(record?.source.identity ?? next.sources[0]?.identity ?? "");
    setAutomatic(record?.automatic ?? false);
    setHit(sample?.hit ?? "");
    setMiss(sample?.miss ?? "control.invalid");
  }, [profileId]);
  useEffect(() => {
    let cancelled = false;
    setError("");
    setStatus(undefined);
    setConfirm(undefined);
    void load().catch(reason => { if (!cancelled) setError(message(reason)); });
    return () => { cancelled = true; ++generation.current; };
  }, [load, sourceKey]);

  useEffect(() => {
    if (busy || !status?.record?.automatic) return;
    const timer = window.setInterval(() => {
      if (!document.hidden) void load(false).catch(reason => setError(message(reason)));
    }, 30000);
    return () => window.clearInterval(timer);
  }, [busy, load, status?.record?.automatic]);

  const validSamples = !!hit.trim() && !!miss.trim() && hit.trim().toLowerCase() !== miss.trim().toLowerCase();
  const record = status?.record;
  const selected = status?.sources.find(s => s.identity === source);
  const managed = record?.current ? record.source.tag : undefined;
  const canApply = !busy && !!selected && !status?.tun_busy;
  const removeBlocked = !!record?.current && (status?.running || status?.tun_busy);
  const action = confirm?.action === "undo" ? tr("回退到上个版本") : confirm?.action === "remove" ? tr("取消托管") : tr("应用候选版本");
  const ask = (action: "undo" | "remove" | "apply") => {
    if (record && status) setConfirm({ action, token: record.token, route: status.route, running: status.running });
  };

  const run = async (command?: string, params?: object) => {
    if (busy) return;
    setBusy(true);
    setError("");
    let reset = true;
    try {
      if (command) await invoke(command, { profileId, ...params });
      if (command === "stage_managed_rule" && editor.current) editor.current.open = false;
    } catch (reason) {
      reset = false;
      setError(message(reason));
    }
    try { await Promise.all([load(reset && !!command), onRefresh(profileId)]); } catch (reason) { setStatus(undefined); setConfirm(undefined); setError(message(reason)); }
    finally { setBusy(false); }
  };
  const stage = (pause = false) => run("stage_managed_rule", {
    request: { source, hit: hit.trim(), miss: miss.trim(), automatic, pause, token: record?.token ?? null },
  });

  return <>
    {(!!status?.sources.length || record || error) && (
      <section className="min-w-0 space-y-2.5 px-3.5 py-3" aria-busy={busy} aria-label={tr("规则集托管")}>
        <div className="flex flex-wrap items-center gap-2">
          <h3 className="mr-auto text-[12.5px] font-semibold">{tr("规则集托管")}</h3>
          {record?.current && <span className={caption}>
            {status?.loaded ? tr("已写入运行配置") : status?.running ? tr("运行版本无法确认") : tr("待下次启动")}
          </span>}
          <button type="button" className="hig-bezel rounded-md p-1.5" disabled={busy}
            onClick={() => void run()} aria-label={tr("刷新规则状态")} title={tr("刷新规则状态")}>
            <RefreshCw size={12} />
          </button>
        </div>
        {error && <p role="alert" className="break-words text-[var(--ds-red)]">{error}</p>}
        {record && <div className="space-y-1.5 rounded-lg bg-[var(--ds-surface)] p-2.5">
          <div className="break-all font-medium">{record.source.tag} · {record.source.host}</div>
          {versionRow(tr("当前版本"), locale, record.current)}
          {versionRow(tr("候选版本"), locale, record.staged)}
          {versionRow(tr("上个版本"), locale, record.previous)}
          <div className={`${caption} tabular-nums`}>{tr("上次检查 · {0}", new Date(record.checked_at * 1000).toLocaleString(locale))}</div>
          {record.automatic && !record.staged && record.next_check > 0 && <div className={`${caption} tabular-nums`}>{tr("下次检查 {0}", new Date(record.next_check * 1000).toLocaleString(locale))}</div>}
          {record.failures > 0 && <p className="text-[var(--ds-amber)]">{record.last_failure ? statusLabel(record.last_failure) : tr("上次检查失败，保留原版本")}</p>}
          {record.staged && <p>{tr("新版本已通过隔离验证")}</p>}
          {!selected && <p>{tr("当前来源已变更，取消托管后可重新选择。")}</p>}
          {status?.tun_busy && <p>{tr("请先关闭 TUN 并确认已清理")}</p>}
          <div className="flex flex-wrap gap-2 pt-1">
            {record.staged && <button type="button" className={primary} disabled={!canApply} onClick={() => ask("apply")}>{tr("应用候选版本")}</button>}
            {record.previous && <button type="button" className={button} disabled={!canApply} onClick={() => ask("undo")}>{tr("回退到上个版本")}</button>}
            {record.automatic && <button type="button" className={button} disabled={busy} onClick={() => void stage(true)}>{tr("停止自动检查")}</button>}
            <button type="button" className={button} disabled={busy || removeBlocked} onClick={() => ask("remove")}>{tr("取消托管")}</button>
          </div>
          {removeBlocked && <p className={caption}>{tr(isWindows ? "请先停止当前配置，再取消托管。" : "请先停止当前配置和 TUN，再取消托管")}</p>}
        </div>}
        {selected && <details ref={editor}>
          <summary className="cursor-pointer text-[var(--ds-accent)]">{record ? tr("重新下载并验证") : tr("管理一个 HTTPS 来源，下载并验证后再决定是否应用。")}</summary>
          <form className="mt-2.5 space-y-2.5" onSubmit={event => { event.preventDefault(); if (validSamples && !busy) void stage(); }}>
            {!record && <select className={field} value={source} disabled={busy} aria-label={tr("选择规则集")}
              onChange={event => { setSource(event.target.value); setHit(""); setMiss("control.invalid"); }}>
              {status?.sources.map(s => <option key={s.identity} value={s.identity}>{s.tag} · {s.host}</option>)}
            </select>}
            <div className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,175px),1fr))] gap-2">
              <label className="space-y-1">{tr("应命中的域名或 IP")}
                <input className={field} required autoComplete="off" spellCheck={false} disabled={busy} value={hit} onChange={e => setHit(e.target.value)} />
              </label>
              <label className="space-y-1">{tr("不应命中的域名或 IP")}
                <input className={field} required autoComplete="off" spellCheck={false} disabled={busy} value={miss} onChange={e => setMiss(e.target.value)} />
              </label>
            </div>
            {!!hit.trim() && !!miss.trim() && !validSamples && <p className="text-[var(--ds-amber)]" role="status">{tr("两个样例不能相同。")}</p>}
            <p className={caption}>{tr("样例仅在本机验证，不会访问目标。SHA-256 用于核对内容，不能证明发布者身份。")}</p>
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={automatic} disabled={busy} onChange={event => setAutomatic(event.target.checked)} />
              {tr("应用后每天自动检查，仅暂存新版本")}
            </label>
            <div className="flex flex-wrap items-center gap-2.5">
              <button className={button} disabled={busy || !validSamples}>
                {busy ? tr("处理中…") : record ? tr("重新下载并验证") : tr("信任来源并验证")}
              </button>
              <span className={caption}>{selected.proxy ? tr("通过当前内核下载") : tr("通过 HTTPS 直接下载")}</span>
            </div>
          </form>
        </details>}
      </section>
    )}
    {children(managed)}
    {confirm && <ConfirmSheet title={action} action={action} destructive={confirm.action === "remove"}
      message={confirm.action === "remove" ? tr("删除本机托管版本，下次启动后由内核按原配置下载。")
        : confirm.running ? tr("将重载内核，现有连接可能中断。仅修改当前配置的这份规则集。")
        : tr("将保存到当前配置，下次启动时生效。")}
      onCancel={() => setConfirm(undefined)}
      onConfirm={() => confirm.action === "remove" ? run("remove_managed_rule", { token: confirm.token })
        : run("apply_managed_rule", { token: confirm.token, rollback: confirm.action === "undo", route: confirm.route })}
    />}
  </>;
}
