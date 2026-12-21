import { isWindows } from "../../platform";
import { useEffect, useRef, useState } from "react";
import { Download, ExternalLink, LoaderCircle, RefreshCw } from "lucide-react";
import { api, formatBytes } from "../../api";
import { tr, useLanguage } from "../../interface";
import { proxyChangeSummary } from "../../runtime";
import type { AppUpdateController } from "../../hooks/useAppUpdate";
import type { AppUpdateStatus, RuntimeSnapshot } from "../../types";
import { Group, Row, Toggle, type SettingsEditor } from "./Controls";

const messages = {
  missing: "GitHub 暂未提供更新清单或安装包。请稍后重试，或查看发布页面。",
  network: "无法获取更新。请检查网络连接后重试。",
  manifest: "更新清单无效，请稍后重新检查。",
  platform: isWindows ? "此版本没有适用于 Windows x64 的更新包。" : "此版本没有适用于这台 Mac 的更新包。",
  too_large: "更新文件超出大小限制，已停止下载。",
  verification: "签名、版本或应用包校验失败，未安装任何内容。请重新下载。",
  location: isWindows ? "请从安装目录打开 NodalRoute 后再更新。" : "请将 NodalRoute 移到可写的「应用程序」文件夹，重新打开后再更新。",
  busy: "网络状态尚未就绪，请稍后重试。如果仍无法安装，请在「全局概览」检查代理状态。",
  install: "安装失败。请检查可用空间和写入权限，或从发布页面手动安装。",
  restart: "更新已安装。请退出并重新打开 NodalRoute。",
} as const satisfies Record<NonNullable<AppUpdateStatus["error"]>, string>;

type Props = SettingsEditor & {
  update: AppUpdateController;
  dirty: boolean;
  snapshot: RuntimeSnapshot;
  appBusy: boolean;
  onProxyOptions: () => void;
  onOverview: () => void;
};

function installBlock({ kernel, tun, tun_issue, tun_proxy_ready, system_proxy: proxy }: RuntimeSnapshot, dirty: boolean, appBusy: boolean) {
  if (dirty) return { message: tr("请先保存或撤销偏好设置中的更改。") };
  if (appBusy || tun.status === "installing" || !["stopped", "error", "running"].includes(kernel.status)) {
    return { message: tr("请等待当前操作完成。") };
  }
  if (proxy.status === "conflict") {
    return { message: proxyChangeSummary(proxy.conflicts), action: "proxy" };
  }
  if ((tun.status === "active" && (tun_issue || !tun_proxy_ready))
    || (proxy.status === "active" && kernel.status !== "running" && tun.status !== "active")
    || !["disabled", "active"].includes(tun.status) || !["disabled", "active"].includes(proxy.status)) {
    return { message: tr("网络设置尚未还原，请在「全局概览」检查网络状态。"), action: "overview" };
  }
  return null;
}

export function AppUpdates({ settings, change, update, dirty, snapshot, appBusy, onProxyOptions, onOverview }: Props) {
  const language = useLanguage();
  // Leaving this page, cancelling or encountering a blocker disarms automatic installation.
  const installVersion = useRef<string | null>(null);
  const [actionError, setActionError] = useState(false);
  const { status, failed, reconnect } = update;
  const phase = status?.phase;
  const block = installBlock(snapshot, dirty, appBusy);
  const error = status?.error === "busy" && block ? null : status?.error;
  const tunStopFailed = error === "busy" && snapshot.tun.status === "active" && snapshot.last_error?.stage === "tun_stop";
  const working = phase === "checking" || phase === "verifying" || phase === "installing";
  const summary = phase === "checking" ? tr("检查中…")
    : phase === "current" ? tr("已是最新版本。")
    : phase === "ready" ? tr("{0} 已通过签名验证", status?.version)
    : phase === "verifying" ? tr("正在验证签名和应用包…")
    : phase === "installing" ? tr("正在安装更新…")
    : phase === "installed" ? tr("更新已安装")
    : phase === "downloading" ? tr("正在下载 {0}", status?.version)
    : status?.version ? tr("可更新至 {0}", status.version) : "";
  const blocked = !!block;
  useEffect(() => {
    if (!installVersion.current) return;
    if (blocked || failed || status?.error || status?.version !== installVersion.current || phase === "available") {
      installVersion.current = null;
    } else if (phase === "ready") {
      installVersion.current = null;
      void run(api.installAppUpdate);
    }
  }, [blocked, failed, phase, status?.error, status?.version, status?.revision]);

  async function run(action: () => Promise<void>) {
    setActionError(false);
    try { await action(); }
    catch { installVersion.current = null; setActionError(true); }
  }
  return <>
    <Group title="NodalRoute" note={status?.checked_at
      ? tr("上次检查 · {0}", new Date(status.checked_at).toLocaleString(language, { dateStyle: "medium", timeStyle: "short" }))
      : undefined}>
      <div className="pref-row">
        <img src="/nodalroute.svg" alt="" className="size-10 shrink-0" />
        <div className="min-w-0 flex-1">
          <div className="font-semibold">{tr("当前版本 · {0}", update.currentVersion)}</div>
          <div role="status" className="pref-hint flex items-center gap-1.5">
            {working && <LoaderCircle className="size-3.5 motion-safe:animate-spin" aria-hidden />}
            {summary}
          </div>
        </div>
        {failed ? <button className="pref-button" onClick={reconnect}>{tr("重试")}</button>
          : phase === "downloading" ? <button className="pref-button" onClick={() => { installVersion.current = null; void run(api.cancelAppUpdate); }}>{tr("取消下载")}</button>
          : phase === "ready" ? <button className="pref-button pref-primary" disabled={!!block}
            aria-describedby={block ? "update-block" : undefined} onClick={() => void run(api.installAppUpdate)}>{tr("安装并重启")}</button>
          : !working && phase !== "installed" && <>
            <button className="pref-button" disabled={!status} aria-label={tr("检查更新")}
              title={tr("检查更新")} onClick={() => void run(api.checkAppUpdate)}>
              <RefreshCw className="size-3.5" aria-hidden />{phase !== "available" && tr("检查更新")}
            </button>
            {phase === "available" && <>
              <button className="pref-button" onClick={() => void run(api.downloadAppUpdate)}>{tr("仅下载")}</button>
              <button className="pref-button pref-primary" disabled={blocked}
                aria-describedby={block ? "update-block" : undefined} onClick={() => {
                  installVersion.current = status?.version ?? null;
                  void run(api.downloadAppUpdate);
                }}>
                <Download className="size-3.5" aria-hidden />{tr("更新并重启")}
              </button>
            </>}
          </>}
      </div>
      {status && phase === "downloading" && <div className="pref-row">
        <progress className="h-2 min-w-0 flex-1 accent-[var(--ds-accent)]" aria-label={tr("下载进度")}
          value={status.total ? status.downloaded : undefined} max={status.total || undefined} />
        <span className="text-xs tabular-nums">{formatBytes(status.downloaded)}{status.total ? " / " + formatBytes(status.total) : ""}</span>
      </div>}
      {(failed || actionError || error) && <p role="alert" className="px-4 py-3 text-xs text-[var(--ds-red)]">
        {failed || actionError ? tr("更新操作未完成，请重试。")
          : tunStopFailed ? tr("未能关闭 TUN，更新已暂停。请重试并允许管理员授权。")
          : error && tr(messages[error])}
      </p>}
      {(phase === "available" || phase === "ready") && !block && <p className="pref-hint px-4 py-3">
        {tr("请先保存编辑。安装时会暂停代理，重启后恢复原状态。")}
        {!isWindows && tr("TUN 可能需要管理员授权。")}
      </p>}
      {(phase === "available" || phase === "ready") && block && <div className="pref-row">
        <div id="update-block" role="status" className="min-w-0 flex-1 wrap-anywhere text-xs">
          {block.message}
          {block.action === "proxy" && <p className="pref-hint">{tr("安装前，请在「代理选项」中确认如何处理上次的还原记录。")}</p>}
        </div>
        {block.action === "proxy" && <button className="pref-button" aria-haspopup="dialog"
          aria-describedby="update-block" onClick={onProxyOptions}>{tr("代理选项…")}</button>}
        {block.action === "overview" && <button className="pref-button" onClick={onOverview}>{tr("前往全局概览")}</button>}
      </div>}
    </Group>
    {status?.notes?.trim() && <Group title={tr("更新说明")}>
      <div className="select-text px-4 py-3 leading-relaxed whitespace-pre-wrap wrap-anywhere">{status.notes.trim()}</div>
    </Group>}
    <Group title={tr("更新设置")}>
      <Toggle title={tr("自动检查应用更新")} hint={tr("启动时及每 5 分钟检查正式版，由你决定何时更新。")}
        value={settings.check_app_updates_on_startup}
        onChange={check_app_updates_on_startup => change({ check_app_updates_on_startup })} />
      <Row title="GitHub Releases">
        <button className="pref-button" onClick={() => void run(api.openAppReleases)}>
          {tr("查看发布页面")}<ExternalLink className="size-3.5" aria-hidden />
        </button>
      </Row>
    </Group>
  </>;
}
