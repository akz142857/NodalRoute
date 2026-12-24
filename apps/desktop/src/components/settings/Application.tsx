import { AccessSettings, ReportPreview } from "../LocalAI";
import { experiences } from "../../experience";
import { isWindows, UNSEEN_APPS } from "../../platform";
import { setExperience, useExperience, setAppearance, setLanguage, tr, useAppearance, useLanguage } from "../../interface";
import { useState } from "react";
import { Check, ChevronRight, Download, RefreshCw, Undo2 } from "lucide-react";
import { api, formatError } from "../../api";
import type { RuntimeSnapshot, IntelApiKeysStatus, KernelUpdateInfo, KernelVersionRecord } from "../../types";
import { ConfirmAction, Group, Row, Toggle, type SettingsEditor } from "./Controls";

type Feedback = { onNotify: (message: string) => void };

export function GeneralSettings({ settings, change, login, setLogin, onNotify, snapshot, revealAccess }: SettingsEditor & Feedback & {
  snapshot: RuntimeSnapshot; revealAccess: boolean; login: boolean | null; setLogin: (value: boolean) => void;
}) {
  const experience = useExperience();
  const appearance = useAppearance();
  const language = useLanguage();
  return <>
    <Group title={tr("外观与体验")} note={tr("更改立即生效，仅保存在此设备上。")}>
      <Row title={tr("外观")}>
        <select className="pref-field w-36" aria-label={tr("外观")} value={appearance} onChange={e => setAppearance(e.target.value)}>
          <option value="system">{tr("跟随系统")}</option>
          <option value="light">{tr("浅色")}</option>
          <option value="dark">{tr("深色")}</option>
        </select>
      </Row>
      <Row title={tr("语言")}>
        <select className="pref-field w-36" aria-label={tr("语言")} value={language} onChange={e => setLanguage(e.target.value)}>
          <option value="zh-CN" lang="zh-CN">简体中文</option>
          <option value="en" lang="en">English</option>
        </select>
      </Row>
      <Row title={tr("体验模式")} hint={tr(experience.hint)}>
        <div role="radiogroup" aria-label={tr("体验模式")} aria-description={tr(experience.hint)}
          className="flex shrink-0 rounded-lg bg-black/7 p-0.5 dark:bg-white/10">
          {experiences.map(item => (
            <label key={item.id} className="cursor-pointer">
              <input type="radio" className="peer sr-only" name="experience" value={item.id}
                checked={item === experience} onChange={() => setExperience(item.id)} />
              <span className="block rounded-md px-3 py-1 text-[12px] font-medium text-[var(--ds-text-secondary)] peer-checked:bg-[var(--ds-card-bg)] peer-checked:text-[var(--ds-text-primary)] peer-checked:shadow-sm peer-focus-visible:ring-2 peer-focus-visible:ring-[var(--ds-accent)]">
                {tr(item.label)}
              </span>
            </label>
          ))}
        </div>
      </Row>
    </Group>
    <Group title={tr("启动与退出")}>
      <Toggle title={tr("登录时打开 NodalRoute")} value={login ?? false} disabled={login === null}
        hint={login === null ? tr("暂时无法读取登录项状态。")
          : isWindows ? tr("登录 Windows 后自动打开应用。") : tr("登录 macOS 后自动打开应用。")} onChange={setLogin} />
      <Toggle title={tr("启动时自动运行内核")} hint={tr("使用上次选中的订阅配置。")}
        value={settings.auto_start_kernel}
        onChange={auto_start_kernel => change(auto_start_kernel ? { auto_start_kernel } : { auto_start_kernel, resume_traffic_on_launch: false })} />
      <Toggle title={tr("启动时恢复流量接管")}
        hint={!settings.auto_start_kernel ? tr("请先开启「启动时自动运行内核」。")
          : isWindows ? tr("恢复正常退出前的系统代理，保留其他应用的代理设置。")
          : tr("恢复正常退出前的系统代理和 TUN。保留其他应用的代理设置，启动 TUN 可能需要管理员授权。")}
        disabled={!settings.auto_start_kernel}
        value={settings.auto_start_kernel && settings.resume_traffic_on_launch}
        onChange={resume_traffic_on_launch => change({ resume_traffic_on_launch })} />
      <Toggle title={tr("退出时还原系统代理")} hint={tr("还原 NodalRoute 接管前的设置，保留其他应用所做的更改。")}
        value={settings.auto_restore_on_exit} onChange={auto_restore_on_exit => change({ auto_restore_on_exit })} />
    </Group>
    <Group title={tr("日志与诊断")}>
      <Row title={tr("日志级别")} hint={tr("控制内核运行时记录的信息量。")}>
        <select className="pref-field w-36" aria-label={tr("日志级别")} value={settings.log_level} onChange={e => change({ log_level: e.target.value })}>
          <option value="trace">{tr("跟踪 (trace)")}</option>
          <option value="debug">{tr("调试 (debug)")}</option>
          <option value="info">{tr("信息 (info)")}</option>
          <option value="warn">{tr("警告 (warn)")}</option>
          <option value="error">{tr("错误 (error)")}</option>
        </select>
      </Row>
      <Row title={tr("诊断报告")} hint={tr("将脱敏后的运行信息复制到剪贴板，便于排查问题。")}>
        <ReportPreview onNotify={onNotify}/>
      </Row>
    </Group>
    <AccessSettings snapshot={snapshot} reveal={revealAccess}/>
  </>;
}

export type KernelProps = Feedback & {
  kernels: KernelVersionRecord[];
  activeKernelId: string | null;
  downloadingKernel: boolean;
  onDownloadKernel: () => Promise<void>;
  onRefreshData: () => Promise<void>;
};

export function KernelSettings({ settings, change, kernels, activeKernelId, downloadingKernel, showRegistration,
  onDownloadKernel, onRefreshData, onNotify }: SettingsEditor & KernelProps & { showRegistration: boolean }) {
  const [pending, setPending] = useState("");
  const [update, setUpdate] = useState<KernelUpdateInfo | null>(null);
  const [checkError, setCheckError] = useState("");
  const [name, setName] = useState("sing-box");
  const [path, setPath] = useState("");
  const [manual, setManual] = useState(showRegistration);
  const active = kernels.find(k => k.id === activeKernelId);
  const busy = !!pending || downloadingKernel;
  async function run(action: string, fn: () => Promise<unknown>) {
    if (busy) return;
    setPending(action);
    setCheckError("");
    try {
      await fn();
      if (action !== "check") {
        setUpdate(null);
        await onRefreshData();
      }
    } catch (error) {
      if (action === "check") {
        setUpdate(null);
        setCheckError(formatError(error));
      } else onNotify(formatError(error));
    } finally {
      setPending("");
    }
  }
  return <>
    <Group title="sing-box">
      <Row title={active ? tr("当前版本 · {0}", active.version) : tr("尚未选择内核")}
        hint={update ? (update.has_update ? tr("可更新至 {0}", update.latest_version) : tr("已是最新版本。")) : tr("下载时自动匹配本机架构并校验 SHA-256。")}>
        <button className="pref-button" disabled={busy} onClick={() => run("check", async () => setUpdate(await api.checkKernelUpdate()))}>
          <RefreshCw aria-hidden className={`size-3.5 ${pending === "check" ? "animate-spin" : ""}`} />
          {pending === "check" ? tr("检查中…") : tr("检查更新")}
        </button>
        <button className="pref-button pref-primary" disabled={busy} onClick={async () => { setCheckError(""); await onDownloadKernel(); setUpdate(null); }}>
          <Download className="size-3.5" aria-hidden />
          {downloadingKernel ? tr("下载中…") : update?.has_update ? tr("更新内核") : kernels.length ? tr("下载最新版") : tr("下载官方内核")}
        </button>
      </Row>
      {!isWindows && active && active.source !== "bundled" && settings.app_route_rules.some(r => r.enabled) &&
        <p role="alert" className="px-4 py-3 text-xs text-[var(--ds-amber)]">{tr(UNSEEN_APPS)}</p>}
      {checkError && <p role="alert" className="wrap-anywhere px-4 py-3 text-xs text-[var(--ds-text-secondary)]">{checkError}</p>}
      <Toggle title={tr("自动更新官方内核")} hint={isWindows ? tr("后台更新内置或已下载的官方内核，保留旧版以便回退。不会切换自定义内核。") : tr("后台更新已下载的官方内核，保留旧版以便回退。内置内核随应用更新，不会切换自定义内核。")}
        value={settings.auto_update_kernel} onChange={auto_update_kernel => change({ auto_update_kernel })} />
    </Group>
    <Group title={tr("已安装的版本")} note={tr("注册、移除与切换版本会直接生效。已运行的内核将在下次启动时使用所选版本。")}>
      {kernels.map(k => (
        <Row key={k.id} title={k.source === "bundled" ? tr("内置 sing-box · {0}", k.version) : k.name.includes(k.version) ? k.name : `${k.name} · ${k.version}`}
          hint={`${k.path} · ${k.sha256.slice(0, 12)}`}>
          {k.id === activeKernelId ? (
            <span className="flex items-center gap-1 text-xs font-medium text-[var(--ds-accent)]"><Check className="size-4" />{tr("已选择")}</span>
          ) : <button className="pref-button" disabled={busy} onClick={() => run("switch", () => api.switchKernel(k.id))}>{tr("切换")}</button>}
          {k.source !== "bundled" && kernels.length > 1 && <ConfirmAction label={tr("移除")} disabled={busy} message={tr("将从版本列表移除「{0}」，保留磁盘上的文件。", k.name)}
            onConfirm={async () => { await api.deleteKernel(k.id); setUpdate(null); await onRefreshData(); }} />}
        </Row>
      ))}
      <div className="pref-commands justify-between">
        <button className="inline-flex items-center gap-1 text-xs font-medium text-[var(--ds-accent)]" aria-expanded={manual}
          onClick={() => setManual(!manual)}>
          <ChevronRight className={`size-3.5 ${manual ? "rotate-90" : ""}`} aria-hidden />{tr("注册本地内核")}
        </button>
        <button className="pref-button" disabled={busy || kernels.length < 2} onClick={() => run("rollback", () => api.rollbackKernel())}>
          <Undo2 className="size-3.5" aria-hidden />{tr("回退上一版")}
        </button>
      </div>
      {manual && <div className="pref-commands">
        <input className="pref-field w-28" aria-label={tr("内核别名")} value={name} placeholder={tr("别名")} onChange={e => setName(e.target.value)} />
        <input className="pref-field flex-1" aria-label={tr("内核路径")} value={path} placeholder={tr("本地 sing-box 可执行文件路径")} onChange={e => setPath(e.target.value)} />
        <button className="pref-button" disabled={busy || !path.trim()} onClick={() => run("register", async () => {
          await api.registerKernel(name.trim() || "sing-box", path.trim(), "custom_binary");
          setPath("");
          onNotify(tr("已注册本地内核"));
        })}>{tr("注册")}</button>
      </div>}
    </Group>
  </>;
}

export function EvaluationSettings({ settings, change, keys, setKeys, status, setStatus }: SettingsEditor & {
  keys: [string, string]; setKeys: (keys: [string, string]) => void;
  status: IntelApiKeysStatus | null; setStatus: (status: IntelApiKeysStatus) => void;
}) {
  return <>
    <Group title={tr("网络与 AI 评估")}>
      <Toggle title={tr("连接健康监测")} value={settings.link_monitor_enabled}
        hint={tr("代理运行时每 30–60 秒检测连接，更新概览圆环和菜单栏。独立于 AI 评估。")}
        onChange={link_monitor_enabled => change({ link_monitor_enabled })} />
      <Row title={tr("自动评估周期")} hint={tr("定期检测网络出口和 AI 服务的可用性。")}>
        <select className="pref-field w-36" aria-label={tr("自动评估周期")} value={settings.auto_eval_interval_mins}
          onChange={e => change({ auto_eval_interval_mins: Number(e.target.value) })}>
          {[5, 10, 15, 30].map(n => <option key={n} value={n}>{tr("每 ")}{n}{tr(" 分钟")}</option>)}
          <option value={0}>{tr("仅手动")}</option>
        </select>
      </Row>
    </Group>
    <Group title={tr("节点测速")}>
      <Row title={tr("测速地址")}>
        <input aria-label={tr("测速地址")} className="pref-field w-80" value={settings.default_test_url} onChange={e => change({ default_test_url: e.target.value })} />
      </Row>
      <Row title={tr("超时时间")} hint={tr("单位为毫秒，最短 500 毫秒。")}>
        <input aria-label={tr("测速超时")} className="pref-field w-28 text-right" type="number" min={500}
          value={Number.isNaN(settings.test_timeout_ms) ? "" : settings.test_timeout_ms} onChange={e => change({ test_timeout_ms: e.target.valueAsNumber })} />
      </Row>
    </Group>
    <Group title={tr("IP 威胁情报")} note={tr("可选。保存设置时更新密钥，留空则保留已有密钥。")}>
      <Toggle
        title={tr("外部 IP 情报查询")}
        hint={tr("开启后向第三方 HTTPS 地理、信誉、PTR、DNSBL 与 RDAP 服务查询出口属性；关闭后不发出第三方情报请求。隐藏 IP 仅影响界面显示。")}
        value={settings.external_intel_enabled ?? true}
        onChange={external_intel_enabled => change({ external_intel_enabled })}
      />
      {(["ipapi.is", "AbuseIPDB"] as const).map((provider, i) => {
        const stored = i === 0 ? status?.has_ipapi_is_key : status?.has_abuseipdb_key;
        return <Row key={provider} title={provider} hint={status ? (stored ? tr("已配置") : tr("未配置")) : tr("状态未知")}>
          <input type="password" autoComplete="new-password" className="pref-field w-64" aria-label={provider + " API Key"}
            placeholder={stored ? tr("输入新密钥以替换") : "API Key"} value={keys[i]}
            onChange={e => setKeys(i === 0 ? [e.target.value, keys[1]] : [keys[0], e.target.value])} />
        </Row>;
      })}
      {(status?.has_ipapi_is_key || status?.has_abuseipdb_key) && <div className="pref-commands justify-end">
        <ConfirmAction label={tr("清除已存密钥")} message={tr("立即清除本机已保存的 ipapi.is 和 AbuseIPDB 密钥。")}
          onConfirm={async () => { setStatus(await api.setIntelApiKeys("", "")); setKeys(["", ""]); }} />
      </div>}
    </Group>
  </>;
}
