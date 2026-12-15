import { useState } from "react";
import { Check, ChevronRight, Clipboard, Download, RefreshCw, Undo2 } from "lucide-react";
import { api, formatError } from "../../api";
import type { IntelApiKeysStatus, KernelUpdateInfo, KernelVersionRecord } from "../../types";
import { ConfirmAction, Group, Row, Toggle, type SettingsEditor } from "./Controls";

type Feedback = { onNotify: (message: string) => void };

export function GeneralSettings({ settings, change, login, setLogin, onNotify }: SettingsEditor & Feedback & {
  login: boolean | null; setLogin: (value: boolean) => void;
}) {
  async function copyReport() {
    try {
      const bundle = await api.exportDiagnostics();
      await navigator.clipboard.writeText(JSON.stringify(bundle, null, 2));
      onNotify("已复制脱敏诊断报告");
    } catch (error) {
      onNotify(formatError(error));
    }
  }
  return <>
    <Group title="启动与退出">
      <Toggle title="登录时打开 NodalRoute" value={login ?? false} disabled={login === null}
        hint={login === null ? "暂时无法读取登录项状态。" : "登录 macOS 后自动打开应用。"} onChange={setLogin} />
      <Toggle title="启动时自动运行内核" hint="使用上次选中的订阅配置。"
        value={settings.auto_start_kernel} onChange={auto_start_kernel => change({ auto_start_kernel })} />
      <Toggle title="退出时还原系统代理" hint="还原 NodalRoute 接管前的设置，保留其他应用所做的更改。"
        value={settings.auto_restore_on_exit} onChange={auto_restore_on_exit => change({ auto_restore_on_exit })} />
    </Group>
    <Group title="日志与诊断">
      <Row title="日志级别" hint="控制内核运行时记录的信息量。">
        <select className="pref-field w-36" aria-label="日志级别" value={settings.log_level} onChange={e => change({ log_level: e.target.value })}>
          <option value="trace">跟踪 (trace)</option>
          <option value="debug">调试 (debug)</option>
          <option value="info">信息 (info)</option>
          <option value="warn">警告 (warn)</option>
          <option value="error">错误 (error)</option>
        </select>
      </Row>
      <Row title="诊断报告" hint="将脱敏后的运行信息复制到剪贴板，便于排查问题。">
        <button className="pref-button" onClick={copyReport}><Clipboard className="size-3.5" aria-hidden />复制报告</button>
      </Row>
    </Group>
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
      <Row title={active ? `当前版本 · ${active.version}` : "尚未选择内核"}
        hint={update ? (update.has_update ? `可更新至 ${update.latest_version}` : "已是最新版本。") : "下载时自动匹配本机架构并校验 SHA-256。"}>
        <button className="pref-button" disabled={busy} onClick={() => run("check", async () => setUpdate(await api.checkKernelUpdate()))}>
          <RefreshCw aria-hidden className={`size-3.5 ${pending === "check" ? "animate-spin" : ""}`} />
          {pending === "check" ? "检查中…" : "检查更新"}
        </button>
        <button className="pref-button pref-primary" disabled={busy} onClick={async () => { setCheckError(""); await onDownloadKernel(); setUpdate(null); }}>
          <Download className="size-3.5" aria-hidden />
          {downloadingKernel ? "下载中…" : update?.has_update ? "更新内核" : kernels.length ? "下载最新版" : "下载官方内核"}
        </button>
      </Row>
      {checkError && <p role="alert" className="wrap-anywhere px-4 py-3 text-xs text-[var(--ds-text-secondary)]">{checkError}</p>}
      <Toggle title="自动更新官方内核" hint="在后台检查并下载新版本，保留旧版以便回退。"
        value={settings.auto_update_kernel} onChange={auto_update_kernel => change({ auto_update_kernel })} />
    </Group>
    <Group title="已安装的版本" note="注册、移除与切换版本会直接生效。已运行的内核将在下次启动时使用所选版本。">
      {kernels.map(k => (
        <Row key={k.id} title={k.name.includes(k.version) ? k.name : `${k.name} · ${k.version}`}
          hint={`${k.path} · ${k.sha256.slice(0, 12)}`}>
          {k.id === activeKernelId ? (
            <span className="flex items-center gap-1 text-xs font-medium text-[var(--ds-accent)]"><Check className="size-4" />已选择</span>
          ) : <button className="pref-button" disabled={busy} onClick={() => run("switch", () => api.switchKernel(k.id))}>切换</button>}
          {kernels.length > 1 && <ConfirmAction label="移除" disabled={busy} message={`将从版本列表移除「${k.name}」，保留磁盘上的文件。`}
            onConfirm={async () => { await api.deleteKernel(k.id); setUpdate(null); await onRefreshData(); }} />}
        </Row>
      ))}
      <div className="pref-commands justify-between">
        <button className="inline-flex items-center gap-1 text-xs font-medium text-[var(--ds-accent)]" aria-expanded={manual}
          onClick={() => setManual(!manual)}>
          <ChevronRight className={`size-3.5 ${manual ? "rotate-90" : ""}`} aria-hidden />注册本地内核
        </button>
        <button className="pref-button" disabled={busy || kernels.length < 2} onClick={() => run("rollback", () => api.rollbackKernel())}>
          <Undo2 className="size-3.5" aria-hidden />回退上一版
        </button>
      </div>
      {manual && <div className="pref-commands">
        <input className="pref-field w-28" aria-label="内核别名" value={name} placeholder="别名" onChange={e => setName(e.target.value)} />
        <input className="pref-field flex-1" aria-label="内核路径" value={path} placeholder="本地 sing-box 可执行文件路径" onChange={e => setPath(e.target.value)} />
        <button className="pref-button" disabled={busy || !path.trim()} onClick={() => run("register", async () => {
          await api.registerKernel(name.trim() || "sing-box", path.trim(), "custom_binary");
          setPath("");
          onNotify("已注册本地内核");
        })}>注册</button>
      </div>}
    </Group>
  </>;
}

export function EvaluationSettings({ settings, change, keys, setKeys, status, setStatus }: SettingsEditor & {
  keys: [string, string]; setKeys: (keys: [string, string]) => void;
  status: IntelApiKeysStatus | null; setStatus: (status: IntelApiKeysStatus) => void;
}) {
  return <>
    <Group title="网络与 AI 评估">
      <Row title="自动评估周期" hint="定期检测网络出口和 AI 服务的可用性。">
        <select className="pref-field w-36" aria-label="自动评估周期" value={settings.auto_eval_interval_mins}
          onChange={e => change({ auto_eval_interval_mins: Number(e.target.value) })}>
          {[5, 10, 15, 30].map(n => <option key={n} value={n}>每 {n} 分钟</option>)}
          <option value={0}>仅手动</option>
        </select>
      </Row>
    </Group>
    <Group title="节点测速">
      <Row title="测速地址">
        <input aria-label="测速地址" className="pref-field w-80" value={settings.default_test_url} onChange={e => change({ default_test_url: e.target.value })} />
      </Row>
      <Row title="超时时间" hint="单位为毫秒，最短 500 毫秒。">
        <input aria-label="测速超时" className="pref-field w-28 text-right" type="number" min={500}
          value={Number.isNaN(settings.test_timeout_ms) ? "" : settings.test_timeout_ms} onChange={e => change({ test_timeout_ms: e.target.valueAsNumber })} />
      </Row>
    </Group>
    <Group title="IP 威胁情报" note="可选。保存设置时更新密钥，留空则保留已有密钥。">
      {(["ipapi.is", "AbuseIPDB"] as const).map((provider, i) => {
        const stored = i === 0 ? status?.has_ipapi_is_key : status?.has_abuseipdb_key;
        return <Row key={provider} title={provider} hint={status ? (stored ? "已配置" : "未配置") : "状态未知"}>
          <input type="password" autoComplete="new-password" className="pref-field w-64" aria-label={provider + " API Key"}
            placeholder={stored ? "输入新密钥以替换" : "API Key"} value={keys[i]}
            onChange={e => setKeys(i === 0 ? [e.target.value, keys[1]] : [keys[0], e.target.value])} />
        </Row>;
      })}
      {(status?.has_ipapi_is_key || status?.has_abuseipdb_key) && <div className="pref-commands justify-end">
        <ConfirmAction label="清除已存密钥" message="立即清除本机已保存的 ipapi.is 和 AbuseIPDB 密钥。"
          onConfirm={async () => { setStatus(await api.setIntelApiKeys("", "")); setKeys(["", ""]); }} />
      </div>}
    </Group>
  </>;
}
