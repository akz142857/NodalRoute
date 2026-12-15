import React, { useEffect, useState } from "react";
import {
  X,
  Cpu,
  ShieldAlert,
  Trash2,
  Undo2,
  Save,
  Download,
  CloudUpload,
  CloudDownload,
  Wifi,
  Plus,
  RefreshCw,
  Network,
  Globe,
  Radar,
  ShieldCheck,
  RotateCcw,
} from "lucide-react";
import type {
  AppSettings,
  IntelApiKeysStatus,
  KernelUpdateInfo,
  KernelVersionRecord,
  ProfileMeta,
  RoutingMode,
  TunComponentStatus,
} from "../types";
import { api, formatError } from "../api";

interface Props {
  open: boolean;
  kernels: KernelVersionRecord[];
  profiles: ProfileMeta[];
  activeKernelId: string | null;
  downloadingKernel: boolean;
  onDownloadKernel: () => Promise<void>;
  onClose: () => void;
  onRefreshData: () => Promise<void>;
  onNotify: (msg: string) => void;
}

type SettingsTab = "general" | "tun" | "dns" | "sniff" | "bypass" | "sync";

const DEFAULT_TUN_EXCLUDES = [
  "10.0.0.0/8",
  "100.64.0.0/10",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "fc00::/7",
  "fe80::/10",
];

const DEFAULT_BYPASS_LIST = [
  "127.0.0.1",
  "localhost",
  "::1",
  "*.local",
  "*.lan",
  "*.ts.net",
  "10.0.0.0/8",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "100.64.0.0/10",
  "17.0.0.0/8",
];

const DEFAULT_FAKEIP_EXCLUDES = [
  "localhost",
  "*.local",
  "*.lan",
  "+.ts.net",
  "time.apple.com",
  "*.ntp.org",
];

const DEFAULT_SNIFF_EXCLUDE_DOMAINS = ["push.apple.com"];
const DEFAULT_SNIFF_EXCLUDE_CIDRS = [
  "91.105.192.0/23",
  "91.108.4.0/22",
  "91.108.8.0/21",
  "91.108.12.0/22",
  "91.108.16.0/22",
  "91.108.56.0/22",
  "149.154.160.0/20",
];

const EditableListEditor: React.FC<{
  title: string;
  hint?: string;
  placeholder: string;
  items: string[];
  onChange: (next: string[]) => void;
  onRestoreDefaults?: () => void;
}> = ({ title, hint, placeholder, items, onChange, onRestoreDefaults }) => {
  const [draft, setDraft] = useState("");

  const addItem = () => {
    const clean = draft.trim();
    if (!clean) return;
    if (!items.includes(clean)) {
      onChange([...items, clean]);
    }
    setDraft("");
  };

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between gap-2">
        <div>
          <div className="text-xs font-medium">{title}</div>
          {hint && <div className="text-[11px] text-[var(--ds-text-secondary)]">{hint}</div>}
        </div>
        {onRestoreDefaults && (
          <button
            type="button"
            onClick={onRestoreDefaults}
            className="flex shrink-0 items-center gap-1 rounded-md border hig-hairline px-2 py-1 text-[11px] text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
          >
            <RotateCcw className="h-3 w-3" />
            恢复默认
          </button>
        )}
      </div>

      <div className="flex gap-1.5">
        <input
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              e.preventDefault();
              addItem();
            }
          }}
          placeholder={placeholder}
          className="mono min-w-0 flex-1 rounded-lg border hig-hairline bg-transparent px-2.5 py-1.5 text-xs focus:border-[var(--ds-accent)] focus:outline-none"
        />
        <button
          type="button"
          onClick={addItem}
          className="flex items-center gap-1 rounded-lg bg-[var(--ds-accent)] px-3 py-1.5 text-xs font-medium text-[var(--ds-on-accent)]"
        >
          <Plus className="h-3.5 w-3.5" />
          添加
        </button>
      </div>

      <div className="max-h-40 space-y-1 overflow-auto pr-0.5">
        {items.map((item, idx) => (
          <div
            key={`${item}-${idx}`}
            className="flex items-center justify-between rounded-lg border hig-hairline bg-[var(--ds-surface-elevated)]/40 px-2.5 py-1.5 text-xs"
          >
            <span className="mono truncate">{item}</span>
            <button
              type="button"
              onClick={() => onChange(items.filter((_, i) => i !== idx))}
              className="rounded p-0.5 text-[var(--ds-text-secondary)] hover:text-[var(--ds-red)]"
              aria-label={`删除 ${item}`}
            >
              <Trash2 className="h-3.5 w-3.5" />
            </button>
          </div>
        ))}
        {items.length === 0 && (
          <div className="rounded-lg border border-dashed hig-hairline px-3 py-2 text-[11px] text-[var(--ds-text-secondary)]">
            列表为空
          </div>
        )}
      </div>
    </div>
  );
};

export const SettingsModal: React.FC<Props> = React.memo(({
  open,
  kernels,
  profiles,
  activeKernelId,
  downloadingKernel,
  onDownloadKernel,
  onClose,
  onRefreshData,
  onNotify,
}) => {
  const [activeTab, setActiveTab] = useState<SettingsTab>("general");
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [tunStatus, setTunStatus] = useState<TunComponentStatus | null>(null);
  const [showManualKernel, setShowManualKernel] = useState(false);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [updateInfo, setUpdateInfo] = useState<KernelUpdateInfo | null>(null);
  const [kName, setKName] = useState("sing-box");
  const [kPath, setKPath] = useState("");
  const [webdavPass, setWebdavPass] = useState("");
  const [e2ePassphrase, setE2ePassphrase] = useState("");
  const [syncBusy, setSyncBusy] = useState(false);

  // Custom host draft
  const [hostDomain, setHostDomain] = useState("");
  const [hostIps, setHostIps] = useState("");

  // New Wi-Fi SSID automation rule draft
  const [ruleSsid, setRuleSsid] = useState("");
  const [ruleActionType, setRuleActionType] = useState<
    "switch_routing_mode" | "disable_system_proxy" | "enable_system_proxy" | "switch_profile"
  >("switch_routing_mode");
  const [ruleMode, setRuleMode] = useState<RoutingMode>("direct");
  const [ruleProfileId, setRuleProfileId] = useState("");

  // Chain-proxy draft & BYOK Threat Intel keys
  const [chainLandingDraft, setChainLandingDraft] = useState("");
  const [chainTransitDraft, setChainTransitDraft] = useState("");
  const [intelKeysStatus, setIntelKeysStatus] = useState<IntelApiKeysStatus | null>(null);
  const [ipapiKeyDraft, setIpapiKeyDraft] = useState("");
  const [abuseipdbKeyDraft, setAbuseipdbKeyDraft] = useState("");
  const [savingIntelKeys, setSavingIntelKeys] = useState(false);
  const [launchAtLogin, setLaunchAtLogin] = useState(false);

  useEffect(() => {
    if (!open) return;
    api.getSettings().then(setSettings).catch(() => {});
    api.tunStatus().then(setTunStatus).catch(() => {});
    api.getIntelApiKeysStatus().then(setIntelKeysStatus).catch(() => {});
    api.getLaunchAtLogin().then(setLaunchAtLogin).catch(() => {});
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.isComposing || e.keyCode === 229) return;
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;

  const handleCheckKernelUpdate = async () => {
    setCheckingUpdate(true);
    try {
      const info = await api.checkKernelUpdate();
      setUpdateInfo(info);
      if (info.has_update) {
        onNotify(`发现 sing-box 新版本 v${info.latest_version}（当前 ${info.current_version ?? "未安装"}）`);
      } else {
        onNotify(`当前 sing-box v${info.current_version ?? info.latest_version} 已是最新官方版`);
      }
    } catch (e) {
      onNotify(formatError(e));
    } finally {
      setCheckingUpdate(false);
    }
  };

  const handleRegisterKernel = async () => {
    if (!kPath.trim()) return;
    try {
      await api.registerKernel(kName || "sing-box", kPath.trim(), "custom_binary");
      setKPath("");
      await onRefreshData();
      onNotify("sing-box 内核已校验 SHA-256 并注册");
    } catch (e) {
      onNotify(formatError(e));
    }
  };

  const handleSave = async () => {
    if (!settings) return;
    try {
      // Keep legacy top-level tun_stack aligned with settings.tun.stack
      const synced: AppSettings = {
        ...settings,
        tun_stack: settings.tun.stack,
      };
      await api.updateSettings(synced);
      if (webdavPass.trim()) {
        await api.setWebdavPassword(webdavPass.trim());
        setWebdavPass("");
      }
      await onRefreshData();
      onNotify("设置已保存（内核网络参数将在下次重载/重启后生效）");
      onClose();
    } catch (e) {
      onNotify(formatError(e));
    }
  };

  const handleBackupUpload = async () => {
    if (!settings || !e2ePassphrase.trim()) {
      onNotify("请输入端到端加密口令后再上传备份");
      return;
    }
    setSyncBusy(true);
    try {
      await api.updateSettings(settings);
      if (webdavPass.trim()) {
        await api.setWebdavPassword(webdavPass.trim());
        setWebdavPass("");
      }
      await api.uploadEncryptedBackup(e2ePassphrase.trim());
      onNotify("已使用 AES-256-GCM 加密并上传至 WebDAV");
    } catch (e) {
      onNotify(formatError(e));
    } finally {
      setSyncBusy(false);
    }
  };

  const handleBackupRestore = async () => {
    if (!settings || !e2ePassphrase.trim()) {
      onNotify("请输入端到端加密口令后再恢复备份");
      return;
    }
    setSyncBusy(true);
    try {
      await api.updateSettings(settings);
      if (webdavPass.trim()) {
        await api.setWebdavPassword(webdavPass.trim());
        setWebdavPass("");
      }
      const [pCount, oCount] = await api.restoreEncryptedBackup(e2ePassphrase.trim());
      await onRefreshData();
      const refreshed = await api.getSettings();
      setSettings(refreshed);
      onNotify(`WebDAV 加密恢复成功：${pCount} 个订阅，${oCount} 个覆写层`);
    } catch (e) {
      onNotify(formatError(e));
    } finally {
      setSyncBusy(false);
    }
  };

  const handleAddHost = () => {
    if (!settings || !hostDomain.trim() || !hostIps.trim()) return;
    const ips = hostIps
      .split(/[,;\s]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (ips.length === 0) return;
    setSettings({
      ...settings,
      dns_override: {
        ...settings.dns_override,
        custom_hosts: [
          ...settings.dns_override.custom_hosts.filter((h) => h.domain !== hostDomain.trim()),
          { domain: hostDomain.trim(), ips },
        ],
      },
    });
    setHostDomain("");
    setHostIps("");
  };

  const handleAddContextRule = () => {
    if (!settings || !ruleSsid.trim()) return;
    const action =
      ruleActionType === "switch_routing_mode"
        ? ({ type: "switch_routing_mode", mode: ruleMode } as const)
        : ruleActionType === "switch_profile"
          ? ({
              type: "switch_profile",
              profile_id: ruleProfileId || profiles[0]?.id || "",
            } as const)
          : ({ type: ruleActionType } as const);
    setSettings({
      ...settings,
      context_rules: [
        ...settings.context_rules,
        {
          id: `ctx-${Date.now()}`,
          name: `Wi-Fi: ${ruleSsid.trim()}`,
          enabled: true,
          ssid_pattern: ruleSsid.trim(),
          action,
        },
      ],
    });
    setRuleSsid("");
  };

  const handleExportDiag = async () => {
    try {
      const bundle = await api.exportDiagnostics();
      await navigator.clipboard.writeText(JSON.stringify(bundle, null, 2));
      onNotify("已复制脱敏诊断报告到剪贴板（已剔除全部 Secret/UUID/Token）");
    } catch (e) {
      onNotify(formatError(e));
    }
  };

  const tabs: { id: SettingsTab; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
    { id: "general", label: "内核与基础", icon: Cpu },
    { id: "tun", label: "虚拟网卡 TUN", icon: Network },
    { id: "dns", label: "DNS 防泄漏", icon: Globe },
    { id: "sniff", label: "域名嗅探", icon: Radar },
    { id: "bypass", label: "代理绕过", icon: ShieldCheck },
    { id: "sync", label: "同步与场景", icon: Wifi },
  ];

  return (
    <div
      onClick={onClose}
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/45 p-4 backdrop-blur-xs"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="hig-glass flex w-full max-w-2xl flex-col overflow-hidden rounded-2xl border hig-hairline shadow-2xl"
      >
        <div className="flex items-center justify-between border-b hig-hairline px-5 py-3.5">
          <div>
            <h2 className="text-[15px] font-semibold">NodalRoute 偏好设置</h2>
            <p className="text-[11px] text-[var(--ds-text-secondary)]">
              内核引擎 · TUN 排除网段 · DNS 覆写/FakeIP · 域名嗅探 · 代理绕过 · 加密同步
            </p>
          </div>
          <button
            onClick={onClose}
            className="rounded-full p-1 text-[var(--ds-text-secondary)] hover:bg-black/10 dark:hover:bg-white/10"
            aria-label="关闭设置"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Tab Bar */}
        <div className="flex gap-1 overflow-x-auto border-b hig-hairline bg-[var(--ds-surface)]/40 px-4 py-2">
          {tabs.map((t) => {
            const Icon = t.icon;
            const active = activeTab === t.id;
            return (
              <button
                key={t.id}
                type="button"
                onClick={() => setActiveTab(t.id)}
                className={`flex shrink-0 items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium transition ${
                  active
                    ? "bg-[var(--ds-accent)] text-[var(--ds-on-accent)] shadow-xs"
                    : "text-[var(--ds-text-secondary)] hover:bg-black/5 hover:text-[var(--ds-text-primary)] dark:hover:bg-white/10"
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                {t.label}
              </button>
            );
          })}
        </div>

        <div className="max-h-[66vh] space-y-4 overflow-auto p-5 text-[13px]">
          {activeTab === "general" && (
            <>
              {/* Kernel Management */}
              <div className="space-y-3 rounded-xl border hig-hairline bg-[var(--ds-surface)]/70 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="flex items-center gap-2 font-medium">
                    <Cpu className="h-4 w-4 text-[var(--ds-accent)]" />
                    sing-box 内核（内置打包 · 一键更新 · 版本回退）
                  </span>
                  <div className="flex items-center gap-1">
                    <button
                      disabled={checkingUpdate}
                      onClick={handleCheckKernelUpdate}
                      className="flex items-center gap-1 rounded-md border hig-hairline px-2 py-1 text-[11px] text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)] disabled:opacity-40"
                    >
                      <RefreshCw className={`h-3 w-3 ${checkingUpdate ? "animate-spin" : ""}`} />
                      {checkingUpdate ? "检查中..." : "检查更新"}
                    </button>
                    <button
                      onClick={() =>
                        api
                          .rollbackKernel()
                          .then(() => {
                            onRefreshData();
                            onNotify("已切回上一版内核");
                          })
                          .catch((e) => onNotify(formatError(e)))
                      }
                      className="flex items-center gap-1 rounded-md px-2 py-1 text-[11px] text-[var(--ds-text-secondary)] hover:bg-black/5 dark:hover:bg-white/10"
                    >
                      <Undo2 className="h-3 w-3" />
                      回退上一版
                    </button>
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border hig-hairline bg-[var(--ds-surface-elevated)]/60 px-3 py-2.5 text-xs">
                  <div className="min-w-0">
                    <div className="font-medium">
                      {updateInfo?.has_update
                        ? `有新版本可用：sing-box v${updateInfo.latest_version}`
                        : kernels.length > 0
                          ? "官方 sing-box 在线管理（自动校验 SHA-256 并保留旧版）"
                          : "尚未安装 sing-box 内核"}
                    </div>
                    <div className="text-[11px] text-[var(--ds-text-secondary)]">
                      自动匹配本机架构（Apple Silicon / Intel）下载至应用私有目录 cores/
                    </div>
                  </div>
                  <button
                    disabled={downloadingKernel}
                    onClick={async () => {
                      await onDownloadKernel();
                      setUpdateInfo(null);
                    }}
                    className="flex shrink-0 items-center gap-1.5 rounded-lg bg-[var(--ds-accent)] px-3 py-1.5 text-xs font-medium text-[var(--ds-on-accent)] disabled:opacity-40"
                  >
                    <Download className="h-3.5 w-3.5" />
                    {downloadingKernel
                      ? "下载安装中..."
                      : updateInfo?.has_update
                        ? `更新至 v${updateInfo.latest_version}`
                        : kernels.length > 0
                          ? "下载/更新最新版"
                          : "一键下载官方内核"}
                  </button>
                </div>

                {settings && (
                  <label className="flex items-center gap-2 text-xs text-[var(--ds-text-secondary)]">
                    <input
                      type="checkbox"
                      checked={settings.auto_update_kernel}
                      onChange={(e) =>
                        setSettings({ ...settings, auto_update_kernel: e.target.checked })
                      }
                    />
                    自动检查并更新官方 sing-box 内核（后台静默下载，保留旧版随时回退）
                  </label>
                )}

                <div>
                  <button
                    onClick={() => setShowManualKernel((v) => !v)}
                    className="text-[11px] text-[var(--ds-text-secondary)] hover:text-[var(--ds-accent)]"
                  >
                    {showManualKernel ? "▾ 收起手动注册本地路径" : "▸ 手动指定本地 sing-box 二进制路径"}
                  </button>
                  {showManualKernel && (
                    <div className="mt-2 flex gap-2">
                      <input
                        value={kName}
                        onChange={(e) => setKName(e.target.value)}
                        placeholder="别名"
                        className="w-28 rounded-lg border hig-hairline bg-transparent px-2.5 py-1.5 text-xs"
                      />
                      <input
                        value={kPath}
                        onChange={(e) => setKPath(e.target.value)}
                        placeholder="本地 sing-box 二进制路径"
                        className="flex-1 rounded-lg border hig-hairline bg-transparent px-2.5 py-1.5 text-xs"
                      />
                      <button
                        onClick={handleRegisterKernel}
                        className="rounded-lg bg-[var(--ds-accent)] px-3 py-1.5 text-xs font-medium text-[var(--ds-on-accent)]"
                      >
                        注册
                      </button>
                    </div>
                  )}
                </div>

                <div className="space-y-1.5">
                  {kernels.map((k) => (
                    <div
                      key={k.id}
                      className={`flex items-center justify-between rounded-lg border px-3 py-2 text-xs ${
                        k.id === activeKernelId
                          ? "border-[var(--ds-accent)] bg-[var(--ds-accent)]/10"
                          : "hig-hairline"
                      }`}
                    >
                      <div className="min-w-0">
                        <div className="font-medium">
                          {k.name} · v{k.version}
                        </div>
                        <div className="mono truncate text-[11px] text-[var(--ds-text-secondary)]">
                          {k.path} · {k.sha256.slice(0, 12)}
                        </div>
                      </div>
                      <div className="flex shrink-0 items-center gap-1.5">
                        <button
                          onClick={() => api.switchKernel(k.id).then(onRefreshData)}
                          className="rounded-md border hig-hairline px-2.5 py-1 text-[11px]"
                        >
                          {k.id === activeKernelId ? "使用中" : "切换"}
                        </button>
                        {kernels.length > 1 && (
                          <button
                            onClick={() =>
                              api
                                .deleteKernel(k.id)
                                .then(() => {
                                  onRefreshData();
                                  onNotify(`已移除内核 ${k.name}`);
                                })
                                .catch((e) => onNotify(formatError(e)))
                            }
                            className="rounded-md p-1 text-[var(--ds-text-secondary)] hover:text-[var(--ds-red)]"
                            title="移除此内核记录"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        )}
                      </div>
                    </div>
                  ))}
                  {kernels.length === 0 && (
                    <div className="text-xs text-[var(--ds-text-secondary)]">
                      尚未检测到内核，请点击上方按钮一键下载或手动指定本地路径。
                    </div>
                  )}
                </div>
              </div>

              {/* Base Runtime Parameters */}
              {settings && (
                <div className="space-y-3 rounded-xl border hig-hairline bg-[var(--ds-surface)]/70 p-4">
                  <div className="grid grid-cols-2 gap-3 text-xs sm:grid-cols-4">
                    <label className="space-y-1">
                      <span className="text-[var(--ds-text-secondary)]">混合端口</span>
                      <input
                        type="number"
                        value={settings.mixed_port}
                        onChange={(e) =>
                          setSettings({ ...settings, mixed_port: Number(e.target.value) || 7890 })
                        }
                        className="mono w-full rounded-lg border hig-hairline bg-transparent px-2.5 py-1.5"
                      />
                    </label>
                    <label className="space-y-1">
                      <span className="text-[var(--ds-text-secondary)]">日志级别</span>
                      <select
                        value={settings.log_level}
                        onChange={(e) => setSettings({ ...settings, log_level: e.target.value })}
                        className="w-full rounded-lg border hig-hairline bg-[var(--ds-surface)] px-2.5 py-1.5"
                      >
                        <option value="trace">trace</option>
                        <option value="debug">debug</option>
                        <option value="info">info (推荐)</option>
                        <option value="warn">warn</option>
                        <option value="error">error</option>
                      </select>
                    </label>
                    <label className="space-y-1">
                      <span className="text-[var(--ds-text-secondary)]">测速超时 (ms)</span>
                      <input
                        type="number"
                        value={settings.test_timeout_ms}
                        onChange={(e) =>
                          setSettings({
                            ...settings,
                            test_timeout_ms: Math.max(500, Number(e.target.value) || 5000),
                          })
                        }
                        className="mono w-full rounded-lg border hig-hairline bg-transparent px-2.5 py-1.5"
                      />
                    </label>
                    <label className="space-y-1">
                      <span className="text-[var(--ds-text-secondary)]">测速基准 URL</span>
                      <input
                        value={settings.default_test_url}
                        onChange={(e) =>
                          setSettings({ ...settings, default_test_url: e.target.value })
                        }
                        className="w-full rounded-lg border hig-hairline bg-transparent px-2.5 py-1.5"
                      />
                    </label>
                    <label className="space-y-1 sm:col-span-2">
                      <span className="text-[var(--ds-text-secondary)]">后台网络 / Claude / GPT 自动评估周期</span>
                      <select
                        value={settings.auto_eval_interval_mins ?? 5}
                        onChange={(e) =>
                          setSettings({
                            ...settings,
                            auto_eval_interval_mins: Number(e.target.value),
                          })
                        }
                        className="w-full rounded-lg border hig-hairline bg-[var(--ds-surface)] px-2.5 py-1.5"
                      >
                        <option value={5}>每 5 分钟自动评估（推荐）</option>
                        <option value={10}>每 10 分钟自动评估</option>
                        <option value={15}>每 15 分钟自动评估</option>
                        <option value={30}>每 30 分钟自动评估</option>
                        <option value={0}>关闭定时评估（仅手动触发）</option>
                      </select>
                    </label>
                  </div>

                  <div className="grid grid-cols-1 gap-2 pt-1 text-xs sm:grid-cols-2">
                    <label className="flex items-center gap-2">
                      <input
                        type="checkbox"
                        checked={settings.allow_lan}
                        onChange={(e) => setSettings({ ...settings, allow_lan: e.target.checked })}
                      />
                      允许局域网设备接入混合端口
                    </label>
                    <label className="flex items-center gap-2">
                      <input
                        type="checkbox"
                        checked={settings.enable_ipv6}
                        onChange={(e) =>
                          setSettings({ ...settings, enable_ipv6: e.target.checked })
                        }
                      />
                      启用 IPv6 路由与 AAAA 解析
                    </label>
                    <label className="flex items-center gap-2">
                      <input
                        type="checkbox"
                        checked={settings.store_fakeip}
                        onChange={(e) =>
                          setSettings({ ...settings, store_fakeip: e.target.checked })
                        }
                      />
                      持久化缓存 FakeIP 映射（cache.db）
                    </label>
                    <label className="flex items-center gap-2">
                      <input
                        type="checkbox"
                        checked={settings.auto_start_kernel}
                        onChange={(e) =>
                          setSettings({ ...settings, auto_start_kernel: e.target.checked })
                        }
                      />
                      启动应用时自动拉起上次活跃配置
                    </label>
                    <label className="flex items-center gap-2">
                      <input
                        type="checkbox"
                        checked={settings.block_quic}
                        onChange={(e) =>
                          setSettings({ ...settings, block_quic: e.target.checked })
                        }
                      />
                      阻断 UDP/443 QUIC（强制回落稳定 TLS/TCP）
                    </label>
                    <label className="flex items-center gap-2">
                      <input
                        type="checkbox"
                        checked={settings.tcp_fast_open}
                        onChange={(e) =>
                          setSettings({ ...settings, tcp_fast_open: e.target.checked })
                        }
                      />
                      启用 TCP Fast Open（降低首包握手延迟）
                    </label>
                    <label className="flex items-center gap-2 sm:col-span-2">
                      <input
                        type="checkbox"
                        checked={settings.ai_core_stability ?? true}
                        onChange={(e) =>
                          setSettings({ ...settings, ai_core_stability: e.target.checked })
                        }
                      />
                      核心 AI 稳定保障：将 Claude / OpenAI / Gemini / Antigravity 强绑定至 AI 策略组与远程 DoH（推荐）
                    </label>
                    <label className="flex items-center gap-2">
                      <input
                        type="checkbox"
                        checked={settings.block_ads_telemetry}
                        onChange={(e) =>
                          setSettings({ ...settings, block_ads_telemetry: e.target.checked })
                        }
                      />
                      屏蔽广告与后台遥测域名（零外部依赖原生拦截）
                    </label>
                    <label className="flex items-center gap-2">
                      <input
                        type="checkbox"
                        checked={launchAtLogin}
                        onChange={async (e) => {
                          const next = e.target.checked;
                          try {
                            const applied = await api.setLaunchAtLogin(next);
                            setLaunchAtLogin(applied);
                            onNotify(applied ? "已开启登录 macOS 自动启动" : "已关闭登录自动启动");
                          } catch (err) {
                            onNotify(formatError(err));
                          }
                        }}
                      />
                      登录 macOS 时自动启动 NodalRoute (LaunchAgent)
                    </label>
                    <label className="flex items-center gap-2 sm:col-span-2">
                      <input
                        type="checkbox"
                        checked={settings.auto_restore_on_exit}
                        onChange={(e) =>
                          setSettings({ ...settings, auto_restore_on_exit: e.target.checked })
                        }
                      />
                      退出应用时自动还原 macOS 系统代理（推荐开启）
                    </label>
                  </div>
                </div>
              )}

              {/* Chain-Proxy Landing Rules */}
              {settings && (
                <div className="space-y-2.5 rounded-xl border hig-hairline bg-[var(--ds-surface)]/70 p-4 text-xs">
                  <div>
                    <div className="font-medium">链式住宅落地规则 (sing-box Outbound Detour)</div>
                    <div className="text-[11px] text-[var(--ds-text-secondary)]">
                      为住宅/静态落地节点指定前置高速中转节点（等价于 Clash dialer-proxy），保存并重载内核后生效
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    <input
                      value={chainLandingDraft}
                      onChange={(e) => setChainLandingDraft(e.target.value)}
                      placeholder="落地节点名，如 US-Residential"
                      className="mono min-w-0 flex-1 rounded-lg border hig-hairline bg-transparent px-2.5 py-1.5 text-xs"
                    />
                    <input
                      value={chainTransitDraft}
                      onChange={(e) => setChainTransitDraft(e.target.value)}
                      placeholder="中转节点名，如 SG-02"
                      className="mono min-w-0 flex-1 rounded-lg border hig-hairline bg-transparent px-2.5 py-1.5 text-xs"
                    />
                    <button
                      type="button"
                      onClick={() => {
                        const l = chainLandingDraft.trim();
                        const t = chainTransitDraft.trim();
                        if (!l || !t || l === t) return;
                        const next = [
                          ...(settings.chain_proxies ?? []).filter((r) => r.landing_tag !== l),
                          { id: `chain-${l}`, enabled: true, landing_tag: l, transit_tag: t },
                        ];
                        setSettings({ ...settings, chain_proxies: next });
                        setChainLandingDraft("");
                        setChainTransitDraft("");
                      }}
                      className="flex items-center gap-1 rounded-lg bg-[var(--ds-accent)] px-3 py-1.5 text-xs font-medium text-[var(--ds-on-accent)]"
                    >
                      <Plus className="h-3.5 w-3.5" />
                      添加
                    </button>
                  </div>
                  {(settings.chain_proxies ?? []).length > 0 && (
                    <div className="space-y-1">
                      {(settings.chain_proxies ?? []).map((rule) => (
                        <div
                          key={rule.id}
                          className="flex items-center justify-between rounded-lg border hig-hairline bg-[var(--ds-surface-elevated)]/40 px-2.5 py-1.5"
                        >
                          <label className="flex items-center gap-2">
                            <input
                              type="checkbox"
                              checked={rule.enabled}
                              onChange={(e) =>
                                setSettings({
                                  ...settings,
                                  chain_proxies: settings.chain_proxies.map((r) =>
                                    r.id === rule.id ? { ...r, enabled: e.target.checked } : r,
                                  ),
                                })
                              }
                            />
                            <span className="mono">
                              {rule.landing_tag} → {rule.transit_tag}
                            </span>
                          </label>
                          <button
                            type="button"
                            onClick={() =>
                              setSettings({
                                ...settings,
                                chain_proxies: settings.chain_proxies.filter((r) => r.id !== rule.id),
                              })
                            }
                            className="rounded p-0.5 text-[var(--ds-text-secondary)] hover:text-[var(--ds-red)]"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {/* Optional BYOK Threat Intelligence Keys (Stored in macOS Keychain) */}
              <div className="space-y-2.5 rounded-xl border hig-hairline bg-[var(--ds-surface)]/70 p-4 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="font-medium">第三方 IP 威胁情报 Key（可选 · Keychain 加密存储）</div>
                    <div className="text-[11px] text-[var(--ds-text-secondary)]">
                      内置免 Key 的 proxycheck.io + ip-api + 13 源 DNSBL；填写以下免费 API Key 可解锁更深层 Abuser/置信度交叉核验
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5 text-[10px]">
                    <span
                      className={`rounded px-1.5 py-0.5 ${
                        intelKeysStatus?.has_ipapi_is_key
                          ? "bg-[var(--ds-green)]/15 text-[var(--ds-green)]"
                          : "bg-black/5 text-[var(--ds-text-secondary)] dark:bg-white/10"
                      }`}
                    >
                      ipapi.is: {intelKeysStatus?.has_ipapi_is_key ? "已配置" : "未配置"}
                    </span>
                    <span
                      className={`rounded px-1.5 py-0.5 ${
                        intelKeysStatus?.has_abuseipdb_key
                          ? "bg-[var(--ds-green)]/15 text-[var(--ds-green)]"
                          : "bg-black/5 text-[var(--ds-text-secondary)] dark:bg-white/10"
                      }`}
                    >
                      AbuseIPDB: {intelKeysStatus?.has_abuseipdb_key ? "已配置" : "未配置"}
                    </span>
                  </div>
                </div>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  <input
                    type="password"
                    value={ipapiKeyDraft}
                    onChange={(e) => setIpapiKeyDraft(e.target.value)}
                    placeholder={
                      intelKeysStatus?.has_ipapi_is_key
                        ? "已存 Keychain（留空保持不变，输入新 Key 覆盖）"
                        : "ipapi.is API Key（可选）"
                    }
                    className="mono rounded-lg border hig-hairline bg-transparent px-2.5 py-1.5 text-xs"
                  />
                  <input
                    type="password"
                    value={abuseipdbKeyDraft}
                    onChange={(e) => setAbuseipdbKeyDraft(e.target.value)}
                    placeholder={
                      intelKeysStatus?.has_abuseipdb_key
                        ? "已存 Keychain（留空保持不变，输入新 Key 覆盖）"
                        : "AbuseIPDB API Key（可选）"
                    }
                    className="mono rounded-lg border hig-hairline bg-transparent px-2.5 py-1.5 text-xs"
                  />
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={savingIntelKeys || (!ipapiKeyDraft.trim() && !abuseipdbKeyDraft.trim())}
                    onClick={async () => {
                      setSavingIntelKeys(true);
                      try {
                        const status = await api.setIntelApiKeys(
                          ipapiKeyDraft.trim() ? ipapiKeyDraft.trim() : null,
                          abuseipdbKeyDraft.trim() ? abuseipdbKeyDraft.trim() : null,
                        );
                        setIntelKeysStatus(status);
                        setIpapiKeyDraft("");
                        setAbuseipdbKeyDraft("");
                        onNotify("威胁情报 API Key 已安全写入 macOS Keychain");
                      } catch (e) {
                        onNotify(formatError(e));
                      } finally {
                        setSavingIntelKeys(false);
                      }
                    }}
                    className="rounded-lg bg-[var(--ds-accent)] px-3 py-1.5 text-[11px] font-medium text-[var(--ds-on-accent)] disabled:opacity-50"
                  >
                    存入 Keychain
                  </button>
                  {(intelKeysStatus?.has_ipapi_is_key || intelKeysStatus?.has_abuseipdb_key) && (
                    <button
                      type="button"
                      disabled={savingIntelKeys}
                      onClick={async () => {
                        setSavingIntelKeys(true);
                        try {
                          const status = await api.setIntelApiKeys("", "");
                          setIntelKeysStatus(status);
                          onNotify("已清空 Keychain 中的威胁情报 API Key");
                        } catch (e) {
                          onNotify(formatError(e));
                        } finally {
                          setSavingIntelKeys(false);
                        }
                      }}
                      className="rounded-lg border hig-hairline px-2.5 py-1.5 text-[11px] text-[var(--ds-red)] hover:bg-rose-500/10"
                    >
                      清除已存 Key
                    </button>
                  )}
                </div>
              </div>

              {/* Diagnostics Export */}
              <div className="flex items-center justify-between rounded-xl border hig-hairline bg-[var(--ds-surface)]/70 p-4">
                <div>
                  <div className="font-medium">自适应网络守护与脱敏诊断</div>
                  <div className="text-[11px] text-[var(--ds-text-secondary)]">
                    启动自动避让端口冲突、匹配活跃接口；一键导出已剔除 Secret/UUID 的诊断包
                  </div>
                </div>
                <button
                  onClick={handleExportDiag}
                  className="flex shrink-0 items-center gap-1.5 rounded-lg border hig-hairline px-3 py-1.5 text-xs hover:bg-black/5 dark:hover:bg-white/10"
                >
                  <Download className="h-3.5 w-3.5" />
                  复制脱敏诊断
                </button>
              </div>
            </>
          )}

          {activeTab === "tun" && settings && (
            <div className="space-y-4 rounded-xl border hig-hairline bg-[var(--ds-surface)]/70 p-4">
              <div className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-3">
                <label className="space-y-1">
                  <span className="text-[var(--ds-text-secondary)]">TUN 协议栈</span>
                  <select
                    value={settings.tun.stack}
                    onChange={(e) =>
                      setSettings({
                        ...settings,
                        tun_stack: e.target.value,
                        tun: { ...settings.tun, stack: e.target.value },
                      })
                    }
                    className="w-full rounded-lg border hig-hairline bg-[var(--ds-surface)] px-2.5 py-1.5"
                  >
                    <option value="mixed">mixed (推荐)</option>
                    <option value="system">system</option>
                    <option value="gvisor">gvisor</option>
                  </select>
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--ds-text-secondary)]">TUN 网卡名称（留空自动）</span>
                  <input
                    value={settings.tun.interface_name ?? ""}
                    onChange={(e) =>
                      setSettings({
                        ...settings,
                        tun: {
                          ...settings.tun,
                          interface_name: e.target.value.trim() ? e.target.value.trim() : null,
                        },
                      })
                    }
                    placeholder="如 utun1500（默认留空）"
                    className="mono w-full rounded-lg border hig-hairline bg-transparent px-2.5 py-1.5"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--ds-text-secondary)]">MTU (1280-9000)</span>
                  <input
                    type="number"
                    value={settings.tun.mtu}
                    onChange={(e) =>
                      setSettings({
                        ...settings,
                        tun: {
                          ...settings.tun,
                          mtu: Math.max(1280, Math.min(9000, Number(e.target.value) || 1500)),
                        },
                      })
                    }
                    className="mono w-full rounded-lg border hig-hairline bg-transparent px-2.5 py-1.5"
                  />
                </label>
              </div>

              <div className="flex flex-wrap gap-4 text-xs">
                <label className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={settings.tun.auto_route}
                    onChange={(e) =>
                      setSettings({
                        ...settings,
                        tun: { ...settings.tun, auto_route: e.target.checked },
                      })
                    }
                  />
                  自动设置全局路由（auto_route）
                </label>
                <label className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={settings.tun.strict_route}
                    onChange={(e) =>
                      setSettings({
                        ...settings,
                        tun: { ...settings.tun, strict_route: e.target.checked },
                      })
                    }
                  />
                  严格路由（strict_route，开启后若使用 Tailscale 需确保排除 100.64.0.0/10）
                </label>
              </div>

              <div className="border-t hig-hairline pt-3">
                <EditableListEditor
                  title="排除自定义网段（route_exclude_address）"
                  hint="以下 CIDR 流量将直接绕过 TUN 虚拟网卡；默认已保留 Tailscale (100.64.0.0/10) 与局域网段"
                  placeholder="输入 CIDR，例如 172.20.0.0/16 或 149.28.155.247/32"
                  items={settings.tun.route_exclude_address}
                  onChange={(next) =>
                    setSettings({
                      ...settings,
                      tun: { ...settings.tun, route_exclude_address: next },
                    })
                  }
                  onRestoreDefaults={() =>
                    setSettings({
                      ...settings,
                      tun: { ...settings.tun, route_exclude_address: [...DEFAULT_TUN_EXCLUDES] },
                    })
                  }
                />
              </div>

              <div className="flex items-center justify-between border-t hig-hairline pt-3 text-xs">
                <span className="flex items-center gap-1.5 text-[var(--ds-text-secondary)]">
                  <ShieldAlert className="h-3.5 w-3.5" />
                  TUN Launchd Helper: {tunStatus?.installed ? "已安装" : "未安装"}
                </span>
                <button
                  onClick={() =>
                    api
                      .uninstallTun()
                      .then(() => {
                        api.tunStatus().then(setTunStatus);
                        onNotify("TUN Launchd Helper 已彻底卸载");
                      })
                      .catch((e) => onNotify(formatError(e)))
                  }
                  className="flex items-center gap-1 rounded-md px-2.5 py-1 text-[var(--ds-red)] hover:bg-rose-500/10"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  彻底卸载 TUN 组件
                </button>
              </div>
            </div>
          )}

          {activeTab === "dns" && settings && (
            <div className="space-y-4 rounded-xl border hig-hairline bg-[var(--ds-surface)]/70 p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="font-medium">启用托管 DNS 覆写（防 DNS 泄漏）</div>
                  <div className="text-[11px] text-[var(--ds-text-secondary)]">
                    接管订阅中的 DNS 配置：国内域名走直连 DoH，境外域名经代理走加密 DoH，杜绝本地运营商污染
                  </div>
                </div>
                <label className="flex items-center gap-2 text-xs font-medium">
                  <input
                    type="checkbox"
                    checked={settings.dns_override.enabled}
                    onChange={(e) =>
                      setSettings({
                        ...settings,
                        dns_override: { ...settings.dns_override, enabled: e.target.checked },
                      })
                    }
                  />
                  {settings.dns_override.enabled ? "已接管" : "沿用订阅默认"}
                </label>
              </div>

              <div className="flex items-center justify-between rounded-lg border hig-hairline bg-[var(--ds-surface-elevated)]/40 px-3 py-2 text-xs">
                <span>DNS 解析模式</span>
                <div className="flex rounded-lg border hig-hairline bg-[var(--ds-surface)] p-0.5">
                  {(
                    [
                      { id: "real_ip", label: "Real-IP (直连真实IP)" },
                      { id: "fake_ip", label: "Fake-IP (TUN低延迟推荐)" },
                    ] as const
                  ).map((m) => (
                    <button
                      key={m.id}
                      type="button"
                      onClick={() =>
                        setSettings({
                          ...settings,
                          dns_override: { ...settings.dns_override, mode: m.id },
                        })
                      }
                      className={`rounded-md px-2.5 py-1 text-[11px] font-medium ${
                        settings.dns_override.mode === m.id
                          ? "bg-[var(--ds-accent)] text-[var(--ds-on-accent)]"
                          : "text-[var(--ds-text-secondary)]"
                      }`}
                    >
                      {m.label}
                    </button>
                  ))}
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-3">
                <label className="space-y-1">
                  <span className="text-[var(--ds-text-secondary)]">Bootstrap DNS (IP)</span>
                  <input
                    value={settings.dns_override.bootstrap_dns}
                    onChange={(e) =>
                      setSettings({
                        ...settings,
                        dns_override: { ...settings.dns_override, bootstrap_dns: e.target.value },
                      })
                    }
                    placeholder="223.5.5.5"
                    className="mono w-full rounded-lg border hig-hairline bg-transparent px-2.5 py-1.5"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--ds-text-secondary)]">国内直连 DNS (DoH)</span>
                  <input
                    value={settings.dns_override.direct_dns}
                    onChange={(e) =>
                      setSettings({
                        ...settings,
                        dns_override: { ...settings.dns_override, direct_dns: e.target.value },
                      })
                    }
                    placeholder="https://dns.alidns.com/dns-query"
                    className="mono w-full rounded-lg border hig-hairline bg-transparent px-2.5 py-1.5"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--ds-text-secondary)]">境外代理 DNS (经代理 DoH)</span>
                  <input
                    value={settings.dns_override.remote_dns}
                    onChange={(e) =>
                      setSettings({
                        ...settings,
                        dns_override: { ...settings.dns_override, remote_dns: e.target.value },
                      })
                    }
                    placeholder="https://1.1.1.1/dns-query"
                    className="mono w-full rounded-lg border hig-hairline bg-transparent px-2.5 py-1.5"
                  />
                </label>
              </div>

              {settings.dns_override.mode === "fake_ip" && (
                <div className="space-y-3 border-t hig-hairline pt-3">
                  <div className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-2">
                    <label className="space-y-1">
                      <span className="text-[var(--ds-text-secondary)]">FakeIP IPv4 网段</span>
                      <input
                        value={settings.dns_override.fakeip_inet4_range}
                        onChange={(e) =>
                          setSettings({
                            ...settings,
                            dns_override: {
                              ...settings.dns_override,
                              fakeip_inet4_range: e.target.value,
                            },
                          })
                        }
                        className="mono w-full rounded-lg border hig-hairline bg-transparent px-2.5 py-1.5"
                      />
                    </label>
                    <label className="space-y-1">
                      <span className="text-[var(--ds-text-secondary)]">FakeIP IPv6 网段</span>
                      <input
                        value={settings.dns_override.fakeip_inet6_range}
                        onChange={(e) =>
                          setSettings({
                            ...settings,
                            dns_override: {
                              ...settings.dns_override,
                              fakeip_inet6_range: e.target.value,
                            },
                          })
                        }
                        className="mono w-full rounded-lg border hig-hairline bg-transparent px-2.5 py-1.5"
                      />
                    </label>
                  </div>

                  <EditableListEditor
                    title="FakeIP 过滤域名（返回真实 IP）"
                    hint="局域网域名、Tailscale (+.ts.net) 与 NTP 时间服务器跳过 FakeIP，避免连接异常"
                    placeholder="例如 +.ts.net 或 *.local"
                    items={settings.dns_override.fakeip_exclude_domains}
                    onChange={(next) =>
                      setSettings({
                        ...settings,
                        dns_override: { ...settings.dns_override, fakeip_exclude_domains: next },
                      })
                    }
                    onRestoreDefaults={() =>
                      setSettings({
                        ...settings,
                        dns_override: {
                          ...settings.dns_override,
                          fakeip_exclude_domains: [...DEFAULT_FAKEIP_EXCLUDES],
                        },
                      })
                    }
                  />
                </div>
              )}

              {/* Custom Hosts */}
              <div className="space-y-2 border-t hig-hairline pt-3 text-xs">
                <div>
                  <div className="font-medium">自定义 Hosts 映射（sing-box 原生 hosts 服务）</div>
                  <div className="text-[11px] text-[var(--ds-text-secondary)]">
                    优先于远程 DNS 返回指定 IP，多 IP 用逗号分隔
                  </div>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  <input
                    value={hostDomain}
                    onChange={(e) => setHostDomain(e.target.value)}
                    placeholder="域名（如 api.dev.local）"
                    className="mono min-w-0 flex-1 rounded-lg border hig-hairline bg-transparent px-2.5 py-1.5"
                  />
                  <input
                    value={hostIps}
                    onChange={(e) => setHostIps(e.target.value)}
                    placeholder="IP（如 127.0.0.1）"
                    className="mono w-44 rounded-lg border hig-hairline bg-transparent px-2.5 py-1.5"
                  />
                  <button
                    type="button"
                    onClick={handleAddHost}
                    className="flex items-center gap-1 rounded-lg bg-[var(--ds-accent)] px-3 py-1.5 font-medium text-[var(--ds-on-accent)]"
                  >
                    <Plus className="h-3.5 w-3.5" />
                    添加
                  </button>
                </div>
                {settings.dns_override.custom_hosts.map((h) => (
                  <div
                    key={h.domain}
                    className="flex items-center justify-between rounded-lg border hig-hairline bg-[var(--ds-surface-elevated)]/40 px-2.5 py-1.5"
                  >
                    <span className="mono truncate">
                      {h.domain} <span className="text-[var(--ds-text-secondary)]">→</span>{" "}
                      {h.ips.join(", ")}
                    </span>
                    <button
                      type="button"
                      onClick={() =>
                        setSettings({
                          ...settings,
                          dns_override: {
                            ...settings.dns_override,
                            custom_hosts: settings.dns_override.custom_hosts.filter(
                              (x) => x.domain !== h.domain,
                            ),
                          },
                        })
                      }
                      className="text-[var(--ds-text-secondary)] hover:text-[var(--ds-red)]"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}

          {activeTab === "sniff" && settings && (
            <div className="space-y-4 rounded-xl border hig-hairline bg-[var(--ds-surface)]/70 p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="font-medium">启用流量域名嗅探（Route Action: sniff）</div>
                  <div className="text-[11px] text-[var(--ds-text-secondary)]">
                    从 HTTP/TLS/QUIC 握手中提取真实 SNI 域名，确保直连 IP 流量也能精准命中域名分流规则
                  </div>
                </div>
                <label className="flex items-center gap-2 text-xs font-medium">
                  <input
                    type="checkbox"
                    checked={settings.sniff.enabled}
                    onChange={(e) =>
                      setSettings({
                        ...settings,
                        sniff: { ...settings.sniff, enabled: e.target.checked },
                      })
                    }
                  />
                  {settings.sniff.enabled ? "已开启" : "已关闭"}
                </label>
              </div>

              <label className="flex items-center gap-2 text-xs">
                <input
                  type="checkbox"
                  checked={settings.sniff.override_destination}
                  onChange={(e) =>
                    setSettings({
                      ...settings,
                      sniff: { ...settings.sniff, override_destination: e.target.checked },
                    })
                  }
                />
                全协议嗅探（含 QUIC / DNS；关闭时仅嗅探 HTTP 与 TLS）
              </label>

              <div className="border-t hig-hairline pt-3">
                <EditableListEditor
                  title="排除嗅探域名"
                  hint="不对此类域名执行嗅探，避免 Apple Push 等特殊 TLS 握手异常"
                  placeholder="例如 push.apple.com"
                  items={settings.sniff.exclude_domains}
                  onChange={(next) =>
                    setSettings({
                      ...settings,
                      sniff: { ...settings.sniff, exclude_domains: next },
                    })
                  }
                  onRestoreDefaults={() =>
                    setSettings({
                      ...settings,
                      sniff: { ...settings.sniff, exclude_domains: [...DEFAULT_SNIFF_EXCLUDE_DOMAINS] },
                    })
                  }
                />
              </div>

              <div className="border-t hig-hairline pt-3">
                <EditableListEditor
                  title="排除嗅探网段（CIDR）"
                  hint="默认排除 Telegram MTProto IP 段，避免连接超时或媒体加载失败"
                  placeholder="例如 149.154.160.0/20"
                  items={settings.sniff.exclude_cidrs}
                  onChange={(next) =>
                    setSettings({
                      ...settings,
                      sniff: { ...settings.sniff, exclude_cidrs: next },
                    })
                  }
                  onRestoreDefaults={() =>
                    setSettings({
                      ...settings,
                      sniff: { ...settings.sniff, exclude_cidrs: [...DEFAULT_SNIFF_EXCLUDE_CIDRS] },
                    })
                  }
                />
              </div>
            </div>
          )}

          {activeTab === "bypass" && settings && (
            <div className="space-y-4 rounded-xl border hig-hairline bg-[var(--ds-surface)]/70 p-4">
              <EditableListEditor
                title="macOS 系统代理绕过列表（Bypass Domains）"
                hint="开启系统代理时写入 macOS 网络设置；关闭系统代理时仍严格通过恢复账本还原您原有的系统绕过列表"
                placeholder="输入域名或网段，例如 *.corp.internal 或 10.20.0.0/16"
                items={settings.system_proxy_bypass}
                onChange={(next) => setSettings({ ...settings, system_proxy_bypass: next })}
                onRestoreDefaults={() =>
                  setSettings({ ...settings, system_proxy_bypass: [...DEFAULT_BYPASS_LIST] })
                }
              />
            </div>
          )}

          {activeTab === "sync" && settings && (
            <div className="space-y-4 rounded-xl border hig-hairline bg-[var(--ds-surface)]/70 p-4">
              {/* WebDAV E2E Encrypted Sync */}
              <div className="space-y-2 text-xs">
                <div className="font-medium">WebDAV 端到端加密同步（AES-256-GCM）</div>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  <input
                    value={settings.webdav_url ?? ""}
                    onChange={(e) =>
                      setSettings({
                        ...settings,
                        webdav_url: e.target.value.trim() ? e.target.value : null,
                      })
                    }
                    placeholder="WebDAV URL (https://dav.example.com/nodalroute)"
                    className="rounded-lg border hig-hairline bg-transparent px-2.5 py-1.5"
                  />
                  <input
                    value={settings.webdav_username ?? ""}
                    onChange={(e) =>
                      setSettings({
                        ...settings,
                        webdav_username: e.target.value.trim() ? e.target.value : null,
                      })
                    }
                    placeholder="WebDAV 用户名"
                    className="rounded-lg border hig-hairline bg-transparent px-2.5 py-1.5"
                  />
                  <input
                    type="password"
                    value={webdavPass}
                    onChange={(e) => setWebdavPass(e.target.value)}
                    placeholder="WebDAV 密码（写入 Keychain，留空保持不变）"
                    className="rounded-lg border hig-hairline bg-transparent px-2.5 py-1.5"
                  />
                  <input
                    type="password"
                    value={e2ePassphrase}
                    onChange={(e) => setE2ePassphrase(e.target.value)}
                    placeholder="端到端加密口令（不上传服务器）"
                    className="rounded-lg border hig-hairline bg-transparent px-2.5 py-1.5"
                  />
                </div>
                <div className="flex gap-2">
                  <button
                    disabled={syncBusy}
                    onClick={handleBackupUpload}
                    className="flex items-center gap-1.5 rounded-lg border hig-hairline px-3 py-1.5 hover:bg-black/5 disabled:opacity-40 dark:hover:bg-white/10"
                  >
                    <CloudUpload className="h-3.5 w-3.5 text-[var(--ds-accent)]" />
                    加密上传备份
                  </button>
                  <button
                    disabled={syncBusy}
                    onClick={handleBackupRestore}
                    className="flex items-center gap-1.5 rounded-lg border hig-hairline px-3 py-1.5 hover:bg-black/5 disabled:opacity-40 dark:hover:bg-white/10"
                  >
                    <CloudDownload className="h-3.5 w-3.5 text-[var(--ds-green)]" />
                    解密恢复配置
                  </button>
                </div>
              </div>

              {/* Wi-Fi SSID Context Automation */}
              <div className="space-y-2 border-t hig-hairline pt-3 text-xs">
                <div className="flex items-center gap-1.5 font-medium">
                  <Wifi className="h-3.5 w-3.5 text-[var(--ds-accent)]" />
                  Wi-Fi SSID 场景自动化
                </div>
                <div className="flex flex-wrap gap-1.5">
                  <input
                    value={ruleSsid}
                    onChange={(e) => setRuleSsid(e.target.value)}
                    placeholder="SSID 关键词 (如 Corp-WiFi)"
                    className="min-w-0 flex-1 rounded-lg border hig-hairline bg-transparent px-2.5 py-1"
                  />
                  <select
                    value={ruleActionType}
                    onChange={(e) =>
                      setRuleActionType(
                        e.target.value as
                          | "switch_routing_mode"
                          | "disable_system_proxy"
                          | "enable_system_proxy"
                          | "switch_profile",
                      )
                    }
                    className="rounded-lg border hig-hairline bg-[var(--ds-surface)] px-2 py-1"
                  >
                    <option value="switch_routing_mode">切换路由模式</option>
                    <option value="disable_system_proxy">关闭系统代理</option>
                    <option value="enable_system_proxy">开启系统代理</option>
                    <option value="switch_profile">切换配置</option>
                  </select>
                  {ruleActionType === "switch_routing_mode" && (
                    <select
                      value={ruleMode}
                      onChange={(e) => setRuleMode(e.target.value as RoutingMode)}
                      className="rounded-lg border hig-hairline bg-[var(--ds-surface)] px-2 py-1"
                    >
                      <option value="rule">Rule</option>
                      <option value="direct">Direct</option>
                      <option value="global">Global</option>
                    </select>
                  )}
                  {ruleActionType === "switch_profile" && (
                    <select
                      value={ruleProfileId || profiles[0]?.id || ""}
                      onChange={(e) => setRuleProfileId(e.target.value)}
                      className="rounded-lg border hig-hairline bg-[var(--ds-surface)] px-2 py-1"
                    >
                      {profiles.map((p) => (
                        <option key={p.id} value={p.id}>
                          {p.name}
                        </option>
                      ))}
                    </select>
                  )}
                  <button
                    onClick={handleAddContextRule}
                    className="flex items-center gap-1 rounded-lg bg-[var(--ds-accent)] px-2.5 py-1 text-[var(--ds-on-accent)]"
                  >
                    <Plus className="h-3 w-3" />
                    添加
                  </button>
                </div>
                {settings.context_rules.map((r) => (
                  <div
                    key={r.id}
                    className="flex items-center justify-between rounded-lg border hig-hairline px-2.5 py-1.5"
                  >
                    <span className="truncate">
                      SSID 包含 <span className="mono font-medium">{r.ssid_pattern}</span> →{" "}
                      <span className="text-[var(--ds-accent)]">{r.action.type}</span>
                    </span>
                    <button
                      onClick={() =>
                        setSettings({
                          ...settings,
                          context_rules: settings.context_rules.filter((x) => x.id !== r.id),
                        })
                      }
                      className="text-[var(--ds-text-secondary)] hover:text-[var(--ds-red)]"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        <div className="flex justify-end gap-2 border-t hig-hairline px-5 py-3">
          <button
            onClick={onClose}
            className="rounded-lg border hig-hairline px-3.5 py-1.5 text-xs font-medium"
          >
            取消
          </button>
          <button
            onClick={handleSave}
            className="flex items-center gap-1.5 rounded-lg bg-[var(--ds-accent)] px-4 py-1.5 text-xs font-medium text-[var(--ds-on-accent)]"
          >
            <Save className="h-3.5 w-3.5" />
            保存设置
          </button>
        </div>
      </div>
    </div>
  );
});
