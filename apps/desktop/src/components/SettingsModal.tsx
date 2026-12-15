import React, { useEffect, useState } from "react";
import { X, Cpu, ShieldAlert, Trash2, Undo2, Save, Download } from "lucide-react";
import type { AppSettings, KernelVersionRecord, TunComponentStatus } from "../types";
import { api, formatError } from "../api";

interface Props {
  open: boolean;
  kernels: KernelVersionRecord[];
  activeKernelId: string | null;
  onClose: () => void;
  onRefreshData: () => Promise<void>;
  onNotify: (msg: string) => void;
}

export const SettingsModal: React.FC<Props> = ({
  open,
  kernels,
  activeKernelId,
  onClose,
  onRefreshData,
  onNotify,
}) => {
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [tunStatus, setTunStatus] = useState<TunComponentStatus | null>(null);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [kName, setKName] = useState("sing-box");
  const [kPath, setKPath] = useState("");

  useEffect(() => {
    if (!open) return;
    api.getSettings().then(setSettings).catch(() => {});
    api.tunStatus().then(setTunStatus).catch(() => {});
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
      await api.updateSettings(settings);
      onNotify("设置已保存");
      onClose();
    } catch (e) {
      onNotify(formatError(e));
    }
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

  return (
    <div
      onClick={onClose}
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/45 p-4 backdrop-blur-xs"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="hig-glass w-full max-w-xl overflow-hidden rounded-2xl border hig-hairline shadow-2xl"
      >
        <div className="flex items-center justify-between border-b hig-hairline px-5 py-3.5">
          <div>
            <h2 className="text-[15px] font-semibold">NodalRoute 偏好设置</h2>
            <p className="text-[11px] text-[var(--ds-text-secondary)]">
              默认全自动自适配运行；仅在需要时调整底层内核或参数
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

        <div className="max-h-[72vh] space-y-5 overflow-auto p-5 text-[13px]">
          {/* Adaptive Core Section */}
          <div className="rounded-xl border hig-hairline bg-[var(--ds-surface)]/70 p-4 space-y-3">
            <div className="flex items-center justify-between">
              <span className="flex items-center gap-2 font-medium">
                <Cpu className="h-4 w-4 text-[var(--ds-accent)]" />
                sing-box 内核（自动发现与版本回退）
              </span>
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

            <div className="flex gap-2">
              <input
                value={kName}
                onChange={(e) => setKName(e.target.value)}
                placeholder="别名"
                className="w-28 rounded-lg border hig-hairline bg-transparent px-2.5 py-1.5 text-xs"
              />
              <input
                value={kPath}
                onChange={(e) => setKPath(e.target.value)}
                placeholder="添加 sing-box 二进制路径（或放入 ~/Library/Application Support/NodalRoute/cores/）"
                className="flex-1 rounded-lg border hig-hairline bg-transparent px-2.5 py-1.5 text-xs"
              />
              <button
                onClick={handleRegisterKernel}
                className="rounded-lg bg-[var(--ds-accent)] px-3 py-1.5 text-xs font-medium text-[var(--ds-on-accent)]"
              >
                注册
              </button>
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
                  <div>
                    <div className="font-medium">
                      {k.name} · v{k.version}
                    </div>
                    <div className="mono text-[11px] text-[var(--ds-text-secondary)]">
                      {k.path} · {k.sha256.slice(0, 12)}
                    </div>
                  </div>
                  <button
                    onClick={() => api.switchKernel(k.id).then(onRefreshData)}
                    className="rounded-md border hig-hairline px-2.5 py-1 text-[11px]"
                  >
                    {k.id === activeKernelId ? "使用中" : "切换"}
                  </button>
                </div>
              ))}
              {kernels.length === 0 && (
                <div className="text-xs text-[var(--ds-text-secondary)]">
                  尚未检测到内核，请注册本地路径或放入私有目录 cores/sing-box。
                </div>
              )}
            </div>
          </div>

          {/* Adaptive Behavior & Diagnostics */}
          <div className="flex items-center justify-between rounded-xl border hig-hairline bg-[var(--ds-surface)]/70 p-4">
            <div>
              <div className="font-medium">自适应网络守护</div>
              <div className="text-[11px] text-[var(--ds-text-secondary)]">
                启动时自动避让端口冲突、自动匹配当前活跃网络接口、退出自动还原系统代理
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

          {/* Progressive Disclosure: Advanced */}
          <div>
            <button
              onClick={() => setShowAdvanced((v) => !v)}
              className="text-xs font-medium text-[var(--ds-accent)] hover:underline"
            >
              {showAdvanced ? "▾ 收起高级专家参数" : "▸ 展开高级专家参数（端口 / TUN 组件管理）"}
            </button>

            {showAdvanced && settings && (
              <div className="mt-3 space-y-3 rounded-xl border hig-hairline bg-[var(--ds-surface)]/70 p-4">
                <div className="grid grid-cols-3 gap-3 text-xs">
                  <label className="space-y-1">
                    <span className="text-[var(--ds-text-secondary)]">首选混合端口</span>
                    <input
                      type="number"
                      value={settings.mixed_port}
                      onChange={(e) =>
                        setSettings({ ...settings, mixed_port: Number(e.target.value) || 7890 })
                      }
                      className="w-full rounded-lg border hig-hairline bg-transparent px-2.5 py-1.5"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="text-[var(--ds-text-secondary)]">TUN 协议栈</span>
                    <select
                      value={settings.tun_stack}
                      onChange={(e) => setSettings({ ...settings, tun_stack: e.target.value })}
                      className="w-full rounded-lg border hig-hairline bg-[var(--ds-surface)] px-2.5 py-1.5"
                    >
                      <option value="mixed">mixed (推荐)</option>
                      <option value="system">system</option>
                      <option value="gvisor">gvisor</option>
                    </select>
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
                </div>

                <label className="flex items-center gap-2 text-xs">
                  <input
                    type="checkbox"
                    checked={settings.allow_lan}
                    onChange={(e) => setSettings({ ...settings, allow_lan: e.target.checked })}
                  />
                  允许局域网设备接入混合端口（Clash API 仍严格锁定 127.0.0.1）
                </label>

                <div className="flex items-center justify-between border-t hig-hairline pt-3 text-xs">
                  <span className="flex items-center gap-1.5 text-[var(--ds-text-secondary)]">
                    <ShieldAlert className="h-3.5 w-3.5" />
                    TUN Helper: {tunStatus?.installed ? "已安装" : "未安装"}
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
          </div>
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
            完成
          </button>
        </div>
      </div>
    </div>
  );
};
