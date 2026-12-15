import React from "react";
import { Play, Square, Globe, ShieldCheck, AlertTriangle, Sparkles, RotateCcw } from "lucide-react";
import type { KernelVersionRecord, ProfileMeta, RoutingMode, RuntimeSnapshot } from "../types";
import { formatBytes } from "../api";
import { Sparkline } from "../components/Sparkline";

interface Props {
  snapshot: RuntimeSnapshot;
  profiles: ProfileMeta[];
  kernels: KernelVersionRecord[];
  connCount: number;
  speed: { upPerSec: number; downPerSec: number };
  upHistory: number[];
  downHistory: number[];
  busy: boolean;
  onStartProfile: (id: string) => void;
  onStopKernel: () => void;
  onToggleSystemProxy: () => void;
  onToggleTun: () => void;
  onModeChange: (m: RoutingMode) => void;
  onPanicReset: () => void;
  onOpenSettings: () => void;
  onGoProfiles: () => void;
}

export const OverviewPage: React.FC<Props> = ({
  snapshot,
  profiles,
  kernels,
  connCount,
  speed,
  upHistory,
  downHistory,
  busy,
  onStartProfile,
  onStopKernel,
  onToggleSystemProxy,
  onToggleTun,
  onModeChange,
  onPanicReset,
  onOpenSettings,
  onGoProfiles,
}) => {
  const activeProfile = profiles.find((p) => p.id === snapshot.active_profile_id);
  const activeKernel = kernels.find((k) => k.id === snapshot.active_kernel_id);
  const sysProxyActive = snapshot.system_proxy.status === "active";
  const tunActive = snapshot.tun.status === "active";

  return (
    <div className="mx-auto max-w-3xl space-y-5">
      {/* Hero Apple Status Card */}
      <div className="rounded-2xl border hig-hairline bg-[var(--ds-surface-elevated)]/65 p-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-4">
            <div
              className={`flex h-12 w-12 items-center justify-center rounded-2xl ${
                snapshot.kernel_ready
                  ? "bg-[var(--ds-green)]/15 text-[var(--ds-green)]"
                  : "bg-black/5 text-[var(--ds-text-secondary)] dark:bg-white/10"
              }`}
            >
              <span
                className={`h-3.5 w-3.5 rounded-full ${
                  snapshot.kernel_ready
                    ? "bg-[var(--ds-green)] shadow-[0_0_12px_var(--ds-green)]"
                    : "bg-[var(--ds-text-secondary)]"
                }`}
              />
            </div>
            <div>
              <h1 className="text-[18px] font-semibold tracking-tight">
                {snapshot.kernel_ready
                  ? snapshot.traffic_routed
                    ? "NodalRoute 正在保护网络"
                    : "sing-box 内核已就绪"
                  : "NodalRoute 待机中"}
              </h1>
              <p className="mt-0.5 text-[12px] text-[var(--ds-text-secondary)]">
                {snapshot.kernel.status === "running"
                  ? `sing-box v${snapshot.kernel.kernel_version} · 自适配端口 127.0.0.1:${snapshot.kernel.mixed_port}`
                  : activeProfile
                    ? `当前配置：${activeProfile.name}`
                    : "请先在「配置」中导入订阅或体验示例"}
                {!activeKernel && (
                  <button
                    onClick={onOpenSettings}
                    className="ml-2 text-[var(--ds-accent)] hover:underline"
                  >
                    注册内核 →
                  </button>
                )}
                {!activeProfile && (
                  <button
                    onClick={onGoProfiles}
                    className="ml-2 text-[var(--ds-accent)] hover:underline"
                  >
                    导入配置 →
                  </button>
                )}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            {snapshot.kernel_ready ? (
              <button
                disabled={busy}
                onClick={onStopKernel}
                className="flex items-center gap-2 rounded-full bg-[var(--ds-red)]/15 px-5 py-2 text-[13px] font-medium text-[var(--ds-red)] transition hover:bg-[var(--ds-red)]/25 disabled:opacity-50"
              >
                <Square className="h-3.5 w-3.5 fill-current" />
                停止
              </button>
            ) : (
              <button
                disabled={busy || !activeProfile}
                onClick={() => activeProfile && onStartProfile(activeProfile.id)}
                className="flex items-center gap-2 rounded-full bg-[var(--ds-accent)] px-5 py-2 text-[13px] font-medium text-[var(--ds-on-accent)] transition hover:opacity-90 disabled:opacity-40"
              >
                <Play className="h-3.5 w-3.5 fill-current" />
                启动代理
              </button>
            )}
          </div>
        </div>

        {/* Apple Segmented Mode Control */}
        <div className="mt-5 flex flex-wrap items-center justify-between gap-4 border-t hig-hairline pt-4">
          <div className="inline-flex rounded-lg bg-black/6 p-0.5 text-[12px] dark:bg-white/8">
            {(
              [
                ["rule", "规则分流"],
                ["global", "全局代理"],
                ["direct", "全局直连"],
              ] as const
            ).map(([m, label]) => (
              <button
                key={m}
                onClick={() => onModeChange(m)}
                className={`rounded-md px-3.5 py-1 font-medium transition ${
                  snapshot.routing_mode === m
                    ? "bg-[var(--ds-surface)] text-[var(--ds-text-primary)] shadow-xs"
                    : "text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-4">
            <Sparkline upHistory={upHistory} downHistory={downHistory} />
            <div className="text-right">
              <div className="mono text-[12px] font-medium">
                ↓ {formatBytes(speed.downPerSec)}/s · ↑ {formatBytes(speed.upPerSec)}/s
              </div>
              <div className="text-[11px] text-[var(--ds-text-secondary)]">
                {connCount} 个活跃连接
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Contextual Error / Conflict Alerts (only visible when needed) */}
      {snapshot.last_error && (
        <div className="rounded-xl border border-[var(--ds-amber)]/40 bg-[var(--ds-amber)]/10 p-4 text-[13px]">
          <div className="flex items-center justify-between">
            <span className="font-medium">
              [{snapshot.last_error.stage}] {snapshot.last_error.message}
              {snapshot.last_error.rolled_back && "（已自动回滚至上一可用版）"}
            </span>
            <button
              onClick={onPanicReset}
              className="flex items-center gap-1 rounded-md border hig-hairline px-2.5 py-1 text-xs"
            >
              <RotateCcw className="h-3 w-3" />
              Panic Reset
            </button>
          </div>
          {snapshot.last_error.detail && (
            <pre className="mono mt-2 max-h-28 overflow-auto rounded-lg bg-black/10 p-2.5 text-[11px] dark:bg-black/30">
              {snapshot.last_error.detail}
            </pre>
          )}
        </div>
      )}

      {snapshot.system_proxy.status === "conflict" && (
        <div className="rounded-xl border border-[var(--ds-red)]/40 bg-[var(--ds-red)]/10 p-4 text-[13px]">
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-2 font-medium text-[var(--ds-red)]">
              <AlertTriangle className="h-4 w-4" />
              检测到外部工具修改了系统代理（已保留现场，绝不强行覆盖）
            </span>
            <button
              onClick={onPanicReset}
              className="rounded-md bg-[var(--ds-red)] px-3 py-1 text-xs font-medium text-white"
            >
              强制还原网络
            </button>
          </div>
          <ul className="mt-2 space-y-1 text-[11px] text-[var(--ds-text-secondary)]">
            {snapshot.system_proxy.conflicts.map((c, idx) => (
              <li key={idx} className="mono">
                {c.service_name} · {c.field}: 写入={c.written_value} | 当前={c.current_value} | 原值=
                {c.original_value}
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Apple-style Settings Rows (Minimal, Self-Adaptive) */}
      <div className="divide-y divide-[var(--ds-separator)] overflow-hidden rounded-2xl border hig-hairline bg-[var(--ds-surface-elevated)]/65">
        <div className="flex items-center justify-between px-5 py-3.5">
          <div className="flex items-center gap-3">
            <Globe className="h-4 w-4 text-[var(--ds-accent)]" />
            <div>
              <div className="text-[13px] font-medium">接管 macOS 系统代理</div>
              <div className="text-[11px] text-[var(--ds-text-secondary)]">
                {sysProxyActive
                  ? `已接管活跃接口 (${snapshot.system_proxy.status === "active" ? snapshot.system_proxy.services.join(", ") : ""})，退出时自动还原原 PAC/Bypass`
                  : "自动追踪默认路由接口，写前持久化原值并在异常崩溃后自愈"}
              </div>
            </div>
          </div>
          <button
            role="switch"
            aria-checked={sysProxyActive}
            disabled={busy || (!snapshot.kernel_ready && !sysProxyActive)}
            onClick={onToggleSystemProxy}
            className={`relative h-6 w-11 rounded-full transition disabled:opacity-40 ${
              sysProxyActive ? "bg-[var(--ds-green)]" : "bg-black/15 dark:bg-white/20"
            }`}
          >
            <span
              className={`block h-5 w-5 translate-y-0.5 rounded-full bg-white shadow transition-transform ${
                sysProxyActive ? "translate-x-[22px]" : "translate-x-0.5"
              }`}
            />
          </button>
        </div>

        <div className="flex items-center justify-between px-5 py-3.5">
          <div className="flex items-center gap-3">
            <ShieldCheck className="h-4 w-4 text-[var(--ds-accent)]" />
            <div>
              <div className="text-[13px] font-medium">TUN 虚拟网卡增强</div>
              <div className="text-[11px] text-[var(--ds-text-secondary)]">
                {tunActive && snapshot.tun.status === "active"
                  ? `已接管全部系统流量 (${snapshot.tun.interface_name} · ${snapshot.tun.stack})`
                  : "按需接管终端、Docker 与非代理感知应用（需管理员授权）"}
              </div>
            </div>
          </div>
          <button
            role="switch"
            aria-checked={tunActive}
            disabled={busy || !activeProfile}
            onClick={onToggleTun}
            className={`relative h-6 w-11 rounded-full transition disabled:opacity-40 ${
              tunActive ? "bg-[var(--ds-green)]" : "bg-black/15 dark:bg-white/20"
            }`}
          >
            <span
              className={`block h-5 w-5 translate-y-0.5 rounded-full bg-white shadow transition-transform ${
                tunActive ? "translate-x-[22px]" : "translate-x-0.5"
              }`}
            />
          </button>
        </div>

        <div className="flex items-center justify-between px-5 py-3 text-[12px] text-[var(--ds-text-secondary)]">
          <span className="flex items-center gap-2">
            <Sparkles className="h-3.5 w-3.5 text-[var(--ds-accent)]" />
            sing-box 自适配模式已启用：自动避让端口冲突 · Rule Actions · 4 协议真值核验
          </span>
          <button onClick={onOpenSettings} className="text-[var(--ds-accent)] hover:underline">
            高级设置 ⌘,
          </button>
        </div>
      </div>
    </div>
  );
};
