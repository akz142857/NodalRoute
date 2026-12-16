import { isWindows } from "../platform";
import { tr, useLanguage } from "../interface";
import { ConfirmSheet } from "../components/ConfirmSheet";
import React, { useState } from "react";
import {
  Check,
  ClipboardPaste,
  Clock,
  FileText,
  Globe,
  Link2,
  MoreHorizontal,
  Plus,
  RefreshCw,
  Sparkles,
  Upload,
} from "lucide-react";
import type { ProfileMeta } from "../types";
import { api, formatBytes, formatError } from "../api";
import { ContextMenu, type ContextMenuItem } from "../components/ContextMenu";
import { AppleSheet } from "../components/AppleSheet";

interface Props {
  busy: boolean;
  inUse: boolean;
  profiles: ProfileMeta[];
  activeProfileId: string | null;
  onRefreshData: () => Promise<void>;
  onStartProfile: (id: string) => void;
  onInspectProfile: (id: string) => void;
  onNotify: (msg: string) => void;
}

const SAMPLE_YAML = `mixed-port: 7890
mode: rule
dns:
  enable: true
  direct-nameserver:
    - 223.5.5.5
proxies:
  - name: SG-Demo
    type: socks5
    server: 127.0.0.1
    port: 1080
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - SG-Demo
      - DIRECT
rules:
  - DOMAIN,claude.ai,Proxy
  - DOMAIN-SUFFIX,openai.com,Proxy
  - GEOSITE,cn,DIRECT
  - GEOIP,LAN,DIRECT
  - MATCH,Proxy
`;

export const SubscriptionsPage: React.FC<Props> = React.memo(({
  busy,
  inUse,
  profiles,
  activeProfileId,
  onRefreshData,
  onStartProfile,
  onInspectProfile,
  onNotify,
}) => {
  useLanguage();
  const [deleting, setDeleting] = useState<ProfileMeta | null>(null);
  const [urlInput, setUrlInput] = useState("");
  const [useProxy, setUseProxy] = useState(false);
  const [importing, setImporting] = useState(false);
  const [refreshingId, setRefreshingId] = useState<string | null>(null);
  const [refreshingAll, setRefreshingAll] = useState(false);

  const [menu, setMenu] = useState<{ x: number; y: number; items: ContextMenuItem[] } | null>(null);

  // New local/text import sheet
  const [createOpen, setCreateOpen] = useState(false);
  const [newName, setNewName] = useState("Local Profile");
  const [newText, setNewText] = useState("");
  const localFileInputRef = React.useRef<HTMLInputElement>(null);

  // Edit info sheet
  const [editInfoTarget, setEditInfoTarget] = useState<ProfileMeta | null>(null);
  const [editName, setEditName] = useState("");
  const [editUrl, setEditUrl] = useState("");
  const [editInterval, setEditInterval] = useState<string>("");

  // Edit raw source sheet
  const [editRawTarget, setEditRawTarget] = useState<ProfileMeta | null>(null);
  const [rawContent, setRawContent] = useState("");

  const handlePasteUrl = async () => {
    try {
      const text = await navigator.clipboard.readText();
      if (text) setUrlInput(text.trim());
    } catch {
      onNotify(tr("无法读取剪贴板，请直接粘贴"));
    }
  };

  const handleImportUrl = async () => {
    const u = urlInput.trim();
    if (!u || importing) return;
    setImporting(true);
    try {
      const lower = u.toLowerCase();
      const isInlineConfigOrNode =
        u.includes("\n") ||
        u.startsWith("{") ||
        u.startsWith("[") ||
        /^(?:vless|vmess|ss|ssr|trojan(?:-go)?|hy2|hysteria2?|tuic|anytls|socks5?h?):\/\//i.test(u) ||
        (lower.startsWith("shadowrocket://add/") &&
          !lower.startsWith("shadowrocket://add/sub://") &&
          !lower.startsWith("shadowrocket://add/http://") &&
          !lower.startsWith("shadowrocket://add/https://"));
      if (!isInlineConfigOrNode) {
        let hostLabel = "";
        if (lower.startsWith("http://") || lower.startsWith("https://")) {
          try {
            hostLabel = new URL(u).hostname;
          } catch {
            hostLabel = "Remote Profile";
          }
        }
        await api.importProfileUrl(hostLabel, u, useProxy);
        setUrlInput("");
        await onRefreshData();
        onNotify(tr("订阅导入并编译校验通过"));
      } else {
        await api.importProfileText(tr("本地配置"), u);
        setUrlInput("");
        await onRefreshData();
        onNotify(tr("本地配置导入成功"));
      }
    } catch (e) {
      onNotify(formatError(e));
    } finally {
      setImporting(false);
    }
  };

  const handleLoadLocalProfileFile = async (file: File) => {
    if (file.size > 16 * 1024 * 1024) {
      onNotify(tr("文件超过 16 MiB 安全限制"));
      return;
    }
    try {
      const text = await file.text();
      setNewText(text);
      const stem = file.name.replace(/\.[^.]+$/, "").trim();
      if (stem && (!newName.trim() || newName === "Local Profile")) {
        setNewName(stem);
      }
    } catch (e) {
      onNotify(formatError(e));
    }
  };

  const handleRefreshOne = async (id: string) => {
    if (refreshingId || refreshingAll) return;
    setRefreshingId(id);
    try {
      const out = await api.refreshSubscription(id, useProxy);
      onNotify(tr("订阅已刷新并通过校验（{0} 项变更）", out.diff_from_previous.length));
    } catch (e) {
      onNotify(formatError(e));
    } finally {
      await onRefreshData();
      setRefreshingId(null);
    }
  };

  const handleRefreshAll = async () => {
    const remotes = profiles.filter((p) => p.has_remote_url);
    if (remotes.length === 0) {
      onNotify(tr("当前没有远程订阅可刷新"));
      return;
    }
    setRefreshingAll(true);
    let ok = 0;
    for (const p of remotes) {
      try {
        await api.refreshSubscription(p.id, useProxy);
        ok++;
      } catch (e) {
        onNotify(tr("{0} 刷新失败：{1}", p.name, formatError(e)));
      }
    }
    await onRefreshData();
    setRefreshingAll(false);
    onNotify(tr("已刷新 {0}/{1} 个远程订阅", ok, remotes.length));
  };

  const handleImportText = async () => {
    if (!newText.trim() || importing) return;
    setImporting(true);
    try {
      await api.importProfileText(newName.trim() || "Local Profile", newText);
      setNewText("");
      setCreateOpen(false);
      await onRefreshData();
      onNotify(tr("本地配置导入成功"));
    } catch (e) {
      onNotify(formatError(e));
    } finally {
      setImporting(false);
    }
  };

  const rawRequestGen = React.useRef(0);
  const sampleBusyRef = React.useRef(false);

  const handleLoadSample = async () => {
    if (sampleBusyRef.current) return;
    sampleBusyRef.current = true;
    try {
      await api.importProfileText("Demo Clash YAML", SAMPLE_YAML);
      await onRefreshData();
      onNotify(tr("已导入示例 Clash YAML（自动转译为 sing-box JSON）"));
    } catch (e) {
      onNotify(formatError(e));
    } finally {
      sampleBusyRef.current = false;
    }
  };

  const openMenuForProfile = (p: ProfileMeta, x: number, y: number) => {
    const items: ContextMenuItem[] = [
      {
        id: "activate",
        label: tr("启用此配置"),
        onSelect: () => { if (!busy) onStartProfile(p.id); },
      },
      {
        id: "edit-info",
        label: tr("编辑信息与自动刷新"),
        onSelect: () => {
          setEditInfoTarget(p);
          setEditName(p.name);
          setEditUrl("");
          setEditInterval(p.update_interval_secs ? String(p.update_interval_secs) : "");
        },
      },
      {
        id: "edit-raw",
        label: tr("编辑源码"),
        onSelect: async () => {
          const gen = ++rawRequestGen.current;
          try {
            const raw = await api.getProfileRaw(p.id);
            if (rawRequestGen.current !== gen) return;
            setEditRawTarget(p);
            setRawContent(raw);
          } catch (e) {
            if (rawRequestGen.current === gen) onNotify(formatError(e));
          }
        },
      },
      {
        id: "inspect",
        label: tr("在覆写中心预览编译"),
        onSelect: () => onInspectProfile(p.id),
      },
      {
        id: "delete",
        label: tr("删除配置"),
        danger: true,
        separatorBefore: true,
        onSelect: () => {
          if (inUse && p.id === activeProfileId) {
            onNotify(tr(isWindows ? "此配置正在使用，请先停止内核或切换到其他配置。" : "此配置正在使用，请先停止内核或 TUN，或切换到其他配置"));
            return;
          }
          setDeleting(p);
        },
      },
    ];
    setMenu({ x, y, items });
  };

  return (
    <div className="hig-bento-scope space-y-6 pb-4">
      {/* Apple HIG Page Header */}
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-[20px] font-semibold tracking-tight">{tr("订阅管理")}</h1>
          <p className="mt-0.5 text-[12px] text-[var(--ds-text-secondary)]">
            {tr("支持 Clash YAML、sing-box JSON 与节点链接；更新前先通过 sing-box 预检再安全切换")}
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={handleLoadSample}
            className="hig-bezel inline-flex h-7 items-center gap-1.5 rounded-lg px-2.5 text-[11.5px] font-medium text-[var(--ds-accent)]"
          >
            <Sparkles className="h-3.5 w-3.5" />
            {tr("示例配置")}
          </button>
          <button
            type="button"
            disabled={refreshingAll || !!refreshingId || !profiles.some(p => p.has_remote_url)}
            onClick={handleRefreshAll}
            className="hig-bezel inline-flex h-7 items-center gap-1.5 rounded-lg px-2.5 text-[11.5px] font-medium disabled:opacity-45"
            title={tr("刷新全部远程订阅")}
          >
            <RefreshCw className={`h-3.5 w-3.5 text-[var(--ds-accent)] ${refreshingAll ? "animate-spin" : ""}`} />
            {tr("刷新全部")}
          </button>
          <button
            type="button"
            onClick={() => setCreateOpen(true)}
            className="hig-bezel inline-flex h-7 items-center gap-1 rounded-lg px-2.5 text-[11.5px] font-medium"
            title={tr("粘贴文本新建本地配置")}
          >
            <Plus className="h-3.5 w-3.5" />
            {tr("手动新建")}
          </button>
        </div>
      </div>

      {/* Apple Spotlight-style Unified Subscription Import Bar */}
      <section aria-labelledby="sec-sub-import">
        <div className="mb-2 px-1">
          <h2 id="sec-sub-import" className="hig-section-header">
            {tr("导入远程订阅")}
          </h2>
        </div>
        <div className="hig-card flex flex-wrap items-center gap-2 rounded-2xl p-2 pl-3.5">
          <Link2 className="h-4 w-4 shrink-0 text-[var(--ds-accent)]" />
          <input
            aria-label={tr("订阅网址")} spellCheck={false} autoComplete="off" disabled={importing}
            value={urlInput}
            onChange={(e) => setUrlInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.nativeEvent.isComposing || e.keyCode === 229) return;
              if (e.key === "Enter") handleImportUrl();
            }}
            placeholder={tr("输入订阅网址（HTTP 或 HTTPS）")}
            className="min-w-0 flex-1 bg-transparent py-1.5 text-[13px] placeholder:text-[var(--ds-text-secondary)]/70 focus:outline-none"
          />

          <div className="flex shrink-0 items-center gap-1.5">
            <button
              type="button"
              onClick={handlePasteUrl}
              className="flex h-7 w-7 items-center justify-center rounded-lg text-[var(--ds-text-secondary)] hover:bg-[var(--ds-control-bg)] hover:text-[var(--ds-text-primary)]"
              title={tr("从剪贴板粘贴")}
            >
              <ClipboardPaste className="h-3.5 w-3.5" />
            </button>

            <button
              type="button"
              role="switch"
              aria-checked={useProxy}
              onClick={() => setUseProxy((v) => !v)}
              className={`inline-flex h-7 items-center gap-1.5 rounded-lg border px-2.5 text-[11.5px] font-medium transition ${
                useProxy
                  ? "border-[var(--ds-accent)]/40 bg-[var(--ds-accent)]/12 text-[var(--ds-accent)]"
                  : "border-[var(--ds-separator)] bg-[var(--ds-control-bg)] text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
              }`}
              title={tr("通过当前本地代理拉取订阅链接")}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  useProxy ? "bg-[var(--ds-accent)]" : "bg-[var(--ds-text-secondary)]/45"
                }`}
              />
              {tr("经代理拉取")}
            </button>

            <button
              type="button"
              disabled={importing || !urlInput.trim()}
              onClick={handleImportUrl}
              className="inline-flex h-7 items-center rounded-full bg-[var(--ds-accent)] px-4 text-[12px] font-medium text-[var(--ds-on-accent)] transition hover:opacity-90 disabled:opacity-40"
            >
              {importing ? tr("拉取中...") : tr("导入订阅")}
            </button>
          </div>
        </div>
      </section>

      {/* Apple Grouped Profile Cards */}
      <section aria-labelledby="sec-sub-list">
        <div className="mb-2 flex items-center justify-between px-1">
          <h2 id="sec-sub-list" className="hig-section-header tabular-nums">
            {tr("已导入配置 (")}{profiles.length})
          </h2>
          {profiles.length > 0 && (
            <span className="text-[11px] text-[var(--ds-text-secondary)]">
              {tr("点击卡片立即切换 · 右键查看更多操作")}
            </span>
          )}
        </div>

        {profiles.length > 0 ? (
          <div className="hig-ai-grid gap-3.5">
            {profiles.map((p) => {
              const isActive = p.id === activeProfileId;
              const ui = p.subscription_userinfo;
              const used = ui ? ui.upload_bytes + ui.download_bytes : 0;
              const pct = ui && ui.total_bytes > 0 ? Math.min(100, (used / ui.total_bytes) * 100) : 0;
              const expireText = ui?.expire_timestamp
                ? new Date(ui.expire_timestamp * 1000).toLocaleDateString(document.documentElement.lang)
                : null;
              const barColor =
                pct >= 95
                  ? "bg-[var(--ds-red)]"
                  : pct >= 80
                    ? "bg-[var(--ds-amber)]"
                    : "bg-[var(--ds-accent)]";

              return (
                <article
                  key={p.id}
                  onContextMenu={(e) => {
                    e.preventDefault();
                    openMenuForProfile(p, e.clientX, e.clientY);
                  }}
                  className={`hig-card group relative rounded-2xl p-4 transition active:scale-[0.99] ${
                    isActive
                      ? "bg-[var(--ds-accent)]/8! ring-1 ring-[var(--ds-accent)]/60"
                      : "hover:border-[var(--ds-text-secondary)]/30"
                  }`}
                >
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex min-w-0 items-start gap-3">
                      <div
                        className={`mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-[9px] transition-colors ${
                          isActive
                            ? "bg-[var(--ds-accent)] text-white shadow-xs"
                            : "bg-[var(--ds-accent)]/12 text-[var(--ds-accent)]"
                        }`}
                      >
                        {isActive ? (
                          <Check className="h-4 w-4 stroke-[2.5]" />
                        ) : p.has_remote_url ? (
                          <Globe className="h-4 w-4" />
                        ) : (
                          <FileText className="h-4 w-4" />
                        )}
                      </div>

                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <h3 className="min-w-0 truncate text-[14.5px] font-semibold tracking-[-0.01em]">
                            <button type="button" disabled={busy} aria-label={tr("启用配置 {0}", p.name)}
                              title={p.name} onClick={() => onStartProfile(p.id)}
                              className="block max-w-full truncate text-left after:absolute after:inset-0 after:rounded-2xl focus-visible:after:ring-2 focus-visible:after:ring-[var(--ds-accent)]">
                              {p.name}
                            </button>
                          </h3>
                          {isActive && (
                            <span className="shrink-0 rounded-full bg-[var(--ds-accent)]/14 px-2 py-0.5 text-[10px] font-medium text-[var(--ds-accent)]">
                              {inUse ? tr("当前使用") : tr("已选中")}
                            </span>
                          )}
                        </div>

                        <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-[11.5px] text-[var(--ds-text-secondary)] tabular-nums">
                          <span>{p.has_remote_url ? tr("远程订阅") : tr("本地配置")}</span>
                          <span>·</span>
                          <span>
                            {p.source_kind === "clash_yaml"
                              ? "Clash YAML"
                              : p.source_kind === "sing_box_json"
                                ? "sing-box JSON"
                                : tr("节点链接")}
                          </span>
                          <span>·</span>
                          <span>
                            {p.proxy_count}{tr(" 节点 · ")}{p.rule_count}{tr(" 规则")}
                          </span>
                        </div>

                        {p.has_remote_url && (
                          <div className="mt-1.5 inline-flex items-center gap-1 rounded-md bg-black/5 px-1.5 py-0.5 text-[10.5px] text-[var(--ds-text-secondary)] dark:bg-white/8">
                            <Clock className="h-3 w-3" />
                            {p.update_interval_secs
                              ? tr("订阅每 {0}刷新", p.update_interval_secs % 3600 === 0 ? tr("{0} 小时", p.update_interval_secs / 3600) : tr("{0} 分钟", Math.round(p.update_interval_secs / 60)))
                              : tr("订阅仅手动刷新")}
                          </div>
                        )}
                      </div>
                    </div>

                    <div
                      className="relative flex shrink-0 items-center gap-1"
                    >
                      {p.has_remote_url && (
                        <button
                          type="button"
                          disabled={!!refreshingId || refreshingAll}
                          onClick={() => handleRefreshOne(p.id)}
                          className="flex h-7 w-7 items-center justify-center rounded-lg text-[var(--ds-text-secondary)] hover:bg-[var(--ds-control-bg)] hover:text-[var(--ds-text-primary)] disabled:opacity-45"
                          title={tr("刷新订阅")}
                        >
                          <RefreshCw
                            className={`h-3.5 w-3.5 ${refreshingId === p.id ? "animate-spin text-[var(--ds-accent)]" : ""}`}
                          />
                        </button>
                      )}
                      <button
                        type="button"
                        aria-haspopup="menu"
                        aria-label={tr("{0}的更多操作", p.name)}
                        onClick={(event) => {
                          const button = event.currentTarget.getBoundingClientRect();
                          openMenuForProfile(p, button.left, button.bottom + 4);
                        }}
                        className="flex h-7 w-7 items-center justify-center rounded-lg text-[var(--ds-text-secondary)] hover:bg-[var(--ds-control-bg)] hover:text-[var(--ds-text-primary)]"
                        title={tr("更多操作")}
                      >
                        <MoreHorizontal className="h-4 w-4" />
                      </button>
                    </div>
                  </div>

                  {ui && (
                    <div className="mt-3.5 border-t border-[var(--ds-separator)] pt-3">
                      <div className="flex items-center justify-between text-[11px] text-[var(--ds-text-secondary)]">
                        <span className="mono font-medium text-[var(--ds-text-primary)]/85">
                          {formatBytes(used)} / {formatBytes(ui.total_bytes)}
                        </span>
                        <span className="tabular-nums">
                          {expireText ? tr("到期 {0}", expireText) : tr("{0}% 已用", Math.round(pct))}
                        </span>
                      </div>
                      <div className="mt-1.5 h-[5px] overflow-hidden rounded-full bg-black/8 dark:bg-white/10">
                        <div
                          className={`h-full rounded-full transition-all duration-300 ${barColor}`}
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                    </div>
                  )}
                </article>
              );
            })}
          </div>
        ) : (
          <div className="hig-card flex flex-col items-center rounded-2xl py-14 text-center">
            <div className="flex h-11 w-11 items-center justify-center rounded-2xl bg-[var(--ds-accent)]/12 text-[var(--ds-accent)]">
              <Link2 className="h-5 w-5" />
            </div>
            <div className="mt-3 text-[13.5px] font-semibold">{tr("暂无订阅配置")}</div>
            <p className="mt-1 text-[12px] text-[var(--ds-text-secondary)]">
              {tr("在上方粘贴订阅链接导入，或点击右上角「示例配置」「手动新建」。")}
            </p>
          </div>
        )}
      </section>

      {menu && <ContextMenu x={menu.x} y={menu.y} items={menu.items} onClose={() => setMenu(null)} />}

      {deleting && (
        <ConfirmSheet title={tr("删除配置？")} action={tr("删除配置")}
          message={tr("将删除「{0}」的本地源码、编译记录和订阅链接。此操作无法撤销。", deleting.name)}
          onCancel={() => setDeleting(null)}
          onConfirm={async () => {
            try {
              await api.deleteProfile(deleting.id);
              onNotify(tr("已删除 {0}", deleting.name));
            } finally {
              await onRefreshData();
            }
          }}
        />
      )}

      {/* Native macOS Sheet: Create Local Profile */}
      <AppleSheet
        open={createOpen}
        title={tr("新建本地配置")}
        subtitle={tr("支持直接粘贴 Clash YAML、sing-box JSON 或多行节点链接")}
        onClose={() => setCreateOpen(false)}
        footer={
          <>
            <button
              type="button"
              onClick={() => setCreateOpen(false)}
              className="hig-bezel rounded-lg px-3.5 py-1.5 text-[12px] font-medium"
            >
              {tr("取消")}
            </button>
            <button
              type="button"
              disabled={importing || !newText.trim()}
              onClick={handleImportText}
              className="rounded-lg bg-[var(--ds-accent)] px-4 py-1.5 text-[12px] font-medium text-[var(--ds-on-accent)] disabled:opacity-40"
            >
              {tr("保存并导入")}
            </button>
          </>
        }
      >
        <div className="space-y-3">
          <label className="block space-y-1.5 text-[12px]">
            <span className="font-medium text-[var(--ds-text-secondary)]">{tr("配置名称")}</span>
            <input
              autoFocus
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder={tr("例如：公司专线 / 备用节点")}
              className="hig-input w-full rounded-xl px-3 py-2 text-[12.5px]"
            />
          </label>
          <div className="space-y-1.5 text-[12px]">
            <div className="flex items-center justify-between gap-2">
              <span className="font-medium text-[var(--ds-text-secondary)]">{tr("配置内容")}</span>
              <button
                type="button"
                onClick={() => localFileInputRef.current?.click()}
                className="hig-bezel inline-flex h-6 items-center gap-1 rounded-md px-2 text-[11px] font-medium text-[var(--ds-accent)]"
              >
                <Upload className="h-3 w-3" />
                {tr("从文件读取")}
              </button>
              <input
                ref={localFileInputRef}
                type="file"
                accept=".conf,.yaml,.yml,.json,.txt,.list"
                className="hidden"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  e.target.value = "";
                  if (file) void handleLoadLocalProfileFile(file);
                }}
              />
            </div>
            <textarea
              rows={9}
              value={newText}
              onChange={(e) => setNewText(e.target.value)}
              placeholder={tr("粘贴 Clash YAML / sing-box JSON / vless:// / hysteria2:// 链接...")}
              className="hig-input mono w-full rounded-xl p-3 text-[11.5px]"
            />
          </div>
        </div>
      </AppleSheet>

      {/* Native macOS Sheet: Edit Profile Info */}
      <AppleSheet
        open={!!editInfoTarget}
        title={tr("编辑订阅信息")}
        subtitle={editInfoTarget?.name}
        maxWidthClass="w-[min(460px,calc(100vw-2rem))]"
        onClose={() => setEditInfoTarget(null)}
        footer={
          <>
            <button
              type="button"
              onClick={() => setEditInfoTarget(null)}
              className="hig-bezel rounded-lg px-3.5 py-1.5 text-[12px] font-medium"
            >
              {tr("取消")}
            </button>
            <button
              type="button"
              onClick={async () => {
                if (!editInfoTarget) return;
                try {
                  await api.updateProfileInfo(
                    editInfoTarget.id,
                    editName,
                    editUrl.trim() ? editUrl.trim() : null,
                  );
                  await api.setProfileUpdateInterval(
                    editInfoTarget.id,
                    editInterval ? Number(editInterval) : null,
                  );
                  setEditInfoTarget(null);
                  await onRefreshData();
                  onNotify(tr("订阅信息已更新"));
                } catch (e) {
                  onNotify(formatError(e));
                }
              }}
              className="rounded-lg bg-[var(--ds-accent)] px-4 py-1.5 text-[12px] font-medium text-[var(--ds-on-accent)]"
            >
              {tr("保存更改")}
            </button>
          </>
        }
      >
        <div className="space-y-3.5">
          <label className="block space-y-1.5 text-[12px]">
            <span className="font-medium text-[var(--ds-text-secondary)]">{tr("名称")}</span>
            <input
              autoFocus
              value={editName}
              onChange={(e) => setEditName(e.target.value)}
              className="hig-input h-9 w-full rounded-xl px-3 text-[12.5px]"
            />
          </label>
          <label className="block space-y-1.5 text-[12px]">
            <span className="font-medium text-[var(--ds-text-secondary)]">
              {tr("更新订阅链接（留空保持原链接不变）")}
            </span>
            <input
              value={editUrl}
              onChange={(e) => setEditUrl(e.target.value)}
              placeholder={editInfoTarget?.remote_url_display ?? "https://..."}
              className="hig-input mono h-9 w-full rounded-xl px-3 text-[12px]"
            />
          </label>
          <label className="block space-y-1.5 text-[12px]">
            <span className="font-medium text-[var(--ds-text-secondary)]">{tr("定时自动刷新")}</span>
            <select
              value={editInterval}
              onChange={(e) => setEditInterval(e.target.value)}
              className="hig-input h-9 w-full rounded-xl px-3 text-[12.5px]"
            >
              <option value="">{tr("关闭（仅手动刷新）")}</option>
              <option value="3600">{tr("每 1 小时")}</option>
              <option value="21600">{tr("每 6 小时")}</option>
              <option value="43200">{tr("每 12 小时")}</option>
              <option value="86400">{tr("每 24 小时")}</option>
            </select>
          </label>
        </div>
      </AppleSheet>

      {/* Native macOS Sheet: Edit Raw Source */}
      <AppleSheet
        open={!!editRawTarget}
        title={tr("编辑订阅源码 · {0}", editRawTarget?.name ?? "")}
        subtitle={tr("保存后可在覆写页检查编译警告，重启内核后生效")}
        maxWidthClass="w-[min(680px,calc(100vw-2rem))]"
        onClose={() => setEditRawTarget(null)}
        footer={
          <>
            <button
              type="button"
              onClick={() => setEditRawTarget(null)}
              className="hig-bezel rounded-lg px-3.5 py-1.5 text-[12px] font-medium"
            >
              {tr("取消")}
            </button>
            <button
              type="button"
              onClick={async () => {
                if (!editRawTarget) return;
                try {
                  await api.saveProfileRaw(editRawTarget.id, rawContent);
                  setEditRawTarget(null);
                  await onRefreshData();
                  onNotify(tr("源码已保存并重新编译校验通过"));
                } catch (e) {
                  onNotify(formatError(e));
                }
              }}
              className="rounded-lg bg-[var(--ds-accent)] px-4 py-1.5 text-[12px] font-medium text-[var(--ds-on-accent)]"
            >
              {tr("校验并保存")}
            </button>
          </>
        }
      >
        <textarea
          rows={18}
          value={rawContent}
          onChange={(e) => setRawContent(e.target.value)}
          className="hig-input mono w-full rounded-xl p-3.5 text-[11.5px] leading-relaxed"
        />
      </AppleSheet>
    </div>
  );
});
