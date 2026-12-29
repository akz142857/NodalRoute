import { isWindows } from "../platform";
import { formatCompilationWarning, tr, useLanguage } from "../interface";
import { ConfirmSheet } from "../components/ConfirmSheet";
import React, { useState } from "react";
import {
  AlertTriangle,
  Check,
  ClipboardPaste,
  Clock,
  Copy,
  Eye,
  EyeOff,
  FileText,
  Globe,
  Link2,
  MoreHorizontal,
  Plus,
  RefreshCw,
  Sparkles,
  Upload,
} from "lucide-react";
import type { ProfileMeta, ImportPreview } from "../types";
import { api, formatBytes, formatError } from "../api";
import { ContextMenu, type ContextMenuItem } from "../components/ContextMenu";
import { AppleSheet } from "../components/AppleSheet";

interface Props {
  busy: boolean;
  hasKernel: boolean;
  offerProxy: boolean;
  inUse: boolean;
  profiles: ProfileMeta[];
  activeProfileId: string | null;
  onRefreshData: () => Promise<void>;
  onStartProfile: (id: string, enableProxy: boolean) => void;
  onInspectProfile: (id: string) => void;
  onNotify: (msg: string) => void;
}

const presetSeconds = [3600, 21600, 43200, 86400];

function linkKind(value: string) {
  const url = value.trim();
  if (!url) return "saved";
  return /^https?:\/\//i.test(url) ? "ordinary" : "other";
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
  busy, hasKernel, offerProxy,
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
  const [showUrl, setShowUrl] = useState(false);
  const [useProxy, setUseProxy] = useState(false);
  const [importing, setImporting] = useState(false);
  const [refreshingId, setRefreshingId] = useState<string | null>(null);
  const [refreshingAll, setRefreshingAll] = useState(false);

  const [menu, setMenu] = useState<{ x: number; y: number; items: ContextMenuItem[] } | null>(null);

  // New local/text import sheet
  const [createOpen, setCreateOpen] = useState(false);
  const [newName, setNewName] = useState("");
  const [newText, setNewText] = useState("");
  const [pickedFileName, setPickedFileName] = useState<string | null>(null);
  const fileInputRef = React.useRef<HTMLInputElement>(null);

  // Edit info sheet
  const [editInfoTarget, setEditInfoTarget] = useState<ProfileMeta | null>(null);
  const [editName, setEditName] = useState("");
  const [editUrl, setEditUrl] = useState("");
  const [showEditUrl, setShowEditUrl] = useState(false);
  const [editInterval, setEditInterval] = useState<string>("");
  const [editVia, setEditVia] = useState("");
  const [copyMessage, setCopyMessage] = useState("");
  const copyRequest = React.useRef(0);
  const [editMinutes, setEditMinutes] = useState("");
  const custom = editInterval === "custom";
  const intervalSecs = custom ? Number(editMinutes) * 60 : Number(editInterval) || null;
  const invalidInterval = custom && (!/^\d+$/.test(editMinutes) || Number(editMinutes) < 5 || !Number.isSafeInteger(intervalSecs));

  const resetPolicy = (p: ProfileMeta, url = "") => {
    const kind = linkKind(url);
    const retainPolicy = kind === "saved" || (kind === "ordinary" && p.has_remote_url && !p.wrapped);
    const seconds = retainPolicy ? p.update_interval_secs : kind === "ordinary" ? 3600 : null;
    const customMinutes = seconds && !presetSeconds.includes(seconds) && seconds % 60 === 0;
    setEditInterval(customMinutes ? "custom" : seconds ? String(seconds) : "");
    setEditMinutes(customMinutes ? String(seconds / 60) : "60");
    setEditVia(retainPolicy && p.download_via_proxy != null ? String(p.download_via_proxy) : "");
  };

  const editInfo = (p: ProfileMeta) => {
    copyRequest.current++;
    setCopyMessage("");
    resetPolicy(p);
    setEditInfoTarget(p);
    setEditName(p.name);
    setEditUrl("");
    setShowEditUrl(false);
  };

  const copyUrl = async (p: ProfileMeta, inEditor = false) => {
    const request = ++copyRequest.current;
    const report = inEditor ? setCopyMessage : onNotify;
    try {
      await api.copySubscriptionUrl(p.id);
      if (request === copyRequest.current) report(tr("订阅链接已复制，请勿分享给他人。"));
    } catch (e) {
      if (request === copyRequest.current) report(formatError(e));
    }
  };

  // Edit raw source sheet
  const [editRawTarget, setEditRawTarget] = useState<{id: string; name: string; version: string} | null>(null);
  const [rawContent, setRawContent] = useState("");
  const [rawError, setRawError] = useState("");
  const [savingRaw, setSavingRaw] = useState(false);
  const closeRawEditor = () => {
    setEditRawTarget(null);
    setRawContent("");
    setRawError("");
  };

  const handlePasteUrl = async () => {
    try {
      const text = await navigator.clipboard.readText();
      if (text) setUrlInput(text.trim());
    } catch {
      onNotify(tr("无法读取剪贴板，请直接粘贴"));
    }
  };

  const [preview, setPreview] = useState<ImportPreview | null>(null);
  const [activation, setActivation] = useState<ProfileMeta | null>(null);
  const [enableProxy, setEnableProxy] = useState(false);
  const [choice, setChoice] = useState<{ id: string; message: string; ticket: string } | null>(null);
  const generation = React.useRef(0);
  const cancelPreview = () => {
    generation.current++;
    if (preview?.token) void api.discardImport(preview.token);
    setPreview(null);
    setImporting(false);
  };
  const activate = (p: ProfileMeta) => {
    if (!hasKernel) return onNotify(tr("请先在内核管理中选择可用内核"));
    setEnableProxy(false);
    setActivation(p);
  };
  const save = async (item: ImportPreview, local: boolean) => {
    if (!item.token) return;
    const fromCreate = createOpen;
    setImporting(true);
    try {
      const saved = await api.saveImport(item.token, fromCreate ? newName : "", local, !!(item.blocked || item.unsupported));
      setPreview(null);
      if (fromCreate) {
        setCreateOpen(false);
        setNewName("");
        setNewText("");
        setPickedFileName(null);
      } else {
        setUrlInput("");
        setShowUrl(false);
      }
      await onRefreshData();
      onNotify(tr("已保存，未启用"));
      if (hasKernel) activate(saved);
    } catch (e) {
      const msg = formatError(e);
      if (!msg.includes("Use a name without links")) {
        setPreview(null);
      }
      onNotify(msg);
    } finally { setImporting(false); }
  };

  const inspect = async (fetch = false, proxyOverride?: boolean) => {
    if (importing) return;
    const input = (createOpen ? newText : urlInput).trim();
    if (!input) return;
    const via = proxyOverride ?? useProxy;
    const gen = ++generation.current;
    setImporting(true);
    try {
      let result = await api.previewImport(input, via, fetch);
      if (gen !== generation.current) {
        if (result.token) void api.discardImport(result.token);
        return;
      }
      // The existing Import button authorizes a normal HTTP(S) subscription.
      // Wrapped or ambiguous links always require a second, explicit action.
      if (result.origin && !result.wrapped && !result.credentialed && !result.token && !createOpen) {
        result = await api.previewImport(input, via, true);
      }
      if (gen !== generation.current) {
        if (result.token) void api.discardImport(result.token);
        return;
      }
      if (result.origin && !result.wrapped && !result.credentialed && result.token && !result.issues.length && !createOpen) {
        await save(result, false);
      } else setPreview(result);
    } catch (e) {
      if (gen === generation.current) onNotify(formatError(e));
    } finally { if (gen === generation.current) setImporting(false); }
  };
  const handleImportUrl = () => inspect();
  const handleImportText = () => inspect();
  const handleRefreshOne = async (id: string, confirmation: string | null = null) => {
    if (refreshingId || refreshingAll) return;
    setRefreshingId(id);
    try {
      const n = await api.refreshSubscription(id, confirmation);
      onNotify(tr("订阅已更新，共 {0} 个节点", n));
    } catch (e) {
      const reason = e as { message?: string; detail?: string };
      if (reason.message?.startsWith("Selection changed") && reason.detail) {
        setChoice({ id, message: reason.message, ticket: reason.detail });
      } else onNotify(formatError(e));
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
        await api.refreshSubscription(p.id);
        ok++;
      } catch (e) {
        const error = e as { message?: string };
        if (error.message?.startsWith("Selection changed")) onNotify(tr("请单独刷新「{0}」并确认节点切换。", p.name));
        else onNotify(tr("{0} 刷新失败：{1}", p.name, formatError(e)));
      }
    }
    await onRefreshData();
    setRefreshingAll(false);
    onNotify(tr("已刷新 {0}/{1} 个远程订阅", ok, remotes.length));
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
        onSelect: () => { if (!busy) activate(p); },
      },
      ...(p.has_remote_url ? [{
        id: "copy-url",
        label: tr("复制订阅链接"),
        onSelect: () => copyUrl(p),
      }] : []),
      {
        id: "edit-info",
        label: tr("编辑信息与自动刷新"),
        onSelect: () => editInfo(p),
      },
      {
        id: "edit-raw",
        label: tr("编辑源码"),
        onSelect: async () => {
          const gen = ++rawRequestGen.current;
          try {
            const {raw, version} = await api.getProfileRaw(p.id);
            if (rawRequestGen.current !== gen) return;
            setEditRawTarget({id: p.id, name: p.name, version});
            setRawError("");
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
            {tr("支持 Clash YAML、sing-box JSON 和节点链接。保存后可单独启用。")}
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
            aria-label={tr("订阅网址")} spellCheck={false} autoComplete="new-password" disabled={importing}
            type={showUrl ? "text" : "password"}
            onPaste={e => {
              const target = e.currentTarget;
              const replacesAll = target.selectionStart === 0 && target.selectionEnd === target.value.length;
              if (!target.value || replacesAll) {
                e.preventDefault();
                setUrlInput(e.clipboardData.getData("text").trim());
              }
            }}
            value={urlInput}
            onChange={(e) => setUrlInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.nativeEvent.isComposing || e.keyCode === 229) return;
              if (e.key === "Enter") {
                e.preventDefault();
                e.stopPropagation();
                if (!e.repeat) void handleImportUrl();
              }
            }}
            placeholder={tr("粘贴订阅网址、sub:// 或节点链接")}
            className="min-w-0 flex-1 bg-transparent py-1.5 text-[13px] placeholder:text-[var(--ds-text-secondary)]/70 focus:outline-none"
          />

          <div className="flex shrink-0 items-center gap-1.5">
            {urlInput.length > 0 && (
              <button
                type="button"
                disabled={importing}
                onClick={() => setShowUrl((v) => !v)}
                aria-label={showUrl ? tr("隐藏链接") : tr("显示链接")}
                className="flex h-7 w-7 items-center justify-center rounded-lg text-[var(--ds-text-secondary)] hover:bg-[var(--ds-control-bg)] hover:text-[var(--ds-text-primary)] disabled:opacity-45"
                title={showUrl ? tr("隐藏链接") : tr("显示链接")}
              >
                {showUrl ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
              </button>
            )}
            <button
              type="button"
              disabled={importing}
              onClick={handlePasteUrl}
              className="flex h-7 w-7 items-center justify-center rounded-lg text-[var(--ds-text-secondary)] hover:bg-[var(--ds-control-bg)] hover:text-[var(--ds-text-primary)] disabled:opacity-45"
              title={tr("从剪贴板粘贴")}
            >
              <ClipboardPaste className="h-3.5 w-3.5" />
            </button>

            <button
              type="button"
              role="switch"
              aria-checked={useProxy}
              disabled={importing}
              onClick={() => setUseProxy((v) => !v)}
              className={`inline-flex h-7 items-center gap-1.5 rounded-lg border px-2.5 text-[11.5px] font-medium transition ${
                useProxy
                  ? "border-[var(--ds-accent)]/40 bg-[var(--ds-accent)]/12 text-[var(--ds-accent)]"
                  : "border-[var(--ds-separator)] bg-[var(--ds-control-bg)] text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
              }`}
              title={tr("仅用于新导入。已有订阅按各自的下载路径刷新。")}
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
              {tr("点击卡片确认启用 · 右键查看更多操作")}
            </span>
          )}
        </div>

        {profiles.length > 0 ? (
          <div className="hig-ai-grid gap-3.5">
            {profiles.map((p) => {
              const isActive = inUse && p.id === activeProfileId;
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
                              title={p.name} onClick={() => activate(p)}
                              className="block max-w-full truncate text-left after:absolute after:inset-0 after:rounded-2xl focus-visible:after:ring-2 focus-visible:after:ring-[var(--ds-accent)]">
                              {p.name}
                            </button>
                          </h3>
                          {isActive ? (
                            <span className="shrink-0 rounded-full bg-[var(--ds-accent)]/14 px-2 py-0.5 text-[10px] font-medium text-[var(--ds-accent)]">
                              {tr("当前使用")}
                            </span>
                          ) : !hasKernel ? (
                            <span className="shrink-0 rounded-full bg-black/5 px-2 py-0.5 text-[10px] font-medium text-[var(--ds-text-secondary)] dark:bg-white/8">
                              {tr("待内核验证")}
                            </span>
                          ) : p.pending_activation ? (
                            <span className="shrink-0 rounded-full bg-black/5 px-2 py-0.5 text-[10px] font-medium text-[var(--ds-text-secondary)] dark:bg-white/8">
                              {tr("已保存，未启用")}
                            </span>
                          ) : null}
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

                        {p.migration_notice && (
                          <div
                            role="alert"
                            className="relative z-10 mt-2 max-h-28 overflow-auto rounded-lg border border-[var(--ds-amber)]/35 bg-[var(--ds-amber)]/10 px-2.5 py-1.5 text-[11.5px] leading-relaxed text-[var(--ds-text-primary)]/90 select-text"
                          >
                            <div className="flex items-start gap-1.5">
                              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[var(--ds-amber)]" />
                              <span>
                                {tr("当前版本无法解析此配置，原订阅已保留。请刷新订阅或联系服务商核对以下内容。")} {p.migration_notice}
                              </span>
                            </div>
                          </div>
                        )}
                        {p.refresh_notice && (
                          <p
                            role="status"
                            className="relative z-10 mt-2 rounded-lg border border-[var(--ds-separator)] bg-[var(--ds-control-bg)] px-2.5 py-1.5 text-[11.5px] leading-relaxed text-[var(--ds-text-secondary)] select-text"
                          >
                            {[
                              p.refresh_paused ? tr("定时刷新已暂停。") : null,
                              p.refresh_notice === "tun_rebuild"
                                ? tr("TUN 仍使用旧配置，请重新开启 TUN。")
                                : p.refresh_notice,
                              p.retry_after
                                ? tr("下次重试 {0}", new Date(p.retry_after).toLocaleTimeString())
                                : null,
                            ]
                              .filter(Boolean)
                              .join(" ")}
                          </p>
                        )}
                        {p.has_remote_url && (
                          <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                            <button
                              type="button"
                              title={tr("编辑信息与自动刷新")}
                              onClick={() => editInfo(p)}
                              className="relative inline-flex items-center gap-1 rounded-md bg-black/5 px-1.5 py-0.5 text-[10.5px] text-[var(--ds-text-secondary)] hover:text-[var(--ds-accent)] dark:bg-white/8"
                            >
                              <Clock className="h-3 w-3" />
                              {p.refresh_paused ? tr("自动刷新已暂停") : p.update_interval_secs
                                ? tr("订阅每 {0}刷新", p.update_interval_secs % 3600 === 0 ? tr("{0} 小时", p.update_interval_secs / 3600) : tr("{0} 分钟", Math.round(p.update_interval_secs / 60)))
                                : tr("订阅仅手动刷新")}
                            </button>
                            {p.download_via_proxy != null && (
                              <span className="inline-flex items-center rounded-md bg-black/5 px-1.5 py-0.5 text-[10.5px] text-[var(--ds-text-secondary)] dark:bg-white/8">
                                {p.download_via_proxy ? tr("经代理") : tr("直连")}
                              </span>
                            )}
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

      <AppleSheet open={!!preview} title={tr("预览导入")} subtitle={preview?.origin ?? tr("本地快照")}
        onClose={() => { if (!importing || !preview?.token) cancelPreview(); }} footer={<>
          <button type="button" className="hig-bezel rounded-lg px-3.5 py-1.5 text-[12px] font-medium disabled:opacity-40" disabled={importing && !!preview?.token} onClick={cancelPreview}>{tr("取消")}</button>
          {preview?.token && preview.origin && !preview.blocked &&
            <button type="button" disabled={importing} className="hig-bezel rounded-lg px-3.5 py-1.5 text-[12px] font-medium disabled:opacity-40" onClick={() => save(preview, true)}>{tr("另存本地快照")}</button>}
          {preview && <button type="button" disabled={importing} className="inline-flex items-center gap-1.5 rounded-lg bg-[var(--ds-accent)] px-4 py-1.5 text-[12px] font-medium text-[var(--ds-on-accent)] disabled:opacity-40"
            onClick={() => preview.token ? save(preview, !!preview.blocked || !preview.origin) : inspect(true, useProxy)}>
            {importing && <RefreshCw className="h-3.5 w-3.5 animate-spin" />}
            {!preview.token
              ? (importing ? tr("拉取中...") : tr("拉取并预览"))
              : preview.blocked ? tr("移除问题项并保存快照") : preview.unsupported ? tr("跳过不支持项并保存") : tr("保存配置")}
          </button>}
        </>}>
        <div className="space-y-3 text-[12.5px]">
          {preview?.origin && !preview.token && (
            <div className="space-y-2 rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-control-bg)] p-3">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[12px] font-medium text-[var(--ds-text-secondary)]">{tr("订阅下载路径")}</span>
                <div className="inline-flex rounded-lg border border-[var(--ds-separator)] bg-black/5 p-0.5 dark:bg-white/6">
                  <button
                    type="button"
                    disabled={importing}
                    onClick={() => setUseProxy(false)}
                    className={`rounded-md px-2.5 py-1 text-[11.5px] font-medium transition ${
                      !useProxy
                        ? "bg-[var(--ds-accent)] text-[var(--ds-on-accent)] shadow-xs"
                        : "text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
                    }`}
                  >
                    {tr("直连下载")}
                  </button>
                  <button
                    type="button"
                    disabled={importing}
                    onClick={() => setUseProxy(true)}
                    className={`rounded-md px-2.5 py-1 text-[11.5px] font-medium transition ${
                      useProxy
                        ? "bg-[var(--ds-accent)] text-[var(--ds-on-accent)] shadow-xs"
                        : "text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
                    }`}
                  >
                    {tr("经本地代理下载")}
                  </button>
                </div>
              </div>
              <p className="text-[11.5px] text-[var(--ds-text-secondary)]">
                {useProxy ? tr("经本地代理下载，实际出口由路由决定。") : tr("仅显示脱敏来源，原始链接与凭据不会回显")}
              </p>
            </div>
          )}
          {preview?.origin && preview.token && (
            <p className="text-[12px] text-[var(--ds-text-secondary)]">
              {useProxy ? tr("经本地代理下载，实际出口由路由决定。") : tr("直连下载")}
            </p>
          )}
          {preview?.credentialed && (
            <p className="rounded-lg border border-[var(--ds-amber)]/35 bg-[var(--ds-amber)]/10 px-2.5 py-2 text-[12px]">
              {tr("链接含凭据。仅当它确实是订阅时才拉取，HTTP 节点分享暂不支持。")}
            </p>
          )}
          {preview?.origin && preview.token && !preview.wrapped && !preview.blocked && (
            <p className="text-[12px] text-[var(--ds-text-secondary)]">
              {tr("保存为远程订阅后，每小时自动刷新，无需启用。")}
            </p>
          )}
          {preview?.wrapped && <p className="text-[12px] text-[var(--ds-text-secondary)]">{tr("仅迁移节点，保留本机网络设置。默认关闭自动刷新。")}</p>}
          {preview?.token && (
            <div className="space-y-2">
              <div className="grid grid-cols-3 gap-2 tabular-nums">
                <div className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-control-bg)] px-3 py-2">
                  <div className="text-[10.5px] text-[var(--ds-text-secondary)]">{tr("可导入")}</div>
                  <div className="mt-0.5 text-[16px] font-semibold text-[var(--ds-accent)]">{preview.nodes}</div>
                </div>
                <div className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-control-bg)] px-3 py-2">
                  <div className="text-[10.5px] text-[var(--ds-text-secondary)]">{tr("不支持")}</div>
                  <div className={`mt-0.5 text-[16px] font-semibold ${preview.unsupported > 0 ? "text-[var(--ds-amber)]" : "text-[var(--ds-text-secondary)]"}`}>{preview.unsupported}</div>
                </div>
                <div className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-control-bg)] px-3 py-2">
                  <div className="text-[10.5px] text-[var(--ds-text-secondary)]">{tr("阻断")}</div>
                  <div className={`mt-0.5 text-[16px] font-semibold ${preview.blocked > 0 ? "text-[var(--ds-red)]" : "text-[var(--ds-text-secondary)]"}`}>{preview.blocked}</div>
                </div>
              </div>
              <p className="sr-only">{tr("可导入 {0} 个节点，不支持 {1} 项，阻断 {2} 项。", preview.nodes, preview.unsupported, preview.blocked)}</p>
            </div>
          )}
          {preview && preview.issues.length > 0 && (
            <ul className="max-h-48 space-y-1 overflow-y-auto rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-control-bg)] p-2.5 text-[11.5px] leading-relaxed text-[var(--ds-text-secondary)]">
              {preview.issues.map((entry, i) => (
                <li key={i} className="flex items-start gap-1.5">
                  <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-[var(--ds-text-secondary)]/60" />
                  <span className="min-w-0 break-words">{formatCompilationWarning(entry)}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </AppleSheet>

      <AppleSheet
        open={!!activation}
        title={activation && inUse && activation.id === activeProfileId ? tr("重新加载此配置") : tr("启用此配置")}
        subtitle={activation?.name}
        onClose={() => setActivation(null)}
        footer={<>
          <button type="button" className="hig-bezel rounded-lg px-3.5 py-1.5 text-[12px] font-medium" onClick={() => setActivation(null)}>{tr("取消")}</button>
          <button type="button" className="rounded-lg bg-[var(--ds-accent)] px-4 py-1.5 text-[12px] font-medium text-[var(--ds-on-accent)] disabled:opacity-40" disabled={busy}
            onClick={() => { if (activation) onStartProfile(activation.id, offerProxy && enableProxy); setActivation(null); }}>
            {activation && inUse && activation.id === activeProfileId ? tr("重新加载此配置") : tr("启用此配置")}
          </button>
        </>}>
        <p className="text-[13px] leading-relaxed">
          {activation && inUse && activation.id === activeProfileId
            ? tr("此配置正在运行。重新加载将检查配置并重启内核，可能短暂中断现有连接，不会开启 TUN。")
            : tr("将检查并启动普通内核。切换可能中断现有连接，不会开启 TUN。")}
        </p>
        {activation?.requires_certificate_probe && (
          <p className="mt-2 text-[12px] leading-relaxed text-[var(--ds-text-secondary)]">{tr("启用或更新运行中的配置时，将直连带指纹的节点验证证书（Hysteria2 用 UDP，AnyTLS 用 TCP）。仅在订阅明确允许时，Hysteria2 可凭指纹验证身份。验证失败的节点会被隔离，无法安全切换时保留原配置。")}</p>
        )}
        {offerProxy && (
          <label className="mt-3 flex cursor-pointer items-center gap-2 text-[13px]">
            <input
              type="checkbox"
              className="h-3.5 w-3.5 accent-[var(--ds-accent)]"
              checked={enableProxy}
              onChange={e => setEnableProxy(e.target.checked)}
            />
            <span>{tr("同时开启系统代理")}</span>
          </label>
        )}
      </AppleSheet>

      {choice && <ConfirmSheet title={tr("当前节点已移除")} destructive={false} action={tr("确认切换")}
        message={tr("部分选中节点已消失，内核将重新选择出口。{0}", choice.message)}
        onCancel={() => setChoice(null)} onConfirm={async () => { setChoice(null); await handleRefreshOne(choice.id, choice.ticket); }} />}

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
        open={createOpen && !preview}
        title={tr("新建本地配置")}
        subtitle={tr("支持直接粘贴 Clash YAML、sing-box JSON 或多行节点链接")}
        onClose={() => { cancelPreview(); setCreateOpen(false); }}
        footer={
          <>
            <button
              type="button"
              onClick={() => { cancelPreview(); setCreateOpen(false); }}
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
              {tr("预览导入")}
            </button>
          </>
        }
      >
        <div className="space-y-3">
          <label className="block space-y-1.5 text-[12px]">
            <span className="font-medium text-[var(--ds-text-secondary)]">{tr("配置名称")}</span>
            <input
              data-initial-focus=""
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder={tr("例如：公司专线 / 备用节点")}
              className="hig-input w-full rounded-xl px-3 py-2 text-[12.5px]"
            />
          </label>
          <div className="space-y-1.5 text-[12px]">
            <div className="flex items-center justify-between gap-2">
              <label htmlFor="sub-create-text" className="font-medium text-[var(--ds-text-secondary)]">
                {tr("配置内容")}
              </label>
              <div className="flex items-center gap-2">
                {pickedFileName && (
                  <span className="max-w-[180px] truncate text-[11px] text-[var(--ds-text-secondary)]" title={pickedFileName}>
                    {tr("已选择文件：{0}", pickedFileName)}
                  </span>
                )}
                <button
                  type="button"
                  disabled={importing}
                  onClick={() => fileInputRef.current?.click()}
                  className="hig-bezel inline-flex h-6.5 items-center gap-1 rounded-md px-2 text-[11px] font-medium disabled:opacity-45"
                >
                  <Upload className="h-3 w-3" />
                  {tr("打开本地文本文件")}
                </button>
              </div>
              <input
                ref={fileInputRef}
                type="file"
                aria-label={tr("打开本地文本文件")}
                disabled={importing}
                className="sr-only"
                onChange={async e => {
                  const file = e.target.files?.[0];
                  e.currentTarget.value = "";
                  if (!file) return;
                  if (file.size > 16 * 1024 * 1024) return onNotify(tr("文件超过 16 MiB"));
                  const gen = ++generation.current;
                  try {
                    const text = await file.text();
                    if (gen === generation.current) {
                      setNewText(text);
                      setPickedFileName(file.name);
                    }
                  } catch (error) { onNotify(formatError(error)); }
                }}
              />
            </div>
            <textarea
              id="sub-create-text"
              disabled={importing}
              spellCheck={false}
              rows={9}
              value={newText}
              onChange={(e) => { generation.current++; setNewText(e.target.value); setPickedFileName(null); }}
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
              disabled={invalidInterval}
              onClick={async () => {
                if (!editInfoTarget || invalidInterval) return;
                try {
                  await api.updateProfileInfo(
                    editInfoTarget.id,
                    editName,
                    editUrl.trim() ? editUrl.trim() : null,
                    intervalSecs,
                    editVia === "" ? null : editVia === "true",
                  );
                  setEditInfoTarget(null);
                  await onRefreshData();
                  onNotify(tr("订阅信息已更新"));
                } catch (e) {
                  onNotify(formatError(e));
                }
              }}
              className="rounded-lg bg-[var(--ds-accent)] px-4 py-1.5 text-[12px] font-medium text-[var(--ds-on-accent)] disabled:opacity-45"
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
              data-initial-focus=""
              value={editName}
              onChange={(e) => setEditName(e.target.value)}
              className="hig-input h-9 w-full rounded-xl px-3 text-[12.5px]"
            />
          </label>
          <label className="block space-y-1.5 text-[12px]">
            <span className="font-medium text-[var(--ds-text-secondary)]">
              {tr("更新订阅链接（留空保持原链接不变）")}
            </span>
            <div className="relative flex items-center">
              <input
                value={editUrl}
                type={showEditUrl ? "text" : "password"} autoComplete="new-password" spellCheck={false}
                onChange={(e) => {
                  const next = e.target.value;
                  copyRequest.current++;
                  setCopyMessage("");
                  setEditUrl(next);
                  if (editInfoTarget && linkKind(next) !== linkKind(editUrl)) {
                    resetPolicy(editInfoTarget, next);
                  }
                }}
                placeholder={editInfoTarget?.remote_url_display ?? "https://..."}
                className="hig-input mono h-9 w-full rounded-xl pr-9 pl-3 text-[12px]"
              />
              {editInfoTarget?.has_remote_url && !editUrl && (
                <button
                  type="button"
                  onClick={() => copyUrl(editInfoTarget, true)}
                  aria-label={tr("复制订阅链接")}
                  title={tr("复制订阅链接")}
                  className="absolute right-1.5 flex h-6.5 w-6.5 items-center justify-center rounded-md text-[var(--ds-text-secondary)] hover:bg-[var(--ds-control-bg)] hover:text-[var(--ds-text-primary)]"
                >
                  <Copy className="h-3.5 w-3.5" />
                </button>
              )}
              {editUrl.length > 0 && (
                <button
                  type="button"
                  onClick={() => setShowEditUrl((v) => !v)}
                  aria-label={showEditUrl ? tr("隐藏链接") : tr("显示链接")}
                  title={showEditUrl ? tr("隐藏链接") : tr("显示链接")}
                  className="absolute right-1.5 flex h-6.5 w-6.5 items-center justify-center rounded-md text-[var(--ds-text-secondary)] hover:bg-[var(--ds-control-bg)] hover:text-[var(--ds-text-primary)]"
                >
                  {showEditUrl ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                </button>
              )}
            </div>
          </label>
          {copyMessage && <p role="status" className="text-[12px] text-[var(--ds-text-secondary)]">{copyMessage}</p>}
          {(editInfoTarget?.has_remote_url || !!editUrl.trim()) && <label className="block space-y-1.5 text-[12px]">
            <span className="font-medium text-[var(--ds-text-secondary)]">{tr("订阅下载路径")}</span>
            <select className="hig-input h-9 w-full rounded-xl px-3 text-[12.5px]" value={editVia} onChange={e => setEditVia(e.target.value)}>
              {editVia === "" && (
                <option value="">
                  {(editInfoTarget?.wrapped && editInfoTarget.download_via_proxy == null) || !!editUrl.trim()
                    ? tr("请选择下载路径")
                    : tr("沿用原设置")}
                </option>
              )}
              <option value="false">{tr("直连下载")}</option>
              <option value="true">{tr("经本地代理下载")}</option>
            </select>
          </label>}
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
              {editInterval && !custom && !presetSeconds.includes(Number(editInterval)) && (
                <option value={editInterval}>{tr("每 {0} 秒", Number(editInterval))}</option>
              )}
              <option value="custom">{tr("自定义间隔")}</option>
            </select>
          </label>
          {custom && (
            <label className="block space-y-1.5 text-[12px]">
              <span className="font-medium text-[var(--ds-text-secondary)]">{tr("刷新间隔（分钟）")}</span>
              <input
                type="number" min={5} step={1} value={editMinutes}
                onChange={e => setEditMinutes(e.target.value)}
                aria-invalid={invalidInterval}
                className="hig-input h-9 w-full rounded-xl px-3 text-[12.5px]"
              />
              {invalidInterval && (
                <span role="alert" className="block text-[var(--ds-red)]">{tr("请输入至少 5 分钟的整数间隔。")}</span>
              )}
            </label>
          )}
        </div>
      </AppleSheet>

      {/* Native macOS Sheet: Edit Raw Source */}
      <AppleSheet
        open={!!editRawTarget}
        title={tr("编辑订阅源码 · {0}", editRawTarget?.name ?? "")}
        subtitle={tr("保存后可在覆写页检查编译警告，重启内核后生效")}
        maxWidthClass="w-[min(680px,calc(100vw-2rem))]"
        onClose={() => { if (!savingRaw) closeRawEditor(); }}
        footer={
          <>
            <button
              type="button"
              disabled={savingRaw}
              onClick={closeRawEditor}
              className="hig-bezel rounded-lg px-3.5 py-1.5 text-[12px] font-medium"
            >
              {tr("取消")}
            </button>
            <button
              type="button"
              disabled={savingRaw}
              onClick={async () => {
                if (!editRawTarget || savingRaw) return;
                setSavingRaw(true);
                setRawError("");
                try {
                  await api.saveProfileRaw(editRawTarget.id, rawContent, editRawTarget.version);
                } catch (e) {
                  setRawError(formatError(e));
                  return;
                } finally {
                  setSavingRaw(false);
                }
                closeRawEditor();
                try {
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
        {rawError && <p role="alert" className="mb-2 text-[12px] text-[var(--ds-red)]">{rawError}</p>}
        <textarea
          rows={18}
          readOnly={savingRaw}
          value={rawContent}
          onChange={(e) => setRawContent(e.target.value)}
          className="hig-input mono w-full rounded-xl p-3.5 text-[11.5px] leading-relaxed"
        />
      </AppleSheet>
    </div>
  );
});
