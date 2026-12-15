import React, { useState } from "react";
import {
  ClipboardPaste,
  MoreVertical,
  Plus,
  RefreshCw,
  Sparkles,
  X,
} from "lucide-react";
import type { ProfileMeta } from "../types";
import { api, formatBytes, formatError } from "../api";
import { ContextMenu, type ContextMenuItem } from "../components/ContextMenu";

interface Props {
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

export const SubscriptionsPage: React.FC<Props> = ({
  profiles,
  activeProfileId,
  onRefreshData,
  onStartProfile,
  onInspectProfile,
  onNotify,
}) => {
  const [urlInput, setUrlInput] = useState("");
  const [useProxy, setUseProxy] = useState(false);
  const [importing, setImporting] = useState(false);

  const [menu, setMenu] = useState<{ x: number; y: number; items: ContextMenuItem[] } | null>(null);

  // New local/text import modal
  const [createOpen, setCreateOpen] = useState(false);
  const [newName, setNewName] = useState("Local Profile");
  const [newText, setNewText] = useState("");

  // Edit info modal
  const [editInfoTarget, setEditInfoTarget] = useState<ProfileMeta | null>(null);
  const [editName, setEditName] = useState("");
  const [editUrl, setEditUrl] = useState("");

  // Edit raw source modal
  const [editRawTarget, setEditRawTarget] = useState<ProfileMeta | null>(null);
  const [rawContent, setRawContent] = useState("");

  const handlePasteUrl = async () => {
    try {
      const text = await navigator.clipboard.readText();
      if (text) setUrlInput(text.trim());
    } catch {
      onNotify("无法读取剪贴板，请直接粘贴");
    }
  };

  const handleImportUrl = async () => {
    const u = urlInput.trim();
    if (!u) return;
    setImporting(true);
    try {
      let hostLabel = "Remote Profile";
      try {
        hostLabel = new URL(u).hostname;
      } catch {
        // keep fallback label
      }
      await api.importProfileUrl(hostLabel, u, useProxy);
      setUrlInput("");
      await onRefreshData();
      onNotify("订阅导入并编译校验通过");
    } catch (e) {
      onNotify(formatError(e));
    } finally {
      setImporting(false);
    }
  };

  const handleRefreshOne = async (id: string) => {
    try {
      const out = await api.refreshSubscription(id, useProxy);
      await onRefreshData();
      onNotify(`订阅已刷新并通过校验（${out.diff_from_previous.length} 项变更）`);
    } catch (e) {
      onNotify(formatError(e));
    }
  };

  const handleRefreshAll = async () => {
    const remotes = profiles.filter((p) => p.has_remote_url);
    if (remotes.length === 0) {
      onNotify("当前没有远程订阅可刷新");
      return;
    }
    let ok = 0;
    for (const p of remotes) {
      try {
        await api.refreshSubscription(p.id, useProxy);
        ok++;
      } catch (e) {
        onNotify(`${p.name} 刷新失败：${formatError(e)}`);
      }
    }
    await onRefreshData();
    onNotify(`已刷新 ${ok}/${remotes.length} 个远程订阅`);
  };

  const handleImportText = async () => {
    if (!newText.trim()) return;
    try {
      await api.importProfileText(newName.trim() || "Local Profile", newText);
      setNewText("");
      setCreateOpen(false);
      await onRefreshData();
      onNotify("本地配置导入成功");
    } catch (e) {
      onNotify(formatError(e));
    }
  };

  const handleLoadSample = async () => {
    try {
      await api.importProfileText("Demo Clash YAML", SAMPLE_YAML);
      await onRefreshData();
      onNotify("已导入示例 Clash YAML（自动转译为 sing-box JSON）");
    } catch (e) {
      onNotify(formatError(e));
    }
  };

  const openMenuForProfile = (p: ProfileMeta, x: number, y: number) => {
    const items: ContextMenuItem[] = [
      {
        id: "activate",
        label: "启用此配置",
        onSelect: () => onStartProfile(p.id),
      },
      {
        id: "edit-info",
        label: "编辑信息",
        onSelect: () => {
          setEditInfoTarget(p);
          setEditName(p.name);
          setEditUrl("");
        },
      },
      {
        id: "edit-raw",
        label: "编辑源码",
        onSelect: async () => {
          try {
            const raw = await api.getProfileRaw(p.id);
            setEditRawTarget(p);
            setRawContent(raw);
          } catch (e) {
            onNotify(formatError(e));
          }
        },
      },
      {
        id: "inspect",
        label: "在覆写中心预览编译",
        onSelect: () => onInspectProfile(p.id),
      },
      {
        id: "delete",
        label: "删除",
        danger: true,
        separatorBefore: true,
        onSelect: async () => {
          try {
            await api.deleteProfile(p.id);
            await onRefreshData();
            onNotify(`已删除 ${p.name}`);
          } catch (e) {
            onNotify(formatError(e));
          }
        },
      },
    ];
    setMenu({ x, y, items });
  };

  return (
    <div className="mx-auto max-w-4xl space-y-5">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-[18px] font-semibold tracking-tight">订阅管理</h1>
          <p className="text-xs text-[var(--ds-text-secondary)]">
            支持 Clash YAML、sing-box JSON 与节点链接；更新前先预检再切换
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={handleLoadSample}
            className="flex items-center gap-1.5 rounded-lg border hig-hairline bg-[var(--ds-surface-elevated)] px-3 py-1.5 text-xs font-medium text-[var(--ds-accent)] hover:opacity-85"
          >
            <Sparkles className="h-3.5 w-3.5" />
            示例配置
          </button>
          <button
            onClick={handleRefreshAll}
            className="rounded-lg border hig-hairline bg-[var(--ds-surface-elevated)] p-1.5 text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
            title="刷新全部远程订阅"
          >
            <RefreshCw className="h-4 w-4" />
          </button>
          <button
            onClick={() => setCreateOpen(true)}
            className="flex items-center gap-1 rounded-lg bg-[var(--ds-accent)] px-3 py-1.5 text-xs font-medium text-[var(--ds-on-accent)]"
            title="粘贴文本新建配置"
          >
            <Plus className="h-4 w-4" />
            新建
          </button>
        </div>
      </div>

      {/* Clash Party-style Single-Row Full-Width URL Bar */}
      <div className="flex items-center gap-2 rounded-2xl border hig-hairline bg-[var(--ds-surface-elevated)]/65 p-2">
        <input
          value={urlInput}
          onChange={(e) => setUrlInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.nativeEvent.isComposing || e.keyCode === 229) return;
            if (e.key === "Enter") handleImportUrl();
          }}
          placeholder="请输入您的订阅网址 (HTTPS / Clash YAML / sing-box / URI)"
          className="min-w-0 flex-1 bg-transparent px-2.5 py-1.5 text-[13px] focus:outline-none"
        />
        <button
          onClick={handlePasteUrl}
          className="shrink-0 rounded-lg p-1.5 text-[var(--ds-text-secondary)] hover:bg-black/6 hover:text-[var(--ds-text-primary)] dark:hover:bg-white/10"
          title="从剪贴板粘贴"
        >
          <ClipboardPaste className="h-4 w-4" />
        </button>
        <label className="flex shrink-0 cursor-pointer items-center gap-1.5 rounded-lg px-2 py-1 text-xs text-[var(--ds-text-secondary)]">
          <input
            type="checkbox"
            checked={useProxy}
            onChange={(e) => setUseProxy(e.target.checked)}
          />
          代理
        </label>
        <button
          disabled={importing || !urlInput.trim()}
          onClick={handleImportUrl}
          className="shrink-0 whitespace-nowrap rounded-xl bg-[var(--ds-accent)] px-4 py-1.5 text-xs font-medium text-[var(--ds-on-accent)] transition hover:opacity-90 disabled:opacity-40"
        >
          {importing ? "拉取中..." : "导入"}
        </button>
      </div>

      {/* Spacious 2-Column Subscription Cards (Clash Party inspired + Apple HIG) */}
      <div className="grid grid-cols-1 gap-3.5 md:grid-cols-2">
        {profiles.map((p) => {
          const isActive = p.id === activeProfileId;
          const ui = p.subscription_userinfo;
          const used = ui ? ui.upload_bytes + ui.download_bytes : 0;
          const pct = ui && ui.total_bytes > 0 ? Math.min(100, (used / ui.total_bytes) * 100) : 0;
          const expireText = ui?.expire_timestamp
            ? new Date(ui.expire_timestamp * 1000).toLocaleDateString("zh-CN")
            : null;

          return (
            <div
              key={p.id}
              onClick={() => onStartProfile(p.id)}
              onContextMenu={(e) => {
                e.preventDefault();
                openMenuForProfile(p, e.clientX, e.clientY);
              }}
              className={`cursor-pointer rounded-2xl border p-4 transition ${
                isActive
                  ? "border-[var(--ds-accent)] bg-[var(--ds-accent)]/10"
                  : "hig-hairline bg-[var(--ds-surface-elevated)]/65 hover:border-[var(--ds-text-secondary)]/35"
              }`}
            >
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <div className="truncate text-[15px] font-semibold">{p.name}</div>
                  <div className="mt-1 flex items-center gap-2 text-[11px]">
                    <span className="rounded-md bg-[var(--ds-accent)]/15 px-2 py-0.5 font-medium text-[var(--ds-accent)]">
                      {p.has_remote_url ? "远程" : "本地"}
                    </span>
                    <span className="text-[var(--ds-text-secondary)]">
                      {p.source_kind === "clash_yaml"
                        ? "Clash YAML"
                        : p.source_kind === "sing_box_json"
                          ? "sing-box"
                          : "URI"}
                    </span>
                    <span className="text-[var(--ds-text-secondary)]">
                      {p.proxy_count} 节点 · {p.rule_count} 规则
                    </span>
                  </div>
                </div>

                <div
                  className="flex shrink-0 items-center gap-1"
                  onClick={(e) => e.stopPropagation()}
                >
                  {p.has_remote_url && (
                    <button
                      onClick={() => handleRefreshOne(p.id)}
                      className="rounded-lg p-1.5 text-[var(--ds-text-secondary)] hover:bg-black/6 hover:text-[var(--ds-text-primary)] dark:hover:bg-white/10"
                      title="刷新订阅"
                    >
                      <RefreshCw className="h-4 w-4" />
                    </button>
                  )}
                  <button
                    onClick={(e) => openMenuForProfile(p, e.clientX, e.clientY)}
                    className="rounded-lg p-1.5 text-[var(--ds-text-secondary)] hover:bg-black/6 hover:text-[var(--ds-text-primary)] dark:hover:bg-white/10"
                    title="更多操作"
                  >
                    <MoreVertical className="h-4 w-4" />
                  </button>
                </div>
              </div>

              {ui && (
                <div className="mt-3 space-y-1.5">
                  <div className="flex items-center justify-between text-[11px] text-[var(--ds-text-secondary)]">
                    <span className="mono">
                      {formatBytes(used)} / {formatBytes(ui.total_bytes)}
                    </span>
                    {expireText && <span>{expireText}</span>}
                  </div>
                  <div className="h-1.5 overflow-hidden rounded-full bg-black/8 dark:bg-white/10">
                    <div
                      className="h-full rounded-full bg-[var(--ds-accent)]"
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              )}
            </div>
          );
        })}
      </div>

      {profiles.length === 0 && (
        <div className="rounded-2xl border hig-hairline bg-[var(--ds-surface-elevated)]/40 py-14 text-center text-xs text-[var(--ds-text-secondary)]">
          暂无订阅配置。在上方粘贴订阅链接导入，或点击右上角「示例配置 / 新建」。
        </div>
      )}

      {menu && <ContextMenu x={menu.x} y={menu.y} items={menu.items} onClose={() => setMenu(null)} />}

      {/* Create Local Profile Sheet */}
      {createOpen && (
        <div
          onClick={() => setCreateOpen(false)}
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/45 p-4 backdrop-blur-xs"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="hig-glass w-full max-w-lg rounded-2xl border hig-hairline p-5 shadow-2xl space-y-3"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-[15px] font-semibold">新建本地配置</h3>
              <button onClick={() => setCreateOpen(false)} className="p-1 opacity-70 hover:opacity-100">
                <X className="h-4 w-4" />
              </button>
            </div>
            <input
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder="配置名称"
              className="w-full rounded-lg border hig-hairline bg-[var(--ds-surface)] px-3 py-1.5 text-xs"
            />
            <textarea
              rows={9}
              value={newText}
              onChange={(e) => setNewText(e.target.value)}
              placeholder="粘贴 Clash YAML / sing-box JSON / vless:// 链接列表..."
              className="mono w-full rounded-lg border hig-hairline bg-[var(--ds-surface)] p-3 text-xs"
            />
            <div className="flex justify-end gap-2">
              <button
                onClick={() => setCreateOpen(false)}
                className="rounded-lg border hig-hairline px-3.5 py-1.5 text-xs"
              >
                取消
              </button>
              <button
                onClick={handleImportText}
                className="rounded-lg bg-[var(--ds-accent)] px-4 py-1.5 text-xs font-medium text-[var(--ds-on-accent)]"
              >
                保存并导入
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Edit Profile Info Sheet */}
      {editInfoTarget && (
        <div
          onClick={() => setEditInfoTarget(null)}
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/45 p-4 backdrop-blur-xs"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="hig-glass w-full max-w-md rounded-2xl border hig-hairline p-5 shadow-2xl space-y-3"
          >
            <h3 className="text-[15px] font-semibold">编辑订阅信息</h3>
            <label className="block space-y-1 text-xs">
              <span className="text-[var(--ds-text-secondary)]">名称</span>
              <input
                value={editName}
                onChange={(e) => setEditName(e.target.value)}
                className="w-full rounded-lg border hig-hairline bg-[var(--ds-surface)] px-3 py-1.5"
              />
            </label>
            <label className="block space-y-1 text-xs">
              <span className="text-[var(--ds-text-secondary)]">
                更新订阅链接（留空保持原链接不变）
              </span>
              <input
                value={editUrl}
                onChange={(e) => setEditUrl(e.target.value)}
                placeholder={editInfoTarget.remote_url_display ?? "https://..."}
                className="w-full rounded-lg border hig-hairline bg-[var(--ds-surface)] px-3 py-1.5"
              />
            </label>
            <div className="flex justify-end gap-2 pt-1">
              <button
                onClick={() => setEditInfoTarget(null)}
                className="rounded-lg border hig-hairline px-3.5 py-1.5 text-xs"
              >
                取消
              </button>
              <button
                onClick={async () => {
                  try {
                    await api.updateProfileInfo(
                      editInfoTarget.id,
                      editName,
                      editUrl.trim() ? editUrl.trim() : null,
                    );
                    setEditInfoTarget(null);
                    await onRefreshData();
                    onNotify("订阅信息已更新");
                  } catch (e) {
                    onNotify(formatError(e));
                  }
                }}
                className="rounded-lg bg-[var(--ds-accent)] px-4 py-1.5 text-xs font-medium text-[var(--ds-on-accent)]"
              >
                保存
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Edit Raw Source Sheet */}
      {editRawTarget && (
        <div
          onClick={() => setEditRawTarget(null)}
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/45 p-4 backdrop-blur-xs"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="hig-glass w-full max-w-2xl rounded-2xl border hig-hairline p-5 shadow-2xl space-y-3"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-[15px] font-semibold">编辑订阅源码 · {editRawTarget.name}</h3>
              <button onClick={() => setEditRawTarget(null)} className="p-1 opacity-70 hover:opacity-100">
                <X className="h-4 w-4" />
              </button>
            </div>
            <textarea
              rows={16}
              value={rawContent}
              onChange={(e) => setRawContent(e.target.value)}
              className="mono w-full rounded-xl border hig-hairline bg-[var(--ds-surface)] p-3 text-xs"
            />
            <div className="flex justify-end gap-2">
              <button
                onClick={() => setEditRawTarget(null)}
                className="rounded-lg border hig-hairline px-3.5 py-1.5 text-xs"
              >
                取消
              </button>
              <button
                onClick={async () => {
                  try {
                    await api.saveProfileRaw(editRawTarget.id, rawContent);
                    setEditRawTarget(null);
                    await onRefreshData();
                    onNotify("源码已保存并重新编译校验通过");
                  } catch (e) {
                    onNotify(formatError(e));
                  }
                }}
                className="rounded-lg bg-[var(--ds-accent)] px-4 py-1.5 text-xs font-medium text-[var(--ds-on-accent)]"
              >
                校验并保存
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
