import React, { useEffect, useState } from "react";
import { Layers, Plus, Pencil, Trash2, FolderInput, Eye, Copy } from "lucide-react";
import type { CompilationOutput, OverrideLayer, ProfileMeta, RuleSetStatus } from "../types";
import { api, formatError } from "../api";

interface Props {
  profiles: ProfileMeta[];
  activeProfileId: string | null;
  inspectTargetId: string | null;
  overrides: OverrideLayer[];
  onRefreshData: () => Promise<void>;
  onNotify: (msg: string) => void;
}

export const OverridesPage: React.FC<Props> = ({
  profiles,
  activeProfileId,
  inspectTargetId,
  overrides,
  onRefreshData,
  onNotify,
}) => {
  const [selectedPid, setSelectedPid] = useState(
    inspectTargetId ?? activeProfileId ?? profiles[0]?.id ?? "",
  );
  const [editingOvId, setEditingOvId] = useState<string | null>(null);
  const [ovName, setOvName] = useState("自定义规则前置");
  const [ovScope, setOvScope] = useState<"global" | "profile">("global");
  const [ovKind, setOvKind] = useState<"yaml_patch" | "json_patch" | "js_script">("yaml_patch");
  const [ovContent, setOvContent] = useState(
    "route:\n  +rules:\n    - domain_suffix: [\"openai.com\"]\n      outbound: Proxy",
  );

  const [preview, setPreview] = useState<CompilationOutput | null>(null);
  const [ruleSets, setRuleSets] = useState<RuleSetStatus[]>([]);
  const [previewTab, setPreviewTab] = useState<"json" | "diff" | "provenance" | "ruleset">("json");
  const [cpDir, setCpDir] = useState("");

  const effectivePid = selectedPid || activeProfileId || profiles[0]?.id || "";

  const runPreview = async (pid: string) => {
    if (!pid) return;
    try {
      const [out, rs] = await Promise.all([api.previewCompile(pid), api.inspectRuleSets(pid)]);
      setPreview(out);
      setRuleSets(rs);
    } catch (e) {
      onNotify(formatError(e));
    }
  };

  useEffect(() => {
    if (inspectTargetId) {
      setSelectedPid(inspectTargetId);
      runPreview(inspectTargetId);
    } else if (effectivePid && !preview) {
      runPreview(effectivePid);
    }
  }, [inspectTargetId, profiles.length]);

  const handleSaveOverride = async () => {
    try {
      await api.saveOverride({
        id: editingOvId ?? `ov-${Date.now()}`,
        name: ovName,
        scope: ovScope,
        profile_id: ovScope === "profile" ? effectivePid || null : null,
        kind: ovKind,
        enabled: true,
        order: editingOvId
          ? overrides.find((o) => o.id === editingOvId)?.order ?? overrides.length + 1
          : overrides.length + 1,
        content: ovContent,
        updated_at: new Date().toISOString(),
      });
      setEditingOvId(null);
      await onRefreshData();
      if (effectivePid) await runPreview(effectivePid);
      onNotify(editingOvId ? "覆写层已更新并重编译" : "覆写层已添加");
    } catch (e) {
      onNotify(formatError(e));
    }
  };

  const handleEditOverride = (ov: OverrideLayer) => {
    setEditingOvId(ov.id);
    setOvName(ov.name);
    setOvScope(ov.scope);
    setOvKind(ov.kind);
    setOvContent(ov.content);
  };

  const handleToggleOverride = async (ov: OverrideLayer) => {
    try {
      await api.saveOverride({ ...ov, enabled: !ov.enabled, updated_at: new Date().toISOString() });
      await onRefreshData();
      if (effectivePid) await runPreview(effectivePid);
    } catch (e) {
      onNotify(formatError(e));
    }
  };

  const handleImportClashParty = async () => {
    if (!cpDir.trim()) return;
    try {
      const [p, o] = await api.importClashPartyDir(cpDir.trim());
      await onRefreshData();
      onNotify(`已从 Clash Party 导入 ${p} 个配置与 ${o} 个覆写`);
    } catch (e) {
      onNotify(formatError(e));
    }
  };

  return (
    <div className="mx-auto max-w-5xl space-y-5">
      {/* Header + Profile Selector + Clash Party Migration */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-[18px] font-semibold tracking-tight">覆写与配置编译</h1>
          <p className="text-xs text-[var(--ds-text-secondary)]">
            支持 Clash Party +rules / rules+ / ! 强制替换 / 隔离 JS 沙箱，订阅刷新不丢失本地修改
          </p>
        </div>

        <div className="flex items-center gap-2">
          <div className="flex items-center gap-1.5 rounded-lg border hig-hairline bg-[var(--ds-surface-elevated)] px-2.5 py-1">
            <FolderInput className="h-3.5 w-3.5 text-[var(--ds-text-secondary)]" />
            <input
              value={cpDir}
              onChange={(e) => setCpDir(e.target.value)}
              placeholder="Clash Party 数据目录"
              className="w-36 bg-transparent text-xs focus:outline-none"
            />
            <button
              onClick={handleImportClashParty}
              className="text-xs font-medium text-[var(--ds-accent)] hover:underline"
            >
              迁移
            </button>
          </div>

          <select
            value={effectivePid}
            onChange={(e) => {
              setSelectedPid(e.target.value);
              runPreview(e.target.value);
            }}
            className="rounded-lg border hig-hairline bg-[var(--ds-surface-elevated)] px-2.5 py-1.5 text-xs"
          >
            {profiles.map((p) => (
              <option key={p.id} value={p.id}>
                预览目标：{p.name}
              </option>
            ))}
          </select>

          <button
            onClick={() => runPreview(effectivePid)}
            className="flex items-center gap-1.5 rounded-lg border hig-hairline bg-[var(--ds-surface-elevated)] px-3 py-1.5 text-xs font-medium"
          >
            <Eye className="h-3.5 w-3.5 text-[var(--ds-accent)]" />
            编译预览
          </button>
        </div>
      </div>

      {/* 2-Column Spacious Override Workbench */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Left: Override Layers + Editor (5 cols) */}
        <div className="space-y-4 lg:col-span-5">
          <div className="rounded-2xl border hig-hairline bg-[var(--ds-surface-elevated)]/65 p-4 space-y-3">
            <div className="flex items-center justify-between">
              <span className="flex items-center gap-2 text-[13px] font-medium">
                <Layers className="h-4 w-4 text-[var(--ds-accent)]" />
                覆写规则编辑
              </span>
              {editingOvId && (
                <button
                  onClick={() => setEditingOvId(null)}
                  className="text-xs text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
                >
                  取消编辑
                </button>
              )}
            </div>

            <div className="flex gap-2">
              <input
                value={ovName}
                onChange={(e) => setOvName(e.target.value)}
                className="min-w-0 flex-1 rounded-lg border hig-hairline bg-[var(--ds-surface)] px-2.5 py-1.5 text-xs"
              />
              <select
                value={ovScope}
                onChange={(e) => setOvScope(e.target.value as "global" | "profile")}
                className="rounded-lg border hig-hairline bg-[var(--ds-surface)] px-2 py-1.5 text-xs"
              >
                <option value="global">全局</option>
                <option value="profile">当前订阅</option>
              </select>
              <select
                value={ovKind}
                onChange={(e) =>
                  setOvKind(e.target.value as "yaml_patch" | "json_patch" | "js_script")
                }
                className="rounded-lg border hig-hairline bg-[var(--ds-surface)] px-2 py-1.5 text-xs"
              >
                <option value="yaml_patch">YAML</option>
                <option value="json_patch">JSON</option>
                <option value="js_script">JS 沙箱</option>
              </select>
            </div>

            <textarea
              rows={7}
              value={ovContent}
              onChange={(e) => setOvContent(e.target.value)}
              className="mono w-full rounded-xl border hig-hairline bg-[var(--ds-surface)] p-3 text-xs"
            />

            <button
              onClick={handleSaveOverride}
              className="flex w-full items-center justify-center gap-1.5 rounded-xl bg-[var(--ds-accent)] py-2 text-xs font-medium text-[var(--ds-on-accent)]"
            >
              <Plus className="h-3.5 w-3.5" />
              {editingOvId ? "更新覆写层并预览" : "添加覆写层"}
            </button>
          </div>

          <div className="rounded-2xl border hig-hairline bg-[var(--ds-surface-elevated)]/65 p-4 space-y-2">
            <div className="text-xs font-medium text-[var(--ds-text-secondary)]">
              已配置覆写层 ({overrides.length})
            </div>
            {overrides.map((ov) => (
              <div
                key={ov.id}
                className={`flex items-center justify-between rounded-xl border px-3 py-2 text-xs ${
                  editingOvId === ov.id
                    ? "border-[var(--ds-accent)] bg-[var(--ds-accent)]/10"
                    : "hig-hairline bg-[var(--ds-surface)]/80"
                }`}
              >
                <div className="min-w-0 truncate">
                  <span className="font-medium">{ov.name}</span>
                  <span className="ml-2 rounded bg-black/6 px-1.5 py-0.5 text-[10px] text-[var(--ds-text-secondary)] dark:bg-white/10">
                    {ov.scope} · {ov.kind}
                  </span>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  <button
                    onClick={() => handleEditOverride(ov)}
                    className="text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
                    title="编辑"
                  >
                    <Pencil className="h-3.5 w-3.5" />
                  </button>
                  <button
                    onClick={() => handleToggleOverride(ov)}
                    className={`rounded px-2 py-0.5 text-[11px] ${
                      ov.enabled
                        ? "bg-[var(--ds-green)]/15 text-[var(--ds-green)]"
                        : "bg-black/6 text-[var(--ds-text-secondary)] dark:bg-white/10"
                    }`}
                  >
                    {ov.enabled ? "启用" : "停用"}
                  </button>
                  <button
                    onClick={async () => {
                      await api.deleteOverride(ov.id);
                      await onRefreshData();
                      if (effectivePid) await runPreview(effectivePid);
                    }}
                    className="text-[var(--ds-text-secondary)] hover:text-[var(--ds-red)]"
                    title="删除"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            ))}
            {overrides.length === 0 && (
              <div className="py-4 text-center text-xs text-[var(--ds-text-secondary)]">
                暂无覆写层，可在上方添加
              </div>
            )}
          </div>
        </div>

        {/* Right: Compiler Preview & Provenance (7 cols) */}
        <div className="rounded-2xl border hig-hairline bg-[var(--ds-surface-elevated)]/65 p-4 lg:col-span-7 flex flex-col">
          {preview ? (
            <div className="flex flex-1 flex-col space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex gap-1 rounded-lg bg-black/6 p-0.5 text-xs dark:bg-white/8">
                  {(
                    [
                      ["json", "sing-box JSON"],
                      ["diff", `Diff (${preview.diff_from_previous.length})`],
                      ["provenance", `规则溯源 (${preview.provenance.length})`],
                      ["ruleset", `.srs (${ruleSets.length})`],
                    ] as const
                  ).map(([tab, label]) => (
                    <button
                      key={tab}
                      onClick={() => setPreviewTab(tab)}
                      className={`rounded-md px-2.5 py-1 font-medium transition ${
                        previewTab === tab
                          ? "bg-[var(--ds-surface)] text-[var(--ds-text-primary)] shadow-xs"
                          : "text-[var(--ds-text-secondary)]"
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                <button
                  onClick={() => {
                    navigator.clipboard.writeText(preview.compiled_pretty);
                    onNotify("已复制编译后的 sing-box JSON");
                  }}
                  className="flex items-center gap-1 rounded-md border hig-hairline px-2 py-1 text-[11px] text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
                >
                  <Copy className="h-3 w-3" />
                  复制 JSON
                </button>
              </div>

              {preview.warnings.length > 0 && (
                <div className="rounded-lg bg-[var(--ds-amber)]/10 p-2.5 text-xs">
                  {preview.warnings.map((w, i) => (
                    <div key={i}>• {w}</div>
                  ))}
                </div>
              )}

              {previewTab === "json" && (
                <pre className="mono max-h-[30rem] flex-1 overflow-auto rounded-xl bg-[var(--ds-surface)] p-3 text-[11px]">
                  {preview.compiled_pretty}
                </pre>
              )}

              {previewTab === "diff" && (
                <div className="max-h-[30rem] space-y-1 overflow-auto text-xs">
                  {preview.diff_from_previous.map((d, i) => (
                    <div key={i} className="mono rounded-lg bg-[var(--ds-surface)] px-3 py-1.5">
                      <span className="mr-2 font-semibold text-[var(--ds-amber)]">[{d.kind}]</span>
                      {d.path}: {d.before ?? "-"} → {d.after ?? "-"}
                    </div>
                  ))}
                  {preview.diff_from_previous.length === 0 && (
                    <div className="py-8 text-center text-[var(--ds-text-secondary)]">
                      与上一可用版一致
                    </div>
                  )}
                </div>
              )}

              {previewTab === "provenance" && (
                <div className="max-h-[30rem] space-y-1 overflow-auto text-xs">
                  {preview.provenance.map((r) => (
                    <div
                      key={r.index}
                      className="flex items-center justify-between rounded-lg bg-[var(--ds-surface)] px-3 py-1.5"
                    >
                      <span className="mono truncate">
                        #{r.index} {r.summary}
                      </span>
                      <span className="ml-3 shrink-0 rounded bg-black/6 px-2 py-0.5 text-[11px] text-[var(--ds-accent)] dark:bg-white/10">
                        {r.origin.origin}
                        {"name" in r.origin ? `: ${r.origin.name}` : ""}
                      </span>
                    </div>
                  ))}
                </div>
              )}

              {previewTab === "ruleset" && (
                <div className="max-h-[30rem] space-y-1.5 overflow-auto text-xs">
                  {ruleSets.map((rs) => (
                    <div
                      key={rs.tag}
                      className="flex items-center justify-between rounded-lg bg-[var(--ds-surface)] px-3 py-2"
                    >
                      <div className="min-w-0">
                        <div className="font-medium">
                          {rs.tag}{" "}
                          <span className="text-[var(--ds-text-secondary)]">
                            ({rs.source_type} · {rs.format})
                          </span>
                        </div>
                        {rs.url && (
                          <div className="mono truncate text-[11px] text-[var(--ds-text-secondary)]">
                            {rs.url}
                          </div>
                        )}
                      </div>
                      <span
                        className={`ml-3 shrink-0 rounded px-2 py-0.5 ${
                          rs.potential_loop_risk
                            ? "bg-[var(--ds-amber)]/15 text-[var(--ds-amber)]"
                            : "bg-[var(--ds-green)]/15 text-[var(--ds-green)]"
                        }`}
                      >
                        {rs.potential_loop_risk
                          ? "冷启动回环风险"
                          : `detour: ${rs.download_detour ?? "default"}`}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          ) : (
            <div className="flex flex-1 items-center justify-center text-xs text-[var(--ds-text-secondary)]">
              选择或导入一个配置后，将在此实时显示编译后的 sing-box JSON 与规则溯源
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
