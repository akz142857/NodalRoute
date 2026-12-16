import { isWindows } from "../platform";
import { tr, useLanguage } from "../interface";
import { RuleList } from "../components/RuleList";
import { ManagedRules } from "../components/ManagedRules";
import { ConfirmSheet } from "../components/ConfirmSheet";
import React, { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  Ban,
  Check,
  ClipboardPaste,
  Code2,
  Copy,
  Download,
  Eye,
  FolderInput,
  Globe,
  Layers,
  Link2,
  Pencil,
  Plus,
  RefreshCw,
  Shield,
  SlidersHorizontal,
  Sparkles,
  Trash2,
  Upload,
  Zap,
} from "lucide-react";
import type { CompilationOutput, OverrideLayer, ProfileMeta, RuleSetStatus } from "../types";
import { api, formatError, hasAiLabel, type RuleSetSyncReport } from "../api";
import { copyTextToClipboard } from "../utils/clipboard";
import { AppleSheet } from "../components/AppleSheet";

function ruleSetLabel(rs: RuleSetStatus) {
  if (rs.source_type === "local") return tr("本地文件");
  if (rs.source_type !== "remote") return tr("内嵌规则");
  const interval = rs.update_interval;
  if (!interval || interval === "0s") return tr("远程 · 默认每 24 小时检查");
  const seconds = /^(\d+)s$/.test(interval) ? Number.parseInt(interval, 10) : 0;
  const period = seconds && seconds % 3600 === 0 ? tr("{0} 小时", seconds / 3600) :
    seconds && seconds % 60 === 0 ? tr("{0} 分钟", seconds / 60) : interval;
  return tr("远程 · 每 {0}检查", period);
}

function ruleSetHost(url: string) {
  // Paths, user info and query strings can contain subscription secrets.
  try { return new URL(url).hostname; } catch { return tr("自定义来源"); }
}

interface Props {
  visible: boolean;
  profiles: ProfileMeta[];
  activeProfileId: string | null;
  inspectTarget: { id: string } | null;
  overrides: OverrideLayer[];
  onRefreshData: () => Promise<void>;
  onNotify: (msg: string) => void;
}

type MatchField = "domain_suffix" | "domain" | "domain_keyword" | "ip_cidr" | "process_name";
type RouteActionKind = "proxy" | "direct" | "reject";
type RulePosition = "prepend" | "append";

interface VisualRuleDraft {
  matchField: MatchField;
  valuesText: string;
  action: RouteActionKind;
  proxyGroup: string;
  position: RulePosition;
}

const MATCH_FIELD_OPTIONS: ReadonlyArray<{
  value: MatchField;
  label: string;
  placeholder: string;
  hint: string;
}> = [
  {
    value: "domain_suffix",
    get label() { return tr("域名后缀（推荐）"); },
    get placeholder() { return tr("例如：perplexity.ai, github.com（可直接粘贴完整网址，自动提取域名）"); },
    get hint() { return tr("匹配该域名及其全部子域名"); },
  },
  {
    value: "domain",
    get label() { return tr("精确域名"); },
    get placeholder() { return tr("例如：api.example.com, console.anthropic.com"); },
    get hint() { return tr("仅匹配完全一致的主机名"); },
  },
  {
    value: "domain_keyword",
    get label() { return tr("域名关键词"); },
    get placeholder() { return tr("例如：openai, googleapis"); },
    get hint() { return tr("域名中包含任意关键词即命中"); },
  },
  {
    value: "ip_cidr",
    get label() { return tr("IP / 网段"); },
    get placeholder() { return tr("例如：10.0.0.0/8, 192.168.10.0/24"); },
    get hint() { return tr("按目标 IP 或 CIDR 网段匹配"); },
  },
  {
    value: "process_name",
    get label() { return tr("本机应用进程"); },
    get placeholder() { return tr("例如：Cursor, Antigravity, Slack"); },
    get hint() { return tr(isWindows ? "按发起请求的进程名称匹配" : "按发起请求的进程名称匹配（建议开启 TUN）"); },
  },
];

function extractAvailableProxyGroups(compiledJson: unknown): string[] {
  if (!compiledJson || typeof compiledJson !== "object") return [];
  const outbounds = (compiledJson as { outbounds?: unknown }).outbounds;
  if (!Array.isArray(outbounds)) return [];

  const groups: string[] = [];
  for (const item of outbounds) {
    if (!item || typeof item !== "object") continue;
    const tag = (item as { tag?: unknown }).tag;
    const type = (item as { type?: unknown }).type;
    if (typeof tag !== "string" || typeof type !== "string") continue;
    if (type === "selector" || type === "urltest") {
      groups.push(tag);
    }
  }

  groups.sort((a, b) => {
    const rank = (name: string) => {
      const low = name.toLowerCase();
      if (hasAiLabel(name)) return 0;
      if (low.includes("manual") || low.includes("proxy") || low.includes("节点")) return 1;
      if (low === "global") return 2;
      return 3;
    };
    return rank(a) - rank(b);
  });

  return groups;
}

function sanitizeVisualValues(matchField: MatchField, rawText: string): string[] {
  const tokens = rawText
    .split(/[\n,，;；]+/)
    .map((s) => s.trim())
    .filter(Boolean);

  const out: string[] = [];
  const seen = new Set<string>();

  for (let tok of tokens) {
    if (matchField === "domain_suffix" || matchField === "domain") {
      // Allow pasting full URLs like https://console.anthropic.com/settings?tab=1
      if (/^https?:\/\//i.test(tok)) {
        try {
          tok = new URL(tok).hostname;
        } catch {
          tok = tok.replace(/^https?:\/\//i, "");
        }
      }
      tok = tok.split("/")[0].split("?")[0].split("#")[0];
      tok = tok.replace(/:\d+$/, "");
      tok = tok.replace(/^\*\./, "").replace(/^\.+/, "").toLowerCase().trim();
    } else if (matchField === "domain_keyword") {
      tok = tok.toLowerCase();
    }
    if (tok && !seen.has(tok)) {
      seen.add(tok);
      out.push(tok);
    }
  }
  return out;
}

function compileVisualRuleToYaml(draft: VisualRuleDraft, values: string[]): string {
  const key = draft.position === "append" ? "rules+" : "+rules";
  const serializedValues = JSON.stringify(values);
  if (draft.action === "reject") {
    return `route:\n  ${key}:\n    - ${draft.matchField}: ${serializedValues}\n      action: reject`;
  }
  const outbound = draft.action === "direct" ? "direct" : draft.proxyGroup;
  return `route:\n  ${key}:\n    - ${draft.matchField}: ${serializedValues}\n      outbound: ${JSON.stringify(outbound)}`;
}

function tryParseYamlToVisualRule(content: string): VisualRuleDraft | null {
  const trimmed = content.trim();
  const posMatch = trimmed.match(/^route:\s*\n\s*(\+rules|rules\+):\s*\n([\s\S]+)$/);
  if (!posMatch) return null;
  const position: RulePosition = posMatch[1] === "rules+" ? "append" : "prepend";
  const body = posMatch[2];

  // Only treat as simple visual rule when there is a single list entry
  const entryCount = (body.match(/^\s*-\s+/gm) ?? []).length;
  if (entryCount !== 1) return null;

  const fieldMatch = body.match(
    /-\s*(domain_suffix|domain|domain_keyword|ip_cidr|process_name):\s*(\[[^\]]+\])/,
  );
  if (!fieldMatch) return null;

  let parsedVals: unknown;
  try {
    parsedVals = JSON.parse(fieldMatch[2]);
  } catch {
    return null;
  }
  if (!Array.isArray(parsedVals) || !parsedVals.every((v) => typeof v === "string")) {
    return null;
  }

  const isReject = /\baction:\s*["']?reject["']?/.test(body);
  const outMatch = body.match(/\boutbound:\s*(?:"([^"]+)"|'([^']+)'|([^\s#]+))/);
  if (!isReject && !outMatch) return null;

  const outbound = outMatch ? (outMatch[1] ?? outMatch[2] ?? outMatch[3] ?? "") : "";
  const action: RouteActionKind = isReject
    ? "reject"
    : outbound.toLowerCase() === "direct"
      ? "direct"
      : "proxy";

  const draft: VisualRuleDraft = {
    matchField: fieldMatch[1] as MatchField,
    valuesText: (parsedVals as string[]).join(", "),
    action,
    proxyGroup: action === "proxy" ? outbound : "",
    position,
  };
  // A lossy edit would drop unrecognised conditions or comments. Only edit
  // canonical, round-trippable documents visually.
  const values = sanitizeVisualValues(draft.matchField, draft.valuesText);
  return compileVisualRuleToYaml(draft, values) === trimmed ? draft : null;
}

function isShadowrocketRules(content: string): boolean {
  const clean = content.replace(/^\uFEFF/, "");
  const trimmed = clean.trim();
  if (!trimmed || trimmed.startsWith("{")) return false;
  return /^(?:\[(?:General|Proxy|Proxy[\s_-]Group|Rules?|Hosts?)\]|(?:DOMAIN(?:-SUFFIX|-KEYWORD|-REGEX|-WILDCARD|-SET)?|HOST(?:-SUFFIX|-KEYWORD|-WILDCARD)?|RULE-SET|IP-CIDR6?|DEST-IP-CIDR|SRC-IP(?:-CIDR)?|GEOIP|GEOSITE|DST-PORT|DEST-PORT|SRC-PORT|PROCESS-NAME|PROCESS-PATH|NETWORK|PROTOCOL|USER-AGENT|URL-REGEX|AND|OR|NOT|FINAL|MATCH),)/im.test(
    clean,
  );
}

function summarizeLayer(ov: OverrideLayer): {
  label: string;
  toneClass: string;
} {
  if (ov.kind === "yaml_patch" && isShadowrocketRules(ov.content)) {
    return {
      label: "Shadowrocket",
      toneClass: "bg-[var(--ds-amber)]/14 text-[var(--ds-amber)]",
    };
  }
  if (ov.kind === "js_script") {
    return {
      label: tr("JS 沙箱脚本"),
      toneClass: "bg-[var(--ds-indigo)]/14 text-[var(--ds-indigo)]",
    };
  }
  if (ov.kind === "json_patch") {
    return {
      label: tr("JSON 补丁"),
      toneClass: "bg-black/6 text-[var(--ds-text-secondary)] dark:bg-white/10",
    };
  }
  const parsed = tryParseYamlToVisualRule(ov.content);
  if (parsed) {
    if (parsed.action === "reject") {
      return {
        label: tr("拦截屏蔽"),
        toneClass: "bg-[var(--ds-red)]/14 text-[var(--ds-red)]",
      };
    }
    if (parsed.action === "direct") {
      return {
        label: tr("强制直连"),
        toneClass: "bg-[var(--ds-green)]/14 text-[var(--ds-green)]",
      };
    }
    return {
      label: tr("走 {0}", parsed.proxyGroup || "代理"),
      toneClass: "bg-[var(--ds-accent)]/14 text-[var(--ds-accent)]",
    };
  }
  return {
    label: tr("YAML 规则"),
    toneClass: "bg-black/6 text-[var(--ds-text-secondary)] dark:bg-white/10",
  };
}

export const OverridesPage: React.FC<Props> = React.memo(({
  visible,
  profiles,
  activeProfileId,
  inspectTarget,
  overrides,
  onRefreshData,
  onNotify,
}) => {
  const language = useLanguage();
  const [selectedPid, setSelectedPid] = useState(
    inspectTarget?.id ?? activeProfileId ?? profiles[0]?.id ?? "",
  );
  const [builderMode, setBuilderMode] = useState<"visual" | "code">("visual");
  const [editingOvId, setEditingOvId] = useState<string | null>(null);

  // Zero-code Visual Rule Builder state
  const [visualName, setVisualName] = useState("");
  const [visualField, setVisualField] = useState<MatchField>("domain_suffix");
  const [visualValues, setVisualValues] = useState("");
  const [visualAction, setVisualAction] = useState<RouteActionKind>("proxy");
  const [visualProxyGroup, setVisualProxyGroup] = useState<string>();
  const [visualPosition, setVisualPosition] = useState<RulePosition>("prepend");
  const [visualScope, setVisualScope] = useState<"global" | "profile">("global");

  // Advanced Code / Script Editor state
  const [ovName, setOvName] = useState(tr("自定义高级规则"));
  const [ovScope, setOvScope] = useState<"global" | "profile">("global");
  const [ovKind, setOvKind] = useState<"yaml_patch" | "json_patch" | "js_script">("yaml_patch");
  const [ovContent, setOvContent] = useState(
    "route:\n  +rules:\n    - domain_suffix: [\"openai.com\"]\n      outbound: Proxy",
  );
  const ovFileInputRef = React.useRef<HTMLInputElement>(null);
  const [syncingOvId, setSyncingOvId] = useState<string | null>(null);
  const [syncingProfileRules, setSyncingProfileRules] = useState(false);
  const [syncUseProxy, setSyncUseProxy] = useState(false);

  const [preview, setPreview] = useState<CompilationOutput | null>(null);
  const [ruleSets, setRuleSets] = useState<RuleSetStatus[]>([]);
  const [previewTab, setPreviewTab] = useState<"json" | "diff" | "provenance" | "ruleset">("provenance");

  // Secondary Sheets (keeps main workspace clutter-free)
  const [remoteOpen, setRemoteOpen] = useState(false);
  const [remoteUrl, setRemoteUrl] = useState("");
  const [remoteUseProxy, setRemoteUseProxy] = useState(false);
  const [importingUrl, setImportingUrl] = useState(false);

  const [migrateOpen, setMigrateOpen] = useState(false);
  const [cpDir, setCpDir] = useState("");

  const [refreshingId, setRefreshingId] = useState<string | null>(null);
  const [copiedJson, setCopiedJson] = useState(false);

  const [confirmation, setConfirmation] = useState<{layer: OverrideLayer; action: "delete" | "enable"} | null>(null);
  const effectivePid = profiles.some(p => p.id === selectedPid) ? selectedPid
    : profiles.find(p => p.id === activeProfileId)?.id ?? profiles[0]?.id ?? "";
  const previewRequest = React.useRef(0);
  const currentPid = React.useRef(effectivePid);
  currentPid.current = effectivePid;

  const hasShadowrocketLayers = overrides.some(
    (ov) => ov.kind === "yaml_patch" && isShadowrocketRules(ov.content),
  );
  const hasUnsyncedRuleSetWarning =
    preview?.warnings.some((w) => /^Skipped (?:RULE-SET|DOMAIN-SET) 'https?:\/\//.test(w)) ?? false;
  const hasSyncedShadowrocketRuleSets = ruleSets.some(
    (rs) => rs.source_type === "local" && rs.tag.startsWith("sr-"),
  );
  const showWarningSyncControl = hasShadowrocketLayers || hasUnsyncedRuleSetWarning;

  const availableGroups = useMemo(
    () => extractAvailableProxyGroups(preview?.compiled_json),
    [preview?.compiled_json],
  );

  const effectiveProxyGroup = visualProxyGroup ?? availableGroups[0] ?? "";
  const missingGroup = visualAction === "proxy" && !availableGroups.includes(effectiveProxyGroup);
  const aiPreferredGroup =
    availableGroups.find(hasAiLabel) ?? availableGroups[0] ?? "";
  const mainProxyGroup =
    availableGroups.find((g) => {
      const low = g.toLowerCase();
      return !hasAiLabel(g) && (low.includes("manual") || low.includes("proxy") || low.includes("节点"));
    }) ??
    availableGroups.find(group => !hasAiLabel(group)) ??
    "";

  const sanitizedValues = useMemo(
    () => sanitizeVisualValues(visualField, visualValues),
    [visualField, visualValues],
  );

  const autoRuleName = useMemo(() => {
    const sample = sanitizedValues[0] ?? tr("自定义目标");
    const suffix = sanitizedValues.length > 1 ? tr(" 等 {0} 项", sanitizedValues.length) : "";
    if (visualAction === "direct") return tr("直连：{0}{1}", sample, suffix);
    if (visualAction === "reject") return tr("拦截：{0}{1}", sample, suffix);
    return tr("走 {0}：{1}{2}", effectiveProxyGroup, sample, suffix);
  }, [language, sanitizedValues, visualAction, effectiveProxyGroup]);

  const runPreview = async (pid: string) => {
    if (!pid || pid !== currentPid.current) return;
    const request = ++previewRequest.current;
    try {
      const out = await api.previewCompile(pid);
      if (request !== previewRequest.current || pid !== currentPid.current) return;
      setPreview(out);
      // The rule-set lookup reuses the compile cache after the first call.
      const rs = await api.inspectRuleSets(pid);
      if (request === previewRequest.current && pid === currentPid.current) setRuleSets(rs);
    } catch (e) {
      if (request === previewRequest.current && pid === currentPid.current) {
        setRuleSets([]);
        onNotify(formatError(e));
      }
    }
  };

  useEffect(() => {
    if (inspectTarget) setSelectedPid(inspectTarget.id);
  }, [inspectTarget]);

  useEffect(() => {
    if (!visible) return;
    // Keep previous preview visible during background re-compile to avoid blank layout flash.
    void runPreview(effectivePid);
    return () => { previewRequest.current++; };
  }, [visible, effectivePid, profiles, overrides]);

  const targetProfile = (scope: "profile" | "global", existing?: OverrideLayer) => {
    if (scope === "global") return null;
    const id = existing?.scope === "profile" && existing.profile_id ? existing.profile_id : effectivePid;
    if (!id || !profiles.some(p => p.id === id)) throw new Error(tr("请先选择有效的订阅"));
    return id;
  };

  const resetVisualForm = () => {
    setEditingOvId(null);
    setVisualName("");
    setVisualValues("");
    setVisualProxyGroup(undefined);
  };

  const handleSaveVisualRule = async () => {
    if (missingGroup) return;
    if (sanitizedValues.length === 0) {
      onNotify(tr("请先输入至少一个域名、IP 或应用进程名"));
      return;
    }
    const content = compileVisualRuleToYaml(
      {
        matchField: visualField,
        valuesText: visualValues,
        action: visualAction,
        proxyGroup: effectiveProxyGroup,
        position: visualPosition,
      },
      sanitizedValues,
    );
    const finalName = visualName.trim() || autoRuleName;
    try {
      const existing = editingOvId ? overrides.find((o) => o.id === editingOvId) : undefined;
      await api.saveOverride({
        id: editingOvId ?? `ov-${Date.now()}`,
        name: finalName,
        scope: visualScope,
        profile_id: targetProfile(visualScope, existing),
        kind: "yaml_patch",
        enabled: existing?.enabled ?? true,
        order: existing?.order ?? overrides.length + 1,
        content,
        remote_url: existing?.remote_url ?? null,
        updated_at: new Date().toISOString(),
      });
      resetVisualForm();
      await onRefreshData();
      onNotify(
        editingOvId
          ? tr("规则「{0}」已保存，请检查编译预览", finalName)
          : tr("规则「{0}」已保存", finalName),
      );
    } catch (e) {
      onNotify(formatError(e));
    }
  };

  const handleSaveCodeOverride = async () => {
    try {
      const existing = editingOvId ? overrides.find((o) => o.id === editingOvId) : undefined;
      await api.saveOverride({
        id: editingOvId ?? `ov-${Date.now()}`,
        name: ovName.trim() || tr("高级覆写层"),
        scope: ovScope,
        profile_id: targetProfile(ovScope, existing),
        kind: ovKind,
        enabled: existing?.enabled ?? true,
        order: existing?.order ?? overrides.length + 1,
        content: ovContent,
        remote_url: existing?.remote_url ?? null,
        updated_at: new Date().toISOString(),
      });
      setEditingOvId(null);
      await onRefreshData();
      onNotify(editingOvId ? tr("覆写脚本已保存") : tr("高级覆写层已添加"));
    } catch (e) {
      onNotify(formatError(e));
    }
  };

  const applyQuickScenario = (scenario: "corp_direct" | "ai_route" | "block_ads" | "dev_boost") => {
    setBuilderMode("visual");
    setEditingOvId(null);
    setVisualPosition("prepend");
    setVisualScope(scenario === "dev_boost" || scenario === "ai_route" ? "profile" : "global");
    if (scenario === "corp_direct") {
      setVisualName(tr("公司内网与私有网段直连"));
      setVisualField("ip_cidr");
      setVisualValues("10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16");
      setVisualAction("direct");
    } else if (scenario === "ai_route") {
      setVisualName(tr("常用 AI 工具走 {0}", aiPreferredGroup));
      setVisualField("domain_suffix");
      setVisualValues("perplexity.ai, cursor.sh, poe.com, x.ai");
      setVisualAction("proxy");
      setVisualProxyGroup(aiPreferredGroup);
    } else if (scenario === "block_ads") {
      setVisualName(tr("屏蔽常见广告与追踪域名"));
      setVisualField("domain_suffix");
      setVisualValues("doubleclick.net, adservice.google.com, pagead2.googlesyndication.com");
      setVisualAction("reject");
    } else {
      setVisualName(tr("开发依赖"));
      setVisualField("domain_suffix");
      setVisualValues("github.com, githubusercontent.com, npmjs.org, pypi.org, pythonhosted.org, crates.io, rustup.rs, proxy.golang.org");
      setVisualAction("proxy");
      setVisualProxyGroup(mainProxyGroup);
    }
  };

  const handleImportRemoteOverride = async () => {
    const trimmed = remoteUrl.trim();
    if (!trimmed || importingUrl) return;
    setImportingUrl(true);
    try {
      const layer = await api.importOverrideUrl(
        "",
        trimmed,
        ovScope,
        targetProfile(ovScope),
        remoteUseProxy,
      );
      setRemoteUrl("");
      setRemoteOpen(false);
      await onRefreshData();
      onNotify(layer.enabled ? tr("已导入远程覆写「{0}」", layer.name) : tr("JS 脚本已停用，请检查源码后手动启用"));
    } catch (e) {
      onNotify(formatError(e));
    } finally {
      setImportingUrl(false);
    }
  };

  const handleRefreshRemoteOverride = async (ov: OverrideLayer) => {
    setRefreshingId(ov.id);
    try {
      const layer = await api.refreshOverride(ov.id, remoteUseProxy);
      await onRefreshData();
      onNotify(layer.kind === "js_script" && !layer.enabled ? tr("JS 脚本已更新并停用，请检查源码后重新启用") : tr("远程覆写「{0}」已刷新", ov.name));
    } catch (e) {
      onNotify(formatError(e));
    } finally {
      setRefreshingId(null);
    }
  };

  const formatSyncReport = (report: RuleSetSyncReport, forLayer: boolean) => {
    if (report.total === 0) {
      return forLayer
        ? tr("该规则层未引用外部文本规则集")
        : tr("当前配置未引用外部文本规则集");
    }
    if (report.failed > 0) {
      const base = tr(
        "规则集同步完成：成功 {0}，缓存 {1}，失败 {2}",
        report.synced,
        report.cached,
        report.failed,
      );
      return report.failed_sources[0] ? `${base} · ${report.failed_sources[0]}` : base;
    }
    return tr("外部规则集同步完成：新增/更新 {0} 个，复用缓存 {1} 个", report.synced, report.cached);
  };

  const handleSyncOverrideRuleSets = async (ov: OverrideLayer) => {
    if (syncingOvId || syncingProfileRules) return;
    setSyncingOvId(ov.id);
    try {
      const report = await api.syncOverrideRuleSets(ov.id, syncUseProxy);
      await runPreview(effectivePid);
      onNotify(formatSyncReport(report, true));
    } catch (e) {
      onNotify(formatError(e));
    } finally {
      setSyncingOvId(null);
    }
  };

  const handleSyncAllProfileRuleSets = async () => {
    if (!effectivePid || syncingProfileRules || syncingOvId) return;
    setSyncingProfileRules(true);
    try {
      const report = await api.syncProfileRuleSets(effectivePid, syncUseProxy);
      await runPreview(effectivePid);
      onNotify(formatSyncReport(report, false));
    } catch (e) {
      onNotify(formatError(e));
    } finally {
      setSyncingProfileRules(false);
    }
  };

  const handleLoadOverrideFile = async (file: File) => {
    if (file.size > 16 * 1024 * 1024) {
      onNotify(tr("文件超过 16 MiB 安全限制"));
      return;
    }
    try {
      const text = await file.text();
      setOvContent(text);
      const lower = file.name.toLowerCase();
      if (lower.endsWith(".json")) {
        setOvKind("json_patch");
      } else if (lower.endsWith(".js") || lower.endsWith(".mjs")) {
        setOvKind("js_script");
      } else {
        setOvKind("yaml_patch");
      }
      const stem = file.name.replace(/\.[^.]+$/, "").trim();
      if (stem && (!ovName.trim() || ovName === tr("自定义高级规则"))) {
        setOvName(stem);
      }
    } catch (e) {
      onNotify(formatError(e));
    }
  };

  const handleEditOverride = (ov: OverrideLayer) => {
    if (ov.scope === "profile" && ov.profile_id) setSelectedPid(ov.profile_id);
    setEditingOvId(ov.id);
    const parsed = ov.kind === "yaml_patch" ? tryParseYamlToVisualRule(ov.content) : null;
    if (parsed) {
      setBuilderMode("visual");
      setVisualName(ov.name);
      setVisualField(parsed.matchField);
      setVisualValues(parsed.valuesText);
      setVisualAction(parsed.action);
      setVisualProxyGroup(parsed.proxyGroup);
      setVisualPosition(parsed.position);
      setVisualScope(ov.scope);
    } else {
      setBuilderMode("code");
      setOvName(ov.name);
      setOvScope(ov.scope);
      setOvKind(ov.kind);
      setOvContent(ov.content);
    }
  };

  const handleToggleOverride = async (ov: OverrideLayer) => {
    if (!ov.enabled && ov.scope === "profile" && !profiles.some(p => p.id === ov.profile_id)) {
      onNotify(tr("此规则未绑定有效订阅，请编辑后再启用"));
      return;
    }
    if (!ov.enabled && ov.kind === "js_script") {
      setConfirmation({layer: ov, action: "enable"});
      return;
    }
    try {
      await api.saveOverride({ ...ov, enabled: !ov.enabled, updated_at: new Date().toISOString() });
      await onRefreshData();
    } catch (e) {
      onNotify(formatError(e));
    }
  };

  const sortedOverrides = [...overrides].sort((a, b) =>
    a.scope === b.scope ? a.order - b.order : a.scope === "global" ? -1 : 1);
  const profileNames = new Map(profiles.map(p => [p.id, p.name]));

  const handleMoveOverride = async (idx: number, delta: -1 | 1) => {
    const targetIdx = idx + delta;
    if (sortedOverrides[targetIdx]?.scope !== sortedOverrides[idx].scope) return;
    const ids = sortedOverrides.map(layer => layer.id);
    [ids[idx], ids[targetIdx]] = [ids[targetIdx], ids[idx]];
    try {
      await api.reorderOverrides(ids);
      await onRefreshData();
    } catch (e) {
      onNotify(formatError(e));
    }
  };

  const applyCodeTemplate = (tpl: "shadowrocket" | "prepend_rule" | "block_ads" | "js_main") => {
    setEditingOvId(null);
    if (tpl === "shadowrocket") {
      setOvName("Shadowrocket [Rule]");
      setOvKind("yaml_patch");
      setOvContent(
        "[Rule]\nDOMAIN-SUFFIX,openai.com,PROXY\nDOMAIN-SUFFIX,anthropic.com,PROXY\nGEOIP,CN,DIRECT\nFINAL,PROXY",
      );
    } else if (tpl === "prepend_rule") {
      setOvName(tr("公司内网直连前置"));
      setOvKind("yaml_patch");
      setOvContent(
        "route:\n  +rules:\n    - domain_suffix: [\"internal.corp\"]\n      outbound: direct",
      );
    } else if (tpl === "block_ads") {
      setOvName(tr("拒绝广告域名"));
      setOvKind("yaml_patch");
      setOvContent(
        "route:\n  +rules:\n    - domain_suffix: [\"doubleclick.net\", \"adservice.google.com\"]\n      action: reject",
      );
    } else {
      setOvName(tr("JS 沙箱自定义脚本"));
      setOvKind("js_script");
      setOvContent(
        "function main(config) {\n  config.route = config.route || {};\n  config.route.rules = config.route.rules || [];\n  config.route.rules.unshift({ domain_suffix: [\"example.com\"], outbound: \"direct\" });\n  return config;\n}",
      );
    }
  };

  const handleImportClashParty = async () => {
    if (!cpDir.trim()) return;
    try {
      const [p, o] = await api.importClashPartyDir(cpDir.trim());
      setMigrateOpen(false);
      setCpDir("");
      await onRefreshData();
      onNotify(tr("已从 Clash Party 导入 {0} 个配置与 {1} 个覆写", p, o));
    } catch (e) {
      onNotify(formatError(e));
    }
  };

  const handleCopyCompiledJson = () => {
    if (!preview) return;
    void copyTextToClipboard(
      preview.compiled_pretty,
      onNotify,
      tr("已复制编译后的 sing-box JSON"),
    ).then((ok) => {
      if (ok) {
        setCopiedJson(true);
        window.setTimeout(() => setCopiedJson(false), 1800);
      }
    });
  };

  const currentFieldMeta =
    MATCH_FIELD_OPTIONS.find((m) => m.value === visualField) ?? MATCH_FIELD_OPTIONS[0];

  return (
    <div className="hig-bento-scope space-y-6 pb-4">
      {/* Apple HIG Page Header */}
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-[20px] font-semibold tracking-tight">{tr("自定义分流与覆写")}</h1>
          <p className="mt-0.5 text-[12px] text-[var(--ds-text-secondary)]">
            {tr("不用写代码，直接指定域名或应用走代理、直连或拦截；刷新远程订阅时个人规则永不丢失")}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {profiles.length > 0 && (
            <select
              aria-label={tr("选择生效预览配置")}
              value={effectivePid}
              onChange={(e) => {
                setSelectedPid(e.target.value);
              }}
              className="hig-bezel h-7 rounded-lg px-2.5 text-[11.5px] font-medium"
            >
              {profiles.map((p) => (
                <option key={p.id} value={p.id}>
                  {tr("预览：")}{p.name}
                </option>
              ))}
            </select>
          )}

          <button
            type="button"
            onClick={() => setRemoteOpen(true)}
            className="hig-bezel inline-flex h-7 items-center gap-1.5 rounded-lg px-2.5 text-[11.5px] font-medium text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
          >
            <Link2 className="h-3.5 w-3.5 text-[var(--ds-accent)]" />
            {tr("远程脚本")}
          </button>

          <button
            type="button"
            onClick={() => setMigrateOpen(true)}
            className="hig-bezel inline-flex h-7 items-center gap-1.5 rounded-lg px-2.5 text-[11.5px] font-medium text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
          >
            <FolderInput className="h-3.5 w-3.5" />
            {tr("迁移导入")}
          </button>
        </div>
      </div>

      {/* 2-Column Apple Progressive-Disclosure Workbench */}
      <div className="grid grid-cols-1 gap-5 @min-[840px]:grid-cols-12">
        {/* Left: Zero-Code Rule Builder + Active Rules List (5 cols) */}
        <div className="space-y-5 @min-[840px]:col-span-5">
          {/* Rule Builder Card (Visual by default, Code on demand) */}
          <section aria-labelledby="sec-rule-builder">
            <div className="mb-2 flex items-center justify-between px-1">
              <h2 id="sec-rule-builder" className="hig-section-header">
                {editingOvId ? tr("正在编辑规则") : tr("添加自定义规则")}
              </h2>
              <div className="inline-flex rounded-lg bg-black/6 p-0.5 text-[11px] dark:bg-white/8">
                <button
                  type="button"
                  disabled={!!editingOvId && builderMode !== "visual"}
                  onClick={() => setBuilderMode("visual")}
                  className={`inline-flex items-center gap-1 rounded-md px-2 py-0.5 font-medium transition ${
                    builderMode === "visual"
                      ? "bg-[var(--ds-surface-elevated)] text-[var(--ds-text-primary)] shadow-2xs"
                      : "text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
                  }`}
                >
                  <SlidersHorizontal className="h-3 w-3" />
                  {tr("可视化")}
                </button>
                <button
                  type="button"
                  disabled={!!editingOvId && builderMode !== "code"}
                  onClick={() => setBuilderMode("code")}
                  className={`inline-flex items-center gap-1 rounded-md px-2 py-0.5 font-medium transition ${
                    builderMode === "code"
                      ? "bg-[var(--ds-surface-elevated)] text-[var(--ds-text-primary)] shadow-2xs"
                      : "text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
                  }`}
                >
                  <Code2 className="h-3 w-3" />
                  {tr("高级脚本")}
                </button>
              </div>
            </div>

            {builderMode === "visual" ? (
              <div className="hig-card space-y-3.5 rounded-2xl p-4">
                {/* 1-Click Common Scenarios (Zero Typing) */}
                <div>
                  <div className="mb-1.5 text-[11px] font-medium text-[var(--ds-text-secondary)]">
                    {tr("常用场景一键填入")}
                  </div>
                  <div className="grid grid-cols-2 gap-1.5">
                    <button
                      type="button"
                      onClick={() => applyQuickScenario("ai_route")}
                      className="hig-bezel flex items-center gap-1.5 rounded-xl px-2.5 py-1.5 text-left text-[11.5px] font-medium"
                    >
                      <Sparkles className="h-3.5 w-3.5 shrink-0 text-[var(--ds-indigo)]" />
                      <span className="truncate">{tr("AI 工具专线")}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => applyQuickScenario("dev_boost")}
                      className="hig-bezel flex items-center gap-1.5 rounded-xl px-2.5 py-1.5 text-left text-[11.5px] font-medium"
                    >
                      <Zap className="h-3.5 w-3.5 shrink-0 text-[var(--ds-accent)]" />
                      <span className="truncate">{tr("开发依赖")}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => applyQuickScenario("corp_direct")}
                      className="hig-bezel flex items-center gap-1.5 rounded-xl px-2.5 py-1.5 text-left text-[11.5px] font-medium"
                    >
                      <Globe className="h-3.5 w-3.5 shrink-0 text-[var(--ds-green)]" />
                      <span className="truncate">{tr("内网网段直连")}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => applyQuickScenario("block_ads")}
                      className="hig-bezel flex items-center gap-1.5 rounded-xl px-2.5 py-1.5 text-left text-[11.5px] font-medium"
                    >
                      <Shield className="h-3.5 w-3.5 shrink-0 text-[var(--ds-red)]" />
                      <span className="truncate">{tr("屏蔽广告追踪")}</span>
                    </button>
                  </div>
                </div>

                <div className="h-px bg-[var(--ds-separator)]" />

                {/* Step 1: Match Type + Target Input */}
                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <label
                      htmlFor="visual-field-select"
                      className="text-[11.5px] font-medium text-[var(--ds-text-secondary)]"
                    >
                      {tr("当访问以下目标时")}
                    </label>
                    <select
                      id="visual-field-select"
                      value={visualField}
                      onChange={(e) => setVisualField(e.target.value as MatchField)}
                      className="hig-bezel h-6 rounded-md px-2 text-[11px] font-medium"
                    >
                      {MATCH_FIELD_OPTIONS.map((opt) => (
                        <option key={opt.value} value={opt.value}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                  </div>

                  <textarea
                    rows={2}
                    value={visualValues}
                    onChange={(e) => setVisualValues(e.target.value)}
                    placeholder={currentFieldMeta.placeholder}
                    className="hig-input w-full rounded-xl px-3 py-2 text-[12px] leading-relaxed"
                  />
                  <div className="flex items-center justify-between text-[10.5px] text-[var(--ds-text-secondary)]">
                    <span>{currentFieldMeta.hint}{tr("（多个用逗号或换行分隔）")}</span>
                    {sanitizedValues.length > 0 && (
                      <span className="mono shrink-0 text-[var(--ds-accent)]">
                        {tr("已识别 ")}{sanitizedValues.length}{tr(" 项")}
                      </span>
                    )}
                  </div>
                </div>

                {/* Step 2: Action Picker (Proxy / Direct / Reject) */}
                <div className="space-y-2">
                  <div className="text-[11.5px] font-medium text-[var(--ds-text-secondary)]">
                    {tr("执行分流动作")}
                  </div>
                  <div className="grid grid-cols-3 gap-1.5">
                    {(
                      [
                        {
                          key: "proxy",
                          label: tr("走代理"),
                          icon: <Globe className="h-3.5 w-3.5" />,
                          activeCls:
                            "bg-[var(--ds-accent)]/14 text-[var(--ds-accent)] ring-1 ring-[var(--ds-accent)]/55",
                        },
                        {
                          key: "direct",
                          label: tr("直连"),
                          icon: <Zap className="h-3.5 w-3.5" />,
                          activeCls:
                            "bg-[var(--ds-green)]/14 text-[var(--ds-green)] ring-1 ring-[var(--ds-green)]/55",
                        },
                        {
                          key: "reject",
                          label: tr("拦截屏蔽"),
                          icon: <Ban className="h-3.5 w-3.5" />,
                          activeCls:
                            "bg-[var(--ds-red)]/14 text-[var(--ds-red)] ring-1 ring-[var(--ds-red)]/55",
                        },
                      ] as const
                    ).map((opt) => (
                      <button
                        key={opt.key}
                        type="button"
                        onClick={() => setVisualAction(opt.key)}
                        className={`flex h-9 items-center justify-center gap-1.5 rounded-xl text-[12px] font-medium transition ${
                          visualAction === opt.key
                            ? opt.activeCls
                            : "hig-bezel text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
                        }`}
                      >
                        {opt.icon}
                        {opt.label}
                      </button>
                    ))}
                  </div>

                  {visualAction === "proxy" && (
                    <div className="flex items-center justify-between gap-2 pt-0.5">
                      <span className="text-[11.5px] text-[var(--ds-text-secondary)]">{tr("指定出口策略组")}</span>
                      <select
                        aria-label={tr("指定出口策略组")}
                        value={effectiveProxyGroup}
                        onChange={(e) => setVisualProxyGroup(e.target.value)}
                        className="hig-input h-7 max-w-[200px] flex-1 rounded-lg px-2.5 text-[11.5px] font-medium"
                      >
                        {missingGroup && <option disabled value={effectiveProxyGroup}>{tr("请选择有效策略组")}</option>}
                        {availableGroups.map((g) => (
                          <option key={g} value={g}>
                            {g}
                          </option>
                        ))}
                      </select>
                    </div>
                  )}
                </div>

                {/* Step 3: Optional Name + Priority & Scope */}
                <div className="grid grid-cols-2 gap-2">
                  <select
                    aria-label={tr("规则优先级")}
                    value={visualPosition}
                    onChange={(e) => setVisualPosition(e.target.value as RulePosition)}
                    className="hig-input h-8 rounded-xl px-2.5 text-[11.5px]"
                  >
                    <option value="prepend">{tr("优先匹配（置顶生效）")}</option>
                    <option value="append">{tr("兜底匹配（末尾生效）")}</option>
                  </select>
                  <select
                    aria-label={tr("生效范围")}
                    value={visualScope}
                    onChange={(e) => setVisualScope(e.target.value as "global" | "profile")}
                    className="hig-input h-8 rounded-xl px-2.5 text-[11.5px]"
                  >
                    <option value="global">{tr("对所有订阅生效")}</option>
                    <option value="profile">{tr("仅对当前订阅生效")}</option>
                  </select>
                </div>

                <input
                  value={visualName}
                  onChange={(e) => setVisualName(e.target.value)}
                  placeholder={tr("备注名称（可选，默认：{0}）", autoRuleName)}
                  className="hig-input w-full rounded-xl px-3 py-1.5 text-[12px]"
                />

                {/* Plain-Chinese Live Effect Preview */}
                {missingGroup && sanitizedValues.length > 0 && <p className="text-[12px] text-[var(--ds-red)]" role="alert">
                  {tr("当前预览中没有对应的出口策略组，请先选择有效的策略组或切换订阅。")}
                </p>}
                {!missingGroup && sanitizedValues.length > 0 && (
                  <div className="rounded-xl bg-black/5 px-3 py-2 text-[11.5px] leading-relaxed text-[var(--ds-text-secondary)] dark:bg-white/6">
                    <span className="font-medium text-[var(--ds-text-primary)]">{tr("预计效果")} · </span>
                    {tr("访问")}{" "}
                    <span className="mono text-[var(--ds-text-primary)]">
                      {sanitizedValues.slice(0, 2).join("、")}
                      {sanitizedValues.length > 2 ? tr(" 等 {0} 项", sanitizedValues.length) : ""}
                    </span>{" "}
                    {tr("时，")}{visualPosition === "prepend" ? tr("优先") : tr("兜底")}
                    {visualAction === "direct"
                      ? tr("直接连接（不走代理）")
                      : visualAction === "reject"
                        ? tr("拦截屏蔽请求")
                        : tr("通过「{0}」代理转发", effectiveProxyGroup)}
                    。
                  </div>
                )}

                <div className="flex items-center gap-2">
                  {editingOvId && (
                    <button
                      type="button"
                      onClick={resetVisualForm}
                      className="hig-bezel rounded-xl px-3.5 py-2 text-[12px] font-medium"
                    >
                      {tr("取消")}
                    </button>
                  )}
                  <button
                    type="button"
                    disabled={missingGroup || sanitizedValues.length === 0}
                    onClick={handleSaveVisualRule}
                    className="flex flex-1 items-center justify-center gap-1.5 rounded-xl bg-[var(--ds-accent)] py-2 text-[12.5px] font-medium text-[var(--ds-on-accent)] transition hover:opacity-90 disabled:opacity-40"
                  >
                    <Plus className="h-3.5 w-3.5" />
                    {editingOvId ? tr("保存规则修改") : tr("保存规则")}
                  </button>
                </div>
              </div>
            ) : (
              /* Power-User Code / Script Editor */
              <div className="hig-card space-y-3 rounded-2xl p-4">
                <div className="flex flex-wrap gap-2">
                  <input
                    value={ovName}
                    onChange={(e) => setOvName(e.target.value)}
                    placeholder={tr("覆写层名称")}
                    className="hig-input min-w-[140px] flex-1 rounded-xl px-3 py-1.5 text-[12px]"
                  />
                  <select
                    aria-label={tr("作用域")}
                    value={ovScope}
                    onChange={(e) => setOvScope(e.target.value as "global" | "profile")}
                    className="hig-input shrink-0 rounded-xl px-2.5 py-1.5 text-[11.5px]"
                  >
                    <option value="global">{tr("全局")}</option>
                    <option value="profile">{tr("当前订阅")}</option>
                  </select>
                  <select
                    aria-label={tr("语法格式")}
                    value={ovKind}
                    onChange={(e) =>
                      setOvKind(e.target.value as "yaml_patch" | "json_patch" | "js_script")
                    }
                    className="hig-input shrink-0 rounded-xl px-2.5 py-1.5 text-[11.5px]"
                  >
                    <option value="yaml_patch">YAML / Shadowrocket</option>
                    <option value="json_patch">JSON</option>
                    <option value="js_script">{tr("JS 沙箱")}</option>
                  </select>
                </div>

                <textarea
                  rows={8}
                  value={ovContent}
                  onChange={(e) => setOvContent(e.target.value)}
                  className="hig-input mono w-full rounded-xl p-3 text-[11.5px] leading-relaxed"
                />

                <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-[var(--ds-text-secondary)]">
                  <span>{tr("语法示例：")}</span>
                  <button
                    type="button"
                    onClick={() => applyCodeTemplate("shadowrocket")}
                    className="hig-bezel rounded-md px-2 py-0.5 text-[11px]"
                  >
                    Shadowrocket [Rule]
                  </button>
                  <button
                    type="button"
                    onClick={() => applyCodeTemplate("prepend_rule")}
                    className="hig-bezel rounded-md px-2 py-0.5 text-[11px]"
                  >
                    {tr("+rules 直连")}
                  </button>
                  <button
                    type="button"
                    onClick={() => applyCodeTemplate("block_ads")}
                    className="hig-bezel rounded-md px-2 py-0.5 text-[11px]"
                  >
                    {tr("reject 拦截")}
                  </button>
                  <button
                    type="button"
                    onClick={() => applyCodeTemplate("js_main")}
                    className="hig-bezel rounded-md px-2 py-0.5 text-[11px]"
                  >
                    JS main(config)
                  </button>
                  <button
                    type="button"
                    onClick={() => ovFileInputRef.current?.click()}
                    className="hig-bezel inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[11px] text-[var(--ds-accent)]"
                  >
                    <Upload className="h-3 w-3" />
                    {tr("从文件读取")}
                  </button>
                  <input
                    ref={ovFileInputRef}
                    type="file"
                    accept=".conf,.list,.yaml,.yml,.json,.js,.txt"
                    className="hidden"
                    onChange={(e) => {
                      const file = e.target.files?.[0];
                      e.target.value = "";
                      if (file) void handleLoadOverrideFile(file);
                    }}
                  />
                </div>

                <div className="flex items-center gap-2">
                  {editingOvId && (
                    <button
                      type="button"
                      onClick={() => setEditingOvId(null)}
                      className="hig-bezel rounded-xl px-3.5 py-2 text-[12px] font-medium"
                    >
                      {tr("取消")}
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={handleSaveCodeOverride}
                    className="flex flex-1 items-center justify-center gap-1.5 rounded-xl bg-[var(--ds-accent)] py-2 text-[12.5px] font-medium text-[var(--ds-on-accent)] transition hover:opacity-90"
                  >
                    <Plus className="h-3.5 w-3.5" />
                    {editingOvId ? tr("更新覆写脚本") : tr("保存高级覆写")}
                  </button>
                </div>
              </div>
            )}
          </section>

          {/* Active Rules Grouped List */}
          <section aria-labelledby="sec-ov-layers">
            <div className="mb-2 flex items-center justify-between gap-2 px-1">
              <h2 id="sec-ov-layers" className="hig-section-header tabular-nums">
                {tr("已保存的个人规则 (")}{overrides.length})
              </h2>
              <div className="flex items-center gap-2.5 text-[11px] text-[var(--ds-text-secondary)]">
                {hasShadowrocketLayers && (
                  <label className="inline-flex cursor-pointer items-center gap-1">
                    <input
                      type="checkbox"
                      checked={syncUseProxy}
                      onChange={(e) => setSyncUseProxy(e.target.checked)}
                    />
                    {tr("经代理拉取")}
                  </label>
                )}
                <span>{tr("自上而下依次生效")}</span>
              </div>
            </div>

            <div className="hig-card overflow-hidden rounded-2xl">
              {sortedOverrides.length > 0 ? (
                <div className="divide-y divide-[var(--ds-separator)]">
                  {sortedOverrides.map((ov, idx) => {
                    const summary = summarizeLayer(ov);
                    return (
                      <div
                        key={ov.id}
                        className={`flex items-center justify-between gap-2.5 px-3.5 py-2.5 transition-colors ${
                          editingOvId === ov.id
                            ? "bg-[var(--ds-accent)]/10"
                            : "hover:bg-[var(--ds-row-hover)]"
                        }`}
                      >
                        <div className="flex min-w-0 items-center gap-2.5">
                          <span className="mono flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-black/6 text-[10.5px] font-semibold text-[var(--ds-text-secondary)] dark:bg-white/10">
                            {idx + 1}
                          </span>
                          <div className="min-w-0">
                            <div className="flex items-center gap-1.5">
                              <span
                                className={`truncate text-[12.5px] font-medium ${
                                  !ov.enabled ? "text-[var(--ds-text-secondary)] line-through" : ""
                                }`}
                              >
                                {ov.name}
                              </span>
                            </div>
                            <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[10.5px]">
                              <span
                                className={`whitespace-nowrap shrink-0 rounded-full px-1.5 py-0.2 font-medium ${summary.toneClass}`}
                              >
                                {summary.label}
                              </span>
                              {ov.remote_url && (
                                <span className="whitespace-nowrap shrink-0 text-[var(--ds-accent)]">{tr("远程脚本")}</span>
                              )}
                              <span className="whitespace-nowrap shrink-0 text-[var(--ds-text-secondary)]">
                                {ov.scope === "global" ? tr("全部订阅") : profileNames.get(ov.profile_id ?? "") ?? tr("未绑定订阅")}
                              </span>
                            </div>
                          </div>
                        </div>

                        <div className="flex shrink-0 items-center gap-0.5">
                          {ov.kind === "yaml_patch" && isShadowrocketRules(ov.content) && (
                            <button
                              type="button"
                              disabled={syncingOvId === ov.id || syncingProfileRules}
                              onClick={() => handleSyncOverrideRuleSets(ov)}
                              className="flex h-6 w-6 items-center justify-center rounded-md text-[var(--ds-text-secondary)] hover:bg-[var(--ds-control-bg)] hover:text-[var(--ds-accent)] disabled:opacity-40"
                              title={tr("同步外部规则集")}
                            >
                              <Download
                                className={`h-3 w-3 ${syncingOvId === ov.id ? "animate-pulse text-[var(--ds-accent)]" : ""}`}
                              />
                            </button>
                          )}
                          {ov.remote_url && (
                            <button
                              type="button"
                              disabled={refreshingId === ov.id}
                              onClick={() => handleRefreshRemoteOverride(ov)}
                              className="flex h-6 w-6 items-center justify-center rounded-md text-[var(--ds-text-secondary)] hover:bg-[var(--ds-control-bg)] hover:text-[var(--ds-accent)] disabled:opacity-40"
                              title={tr("刷新远程覆写脚本")}
                            >
                              <RefreshCw
                                className={`h-3 w-3 ${refreshingId === ov.id ? "animate-spin" : ""}`}
                              />
                            </button>
                          )}
                          <button
                            type="button"
                            disabled={sortedOverrides[idx - 1]?.scope !== ov.scope}
                            onClick={() => handleMoveOverride(idx, -1)}
                            className="flex h-6 w-6 items-center justify-center rounded-md text-[var(--ds-text-secondary)] hover:bg-[var(--ds-control-bg)] hover:text-[var(--ds-text-primary)] disabled:opacity-25"
                            title={tr("上移优先级")}
                          >
                            <ArrowUp className="h-3 w-3" />
                          </button>
                          <button
                            type="button"
                            disabled={sortedOverrides[idx + 1]?.scope !== ov.scope}
                            onClick={() => handleMoveOverride(idx, 1)}
                            className="flex h-6 w-6 items-center justify-center rounded-md text-[var(--ds-text-secondary)] hover:bg-[var(--ds-control-bg)] hover:text-[var(--ds-text-primary)] disabled:opacity-25"
                            title={tr("下移优先级")}
                          >
                            <ArrowDown className="h-3 w-3" />
                          </button>
                          <button
                            type="button"
                            onClick={() => handleEditOverride(ov)}
                            className="flex h-6 w-6 items-center justify-center rounded-md text-[var(--ds-text-secondary)] hover:bg-[var(--ds-control-bg)] hover:text-[var(--ds-text-primary)]"
                            title={tr("编辑规则")}
                          >
                            <Pencil className="h-3 w-3" />
                          </button>
                          <button
                            type="button"
                            onClick={() => setConfirmation({layer: ov, action: "delete"})}
                            className="flex h-6 w-6 items-center justify-center rounded-md text-[var(--ds-text-secondary)] hover:bg-[var(--ds-red)]/12 hover:text-[var(--ds-red)]"
                            title={tr("删除规则")}
                          >
                            <Trash2 className="h-3 w-3" />
                          </button>
                          <button
                            type="button"
                            role="switch"
                            aria-checked={ov.enabled}
                            aria-label={tr("启用 {0}", ov.name)}
                            onClick={() => handleToggleOverride(ov)}
                            className="hig-switch-sm ml-1"
                          >
                            <span className="hig-switch-sm-thumb" />
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              ) : (
                <div className="px-4 py-6 text-center text-[12px] text-[var(--ds-text-secondary)]">
                  {tr("还没有个人规则。在上方填入域名或点击「常用场景」即可一键添加。")}
                </div>
              )}
            </div>
          </section>
        </div>

        {/* Right: Transparent Compiler & Rule Provenance Inspector (7 cols) */}
        <section aria-labelledby="sec-ov-inspector" className="flex flex-col @min-[840px]:col-span-7">
          <div className="mb-2 flex items-center justify-between px-1">
            <h2 id="sec-ov-inspector" className="hig-section-header">
              {tr("最终生效规则预览（自动校验）")}
            </h2>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => runPreview(effectivePid)}
                className="hig-bezel inline-flex h-6 items-center gap-1 rounded-md px-2 text-[11px] font-medium text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
              >
                <Eye className="h-3 w-3 text-[var(--ds-accent)]" />
                {tr("刷新")}
              </button>
              {preview && (
                <button
                  type="button"
                  onClick={handleCopyCompiledJson}
                  className={`inline-flex h-6 items-center gap-1 rounded-md px-2 text-[11px] font-medium transition ${
                    copiedJson
                      ? "bg-[var(--ds-green)]/14 text-[var(--ds-green)]"
                      : "hig-bezel text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
                  }`}
                >
                  {copiedJson ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                  {copiedJson ? tr("已复制") : tr("复制 JSON")}
                </button>
              )}
            </div>
          </div>

          <div className="hig-card flex flex-1 flex-col overflow-hidden rounded-2xl">
            {preview ? (
              <>
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--ds-separator)] px-4 py-2.5">
                  <div className="inline-flex rounded-lg bg-black/6 p-0.5 text-[11.5px] dark:bg-white/8">
                    {(
                      [
                        ["provenance", tr("规则清单 ({0})", preview.provenance.length)],
                        ["diff", tr("变更 ({0})", preview.diff_from_previous.length)],
                        ["ruleset", tr("规则集 ({0})", ruleSets.length)],
                        ["json", "sing-box JSON"],
                      ] as const
                    ).map(([tab, label]) => (
                      <button
                        key={tab}
                        type="button"
                        onClick={() => setPreviewTab(tab)}
                        className={`rounded-md px-2.5 py-1 font-medium tabular-nums transition ${
                          previewTab === tab
                            ? "bg-[var(--ds-surface-elevated)] text-[var(--ds-text-primary)] shadow-2xs"
                            : "text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
                        }`}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                  <span className="mono text-[10.5px] text-[var(--ds-text-secondary)]">
                    {tr("编译预览")}
                  </span>
                </div>

                {preview.warnings.length > 0 && (
                  <div className="border-b border-[var(--ds-amber)]/25 bg-[var(--ds-amber)]/10 px-4 py-2.5 text-[11.5px]">
                    <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5 font-medium text-[var(--ds-amber)]">
                        <AlertTriangle className="h-3.5 w-3.5" />
                        {tr("编译提示 (")}{preview.warnings.length})
                      </div>
                      {showWarningSyncControl && (
                        <div className="flex items-center gap-2">
                          <label className="inline-flex cursor-pointer items-center gap-1 text-[11px] text-[var(--ds-text-secondary)]">
                            <input
                              type="checkbox"
                              checked={syncUseProxy}
                              onChange={(e) => setSyncUseProxy(e.target.checked)}
                            />
                            {tr("经代理拉取")}
                          </label>
                          <button
                            type="button"
                            disabled={syncingProfileRules || !!syncingOvId}
                            onClick={handleSyncAllProfileRuleSets}
                            className="inline-flex h-6 items-center gap-1 rounded-md bg-[var(--ds-accent)] px-2.5 text-[11px] font-medium text-[var(--ds-on-accent)] transition hover:opacity-90 disabled:opacity-45"
                          >
                            <Download className={`h-3 w-3 ${syncingProfileRules ? "animate-pulse" : ""}`} />
                            {syncingProfileRules ? tr("同步规则集中...") : tr("同步外部规则集")}
                          </button>
                        </div>
                      )}
                    </div>
                    <ul className="max-h-40 space-y-0.5 overflow-auto text-[var(--ds-text-primary)]/90">
                      {preview.warnings.map((w, i) => (
                        <li key={i}>• {w}</li>
                      ))}
                    </ul>
                  </div>
                )}

                <div className="flex-1 overflow-auto bg-[var(--ds-surface)]/55 p-3.5">
                  {previewTab === "provenance" && (
                    <RuleList key={effectivePid} rules={preview.provenance} />
                  )}

                  {previewTab === "diff" && (
                    <div className="max-h-[36rem] divide-y divide-[var(--ds-separator)] overflow-auto rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-card-cell)] text-[11.5px]">
                      {preview.diff_from_previous.map((d, i) => (
                        <div key={i} className="mono px-3.5 py-2">
                          <span className="mr-2 rounded bg-[var(--ds-amber)]/14 px-1.5 py-0.5 text-[10px] font-semibold text-[var(--ds-amber)]">
                            {d.kind}
                          </span>
                          <span className="font-medium">{d.path}</span>
                          <span className="mx-1.5 text-[var(--ds-text-secondary)]">:</span>
                          <span className="text-[var(--ds-text-secondary)]">{d.before ?? "-"}</span>
                          <span className="mx-1.5 text-[var(--ds-accent)]">→</span>
                          <span>{d.after ?? "-"}</span>
                        </div>
                      ))}
                      {preview.diff_from_previous.length === 0 && (
                        <div className="py-10 text-center text-[12px] text-[var(--ds-text-secondary)]">
                          {tr("与上一可用版本完全一致，无结构变更")}
                        </div>
                      )}
                    </div>
                  )}

                  {previewTab === "ruleset" && (
                    <div className="max-h-[36rem] divide-y divide-[var(--ds-separator)] overflow-auto rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-card-cell)] text-[11.5px]">
                      {hasSyncedShadowrocketRuleSets && (
                        <div className="flex flex-wrap items-center justify-between gap-2 bg-[var(--ds-surface)]/45 px-3.5 py-2">
                          <span className="text-[11px] text-[var(--ds-text-secondary)]">
                            Shadowrocket ({ruleSets.filter((rs) => rs.source_type === "local" && rs.tag.startsWith("sr-")).length})
                          </span>
                          <div className="flex items-center gap-2">
                            <label className="inline-flex cursor-pointer items-center gap-1 text-[11px] text-[var(--ds-text-secondary)]">
                              <input
                                type="checkbox"
                                checked={syncUseProxy}
                                onChange={(e) => setSyncUseProxy(e.target.checked)}
                              />
                              {tr("经代理拉取")}
                            </label>
                            <button
                              type="button"
                              disabled={syncingProfileRules || !!syncingOvId}
                              onClick={handleSyncAllProfileRuleSets}
                              className="hig-bezel inline-flex h-6 items-center gap-1 rounded-md px-2 text-[11px] font-medium text-[var(--ds-accent)] disabled:opacity-45"
                            >
                              <Download className={`h-3 w-3 ${syncingProfileRules ? "animate-pulse" : ""}`} />
                              {syncingProfileRules ? tr("同步规则集中...") : tr("同步外部规则集")}
                            </button>
                          </div>
                        </div>
                      )}
                      <ManagedRules key={effectivePid} profileId={effectivePid} sources={ruleSets}>
                        {(managed) => ruleSets.map((rs) => (
                          <div
                            key={rs.tag}
                            className="flex items-center justify-between gap-3 px-3.5 py-2.5"
                          >
                            <div className="min-w-0">
                              <div className="font-medium">
                                {rs.tag}{" "}
                                <span className="text-[11px] font-normal text-[var(--ds-text-secondary)]">
                                  · {managed === rs.tag ? tr("托管 · 本地版本") : ruleSetLabel(rs)}
                                </span>
                              </div>
                              {rs.url && (
                                <div className="mono mt-0.5 truncate text-[10.5px] text-[var(--ds-text-secondary)]">
                                  {ruleSetHost(rs.url)}
                                </div>
                              )}
                            </div>
                            {rs.source_type === "remote" && managed !== rs.tag && <span
                              className={`shrink-0 rounded-full px-2.5 py-0.5 text-[10.5px] font-medium ${
                                rs.potential_loop_risk
                                  ? "bg-[var(--ds-amber)]/15 text-[var(--ds-amber)]"
                                  : "bg-[var(--ds-green)]/12 text-[var(--ds-green)]"
                              }`}
                            >
                              {rs.potential_loop_risk
                                ? tr("冷启动回环风险")
                                : tr("下载出口 · {0}", rs.download_detour ?? tr("默认"))}
                            </span>}
                          </div>
                        ))}
                      </ManagedRules>
                      {ruleSets.length === 0 && (
                        <div className="py-10 text-center text-[12px] text-[var(--ds-text-secondary)]">
                          {tr("当前配置未引用规则集，域名和 IP 等单条规则可在「规则清单」中查看。")}
                        </div>
                      )}
                    </div>
                  )}

                  {previewTab === "json" && (
                    <pre className="mono max-h-[36rem] overflow-auto text-[11.5px] leading-relaxed text-[var(--ds-text-primary)]/90">
                      {preview.compiled_pretty}
                    </pre>
                  )}
                </div>
              </>
            ) : (
              <div className="flex flex-1 flex-col items-center justify-center p-10 text-center">
                <div className="flex h-11 w-11 items-center justify-center rounded-2xl bg-[var(--ds-accent)]/12 text-[var(--ds-accent)]">
                  <Layers className="h-5 w-5" />
                </div>
                <div className="mt-3 text-[13.5px] font-semibold">{tr("尚无生效预览")}</div>
                <p className="mt-1 max-w-xs text-[12px] text-[var(--ds-text-secondary)]">
                  {tr("选择或导入一个订阅配置后，将在此实时展示最终生效的分流规则清单与完整配置。")}
                </p>
              </div>
            )}
          </div>
        </section>
      </div>

      {/* Native macOS Sheet: Remote Override Script URL */}
      {confirmation && (
        <ConfirmSheet
          title={confirmation.action === "delete" ? tr("删除覆写？") : tr("启用 JS 脚本？")}
          action={confirmation.action === "delete" ? tr("删除覆写") : tr("信任并启用")}
          destructive={confirmation.action === "delete"}
          message={confirmation.action === "delete"
            ? tr("将删除「{0}」。此操作无法撤销。", confirmation.layer.name)
            : tr("「{0}」可读取和修改完整配置，包括节点凭据。请仅启用已检查且可信的脚本。", confirmation.layer.name)}
          onCancel={() => setConfirmation(null)}
          onConfirm={async () => {
            const { layer, action } = confirmation;
            if (action === "delete") {
              await api.deleteOverride(layer.id);
              if (editingOvId === layer.id) setEditingOvId(null);
            } else {
              await api.saveOverride({ ...layer, enabled: true, updated_at: new Date().toISOString() });
            }
            await onRefreshData();
          }}
        />
      )}
      <AppleSheet
        open={remoteOpen}
        title={tr("导入远程覆写脚本")}
        subtitle={tr("支持 YAML、JSON 和 JS 链接。新导入或内容有变化的 JS 需检查后手动启用。")}
        maxWidthClass="w-[min(500px,calc(100vw-2rem))]"
        onClose={() => setRemoteOpen(false)}
        footer={
          <>
            <button
              type="button"
              onClick={() => setRemoteOpen(false)}
              className="hig-bezel rounded-lg px-3.5 py-1.5 text-[12px] font-medium"
            >
              {tr("取消")}
            </button>
            <button
              type="button"
              disabled={importingUrl || !remoteUrl.trim()}
              onClick={handleImportRemoteOverride}
              className="rounded-lg bg-[var(--ds-accent)] px-4 py-1.5 text-[12px] font-medium text-[var(--ds-on-accent)] disabled:opacity-40"
            >
              {importingUrl ? tr("拉取中...") : tr("导入脚本")}
            </button>
          </>
        }
      >
        <div className="space-y-3">
          <div className="flex items-center gap-2">
            <input
              autoFocus
              value={remoteUrl}
              onChange={(e) => setRemoteUrl(e.target.value)}
              onKeyDown={(e) => {
                if (e.nativeEvent.isComposing || e.keyCode === 229) return;
                if (e.key === "Enter") handleImportRemoteOverride();
              }}
              placeholder="https://example.com/rules.conf"
              className="hig-input mono min-w-0 flex-1 rounded-xl px-3 py-2 text-[12px]"
            />
            <button
              type="button"
              onClick={async () => {
                try {
                  const txt = await navigator.clipboard.readText();
                  if (txt) setRemoteUrl(txt.trim());
                } catch {
                  onNotify(tr("无法读取剪贴板，请直接粘贴"));
                }
              }}
              className="hig-bezel flex h-9 w-9 shrink-0 items-center justify-center rounded-xl text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
              title={tr("粘贴剪贴板链接")}
            >
              <ClipboardPaste className="h-4 w-4" />
            </button>
          </div>
          <label className="flex cursor-pointer items-center gap-2 text-[12px] text-[var(--ds-text-secondary)]">
            <input
              type="checkbox"
              checked={remoteUseProxy}
              onChange={(e) => setRemoteUseProxy(e.target.checked)}
            />
            {tr("经当前本地代理拉取该远程脚本")}
          </label>
        </div>
      </AppleSheet>

      {/* Native macOS Sheet: Clash Party Directory Migration */}
      <AppleSheet
        open={migrateOpen}
        title={tr("从 Clash Party 迁移配置")}
        subtitle={tr("自动读取 Clash Party 数据目录中的订阅配置与本地覆写脚本，无损转译为 NodalRoute 架构")}
        maxWidthClass="w-[min(480px,calc(100vw-2rem))]"
        onClose={() => setMigrateOpen(false)}
        footer={
          <>
            <button
              type="button"
              onClick={() => setMigrateOpen(false)}
              className="hig-bezel rounded-lg px-3.5 py-1.5 text-[12px] font-medium"
            >
              {tr("取消")}
            </button>
            <button
              type="button"
              disabled={!cpDir.trim()}
              onClick={handleImportClashParty}
              className="rounded-lg bg-[var(--ds-accent)] px-4 py-1.5 text-[12px] font-medium text-[var(--ds-on-accent)] disabled:opacity-40"
            >
              {tr("开始迁移")}
            </button>
          </>
        }
      >
        <label className="block space-y-1.5 text-[12px]">
          <span className="font-medium text-[var(--ds-text-secondary)]">{tr("Clash Party 数据目录路径")}</span>
          <input
            autoFocus
            value={cpDir}
            onChange={(e) => setCpDir(e.target.value)}
            onKeyDown={(e) => {
              if (!e.nativeEvent.isComposing && e.keyCode !== 229 && !e.repeat && e.key === "Enter") handleImportClashParty();
            }}
            placeholder="~/Library/Application Support/mihomo-party"
            className="hig-input mono w-full rounded-xl px-3 py-2 text-[12px]"
          />
        </label>
      </AppleSheet>
    </div>
  );
});
