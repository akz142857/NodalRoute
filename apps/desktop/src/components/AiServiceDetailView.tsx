import { measuredExit, missingExitReason, visibleIpScore } from "../serviceExit";
import {
  addressFamilyLabel,
  extractCoverageParts,
  hasEvidenceConflict,
  normalizeRpkiState,
  priorRiskUnconfirmedSources,
  registrationDiffInfo,
  rpkiLabelKey,
  rpkiTone,
  sourceOutcomeLabelKey,
} from "../exitEvidence";
import {
  classifyIpTypeCategory,
  ipTypeTone,
  isHostingOrRiskType,
  proxyDetectionState,
} from "../ipClassification";
import { statusLabel, tr, useLanguage } from "../interface";
import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowLeft,
  Bot,
  CheckCircle2,
  Cloud,
  Eye,
  EyeOff,
  Globe,
  Link2,
  Network,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
  Wrench,
  Zap,
} from "lucide-react";
import { api, formatError, formatRelativeTime, maskIp, maskNodeName } from "../api";
import { scrubIpAddresses } from "../ipPrivacy";
import { triggerGlobalEval, useEvalState } from "../evalStore";
import type {
  AiServiceDetailReport,
  BgpTopologyReport,
  EvalHistorySnapshot,
  RuntimeSnapshot,
} from "../types";

export type AiServiceId = "claude" | "openai" | "gemini" | "antigravity";

interface Props {
  visible: boolean;
  serviceId: AiServiceId;
  hideIp: boolean;
  onToggleHideIp: () => void;
  onSelectService: (id: AiServiceId) => void;
  onBack: () => void;
  onJumpToChainHardening: () => void;
  onJumpToLeaksTab: () => void;
  onJumpToIpIntel: (ip: string) => void;
  onSnapshotUpdate?: (snap: RuntimeSnapshot) => void;
  onNotify: (msg: string) => void;
}

const SERVICE_META: Record<
  AiServiceId,
  {
    short: string;
    title: string;
    subtitle: string;
    icon: React.ReactNode;
    accentClass: string;
  }
> = {
  claude: {
    short: "Claude",
    title: "Claude · Claude Code",
    get subtitle() { return tr("检测 Claude 出口 IP 纯净度、Cloudflare WAF、DNS/UDP 泄露、BGP 上游与一键修复"); },
    icon: <Bot className="h-4 w-4 text-[var(--ds-indigo)]" />,
    accentClass: "text-[var(--ds-indigo)]",
  },
  openai: {
    short: "GPT",
    title: "ChatGPT · Codex",
    get subtitle() { return tr("检测 OpenAI 出口 IP 纯净度、API 地区门禁、DNS/UDP 泄露、BGP 上游与一键修复"); },
    icon: <Sparkles className="h-4 w-4 text-[var(--ds-green)]" />,
    accentClass: "text-[var(--ds-green)]",
  },
  gemini: {
    short: "Gemini",
    title: "Google Gemini",
    get subtitle() { return tr("检测 Gemini 出口 IP 纯净度、地区门禁、DNS/UDP 泄露、BGP 上游与一键修复"); },
    icon: <Sparkles className="h-4 w-4 text-[var(--ds-accent)]" />,
    accentClass: "text-[var(--ds-accent)]",
  },
  antigravity: {
    short: "Antigravity",
    title: "Antigravity · AGY",
    get subtitle() { return tr("检测 Antigravity / Cloud Code 出口 IP 纯净度、OAuth2 连通、BGP 上游与一键修复"); },
    icon: <ShieldCheck className="h-4 w-4 text-[var(--ds-teal)]" />,
    accentClass: "text-[var(--ds-teal)]",
  },
};

const SERVICE_IDS: AiServiceId[] = ["claude", "openai", "gemini", "antigravity"];

function countryFlag(code?: string | null): string {
  if (!code || code.length !== 2) return "🌐";
  const upper = code.toUpperCase();
  const base = 0x1f1e6;
  const a = upper.charCodeAt(0) - 65;
  const b = upper.charCodeAt(1) - 65;
  if (a < 0 || a > 25 || b < 0 || b > 25) return "🌐";
  return String.fromCodePoint(base + a, base + b);
}

function scoreTone(score: number): string {
  if (score >= 85) return "text-[var(--ds-green)]";
  if (score >= 70) return "text-[var(--ds-accent)]";
  if (score >= 50) return "text-[var(--ds-amber)]";
  return "text-[var(--ds-red)]";
}

function scoreTierShort(score: number): { label: string; cls: string } {
  if (score >= 85) return { label: tr("优秀"), cls: "bg-[var(--ds-green)]/15 text-[var(--ds-green)]" };
  if (score >= 70) return { label: tr("良好"), cls: "bg-[var(--ds-accent)]/15 text-[var(--ds-accent)]" };
  if (score >= 50) return { label: tr("一般"), cls: "bg-[var(--ds-amber)]/15 text-[var(--ds-amber)]" };
  return { label: tr("高风险"), cls: "bg-[var(--ds-red)]/15 text-[var(--ds-red)]" };
}

function fnv1aHex(str: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0).toString(16).toUpperCase().padStart(8, "0");
}

let cachedClientEnv: {
  languages: string;
  cookieEnabled: boolean;
  platform: string;
  webglRenderer: string | null;
  canvasHash: string | null;
  webglHash: string | null;
} | null = null;

function collectLocalClientEnv() {
  if (cachedClientEnv) return cachedClientEnv;
  let webglRenderer: string | null = null;
  let webglHash: string | null = null;
  let canvasHash: string | null = null;
  try {
    const c = document.createElement("canvas");
    c.width = 180;
    c.height = 36;
    const ctx = c.getContext("2d");
    if (ctx) {
      ctx.textBaseline = "top";
      ctx.font = "14px -apple-system, sans-serif";
      ctx.fillStyle = "#0a84ff";
      ctx.fillRect(0, 0, 64, 18);
      ctx.fillStyle = "#ffffff";
      ctx.fillText("NodalRoute-FP", 4, 4);
      canvasHash = fnv1aHex(c.toDataURL());
    }
  } catch {
    // ignore canvas probe restriction
  }
  try {
    const c = document.createElement("canvas");
    const gl = c.getContext("webgl") || c.getContext("experimental-webgl");
    if (gl && "getParameter" in gl) {
      const wgl = gl as WebGLRenderingContext;
      const ext = wgl.getExtension("WEBGL_debug_renderer_info");
      const renderer = ext
        ? String(wgl.getParameter(ext.UNMASKED_RENDERER_WEBGL) ?? "")
        : String(wgl.getParameter(wgl.RENDERER) ?? "");
      const vendor = ext
        ? String(wgl.getParameter(ext.UNMASKED_VENDOR_WEBGL) ?? "")
        : String(wgl.getParameter(wgl.VENDOR) ?? "");
      if (renderer) {
        webglRenderer = renderer;
        webglHash = fnv1aHex(`${vendor}|${renderer}|${wgl.getParameter(wgl.VERSION)}`);
      }
      // Explicitly release the WebGL context immediately to prevent WebKit context exhaustion.
      wgl.getExtension("WEBGL_lose_context")?.loseContext();
    }
  } catch {
    // ignore webgl probe restriction
  }
  const langs =
    typeof navigator !== "undefined" && navigator.languages?.length
      ? navigator.languages.join(", ")
      : typeof navigator !== "undefined"
        ? navigator.language
        : "-";
  cachedClientEnv = {
    languages: langs,
    cookieEnabled: typeof navigator !== "undefined" ? navigator.cookieEnabled : true,
    platform:
      typeof navigator !== "undefined"
        ? `${navigator.platform || "macOS"}`
        : "macOS",
    webglRenderer,
    canvasHash,
    webglHash,
  };
  return cachedClientEnv;
}

/** Lightweight Apple-styled SVG BGP Upstream Topology Graph (real RIPEstat RIS data). */
const BgpTopologyGraph: React.FC<{ topology: BgpTopologyReport; hideIp: boolean }> = React.memo(({ topology, hideIp }) => {
  useLanguage();
  const upstreams = topology.upstreams.slice(0, 6);
  const rowH = 44;
  const padY = 16;
  const H = Math.max(120, upstreams.length * rowH + padY * 2);
  const W = 640;
  const srcX = 16;
  const srcW = 186;
  const srcH = 54;
  const srcY = H / 2 - srcH / 2;
  const dstX = 368;
  const dstW = 256;
  const dstH = 34;

  return (
    <div className="space-y-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11.5px]">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-semibold">{tr("BGP 上游路由拓扑")}</span>
          {topology.prefix && (
            <span className="mono rounded-md bg-black/6 px-2 py-0.5 text-[10.5px] text-[var(--ds-text-secondary)] dark:bg-white/10">
              {scrubIpAddresses(topology.prefix, hideIp)}
            </span>
          )}
          <span className="mono text-[10.5px] text-[var(--ds-text-secondary)]">
            {topology.observed_paths > 0 ? tr("{0} 条观测路径", topology.observed_paths) : ""}
            {topology.peers_count > 0 ? tr(" · {0} 邻居", topology.peers_count) : ""}
          </span>
        </div>
        {(() => {
          const rpkiState = normalizeRpkiState(topology.rpki_status, topology.rpki_state);
          const tone = rpkiTone(rpkiState);
          const cls =
            tone === "green"
              ? "bg-[var(--ds-green)]/14 text-[var(--ds-green)]"
              : tone === "red"
                ? "bg-[var(--ds-red)]/14 text-[var(--ds-red)]"
                : tone === "amber"
                  ? "bg-[var(--ds-amber)]/15 text-[var(--ds-amber)]"
                  : "bg-black/6 text-[var(--ds-text-secondary)] dark:bg-white/10";
          return (
            <span className={`mono rounded-full px-2 py-0.5 text-[10px] font-medium ${cls}`}>
              {tr(rpkiLabelKey(rpkiState))}
            </span>
          );
        })()}
      </div>

      {upstreams.length === 0 ? (
        <div className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/60 p-4 text-center text-[11.5px] text-[var(--ds-text-secondary)]">
          {tr("RIPEstat 未返回 AS")}{topology.source_asn}{tr(" 的显著上游 Transit 邻居（可能为直连骨干或大型 Tier-1 自自治网）")}
        </div>
      ) : (
        <div className="overflow-x-auto">
          <svg
            viewBox={`0 0 ${W} ${H}`}
            className="min-w-[540px] w-full"
            role="img"
            aria-label={tr("AS{0} BGP 上游路由拓扑", topology.source_asn)}
          >
            {/* Column headings */}
            <text x={srcX} y={11} className="fill-[var(--ds-text-secondary)] text-[10px]">
              {tr("源 AS")}
            </text>
            <text x={dstX} y={11} className="fill-[var(--ds-text-secondary)] text-[10px]">
              {tr("直接上游 Transit · 蓝框 = Tier-1 全球骨干")}
            </text>

            {/* Curved paths from Source AS to each Upstream */}
            {upstreams.map((peer, idx) => {
              const targetY = padY + idx * rowH + dstH / 2 + 4;
              const startX = srcX + srcW;
              const startY = H / 2;
              const midX = (startX + dstX) / 2;
              const strokeW = Math.max(1.2, Math.min(3.2, 1.1 + peer.share_pct / 16));
              const d = `M ${startX} ${startY} C ${midX} ${startY}, ${midX} ${targetY}, ${dstX} ${targetY}`;
              return (
                <g key={`edge-${peer.asn}`}>
                  <path
                    d={d}
                    fill="none"
                    stroke={peer.is_tier1 ? "var(--ds-accent)" : "var(--ds-text-secondary)"}
                    strokeOpacity={peer.is_tier1 ? 0.55 : 0.3}
                    strokeWidth={strokeW}
                  />
                  <text
                    x={dstX - 8}
                    y={targetY + 3.5}
                    textAnchor="end"
                    className="mono fill-[var(--ds-text-secondary)] text-[10px]"
                  >
                    {peer.share_pct.toFixed(1)}%
                  </text>
                </g>
              );
            })}

            {/* Source AS Node */}
            <g>
              <rect
                x={srcX}
                y={srcY}
                width={srcW}
                height={srcH}
                rx={10}
                fill="color-mix(in srgb, var(--ds-green) 12%, var(--ds-surface))"
                stroke="var(--ds-green)"
                strokeOpacity={0.65}
                strokeWidth={1.2}
              />
              <text
                x={srcX + 12}
                y={srcY + 22}
                className="mono fill-[var(--ds-text-primary)] text-[12px] font-bold"
              >
                AS{topology.source_asn}
              </text>
              <text
                x={srcX + 12}
                y={srcY + 40}
                className="fill-[var(--ds-text-secondary)] text-[10.5px]"
              >
                {topology.source_name.length > 24
                  ? `${topology.source_name.slice(0, 23)}…`
                  : topology.source_name}
              </text>
            </g>

            {/* Upstream AS Nodes */}
            {upstreams.map((peer, idx) => {
              const y = padY + idx * rowH + 4;
              return (
                <g key={`node-${peer.asn}`}>
                  <rect
                    x={dstX}
                    y={y}
                    width={dstW}
                    height={dstH}
                    rx={8}
                    fill={
                      peer.is_tier1
                        ? "color-mix(in srgb, var(--ds-accent) 14%, var(--ds-surface))"
                        : "var(--ds-surface)"
                    }
                    stroke={peer.is_tier1 ? "var(--ds-accent)" : "var(--ds-separator)"}
                    strokeOpacity={peer.is_tier1 ? 0.72 : 1}
                    strokeWidth={peer.is_tier1 ? 1.2 : 1}
                  />
                  <text
                    x={dstX + 10}
                    y={y + 14}
                    className="mono fill-[var(--ds-text-primary)] text-[11px] font-semibold"
                  >
                    AS{peer.asn}
                  </text>
                  {peer.is_tier1 && (
                    <text
                      x={dstX + dstW - 10}
                      y={y + 14}
                      textAnchor="end"
                      className="mono fill-[var(--ds-accent)] text-[9.5px] font-semibold"
                    >
                      Tier-1
                    </text>
                  )}
                  <text
                    x={dstX + 10}
                    y={y + 27}
                    className="fill-[var(--ds-text-secondary)] text-[10px]"
                  >
                    {peer.name.length > 34 ? `${peer.name.slice(0, 33)}…` : peer.name}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>
      )}

      <div className="text-[10.5px] text-[var(--ds-text-secondary)]">
        {tr("数据来源：RIPEstat 公开 RIS BGP 路由观测库与 RPKI 验证（实测非估算）；连线粗细反映上游观测占比。")}
      </div>
    </div>
  );
});

export const AiServiceDetailView: React.FC<Props> = React.memo(
  ({
    serviceId,
    visible,
    hideIp,
    onToggleHideIp,
    onSelectService,
    onBack,
    onJumpToChainHardening,
    onJumpToLeaksTab,
    onJumpToIpIntel,
    onSnapshotUpdate,
    onNotify,
  }) => {
    const language = useLanguage();
    const { report: aiReport, routeKey, previousReport, running: evalRunning, hydrated } = useEvalState();
    const [loaded, setDetail] = useState<{tag: string; report: AiServiceDetailReport} | null>(null);
    const [detailLoading, setDetailLoading] = useState(false);
    const [repairBusy, setRepairBusy] = useState<string | null>(null);
    const [dnsblFilter, setDnsblFilter] = useState<string>("all");
    const [history, setHistory] = useState<EvalHistorySnapshot | null>(null);

    const [clientEnv, setClientEnv] = useState(() => cachedClientEnv ?? {
      languages: typeof navigator !== "undefined" ? (navigator.languages?.join(", ") || navigator.language || "-") : "-",
      cookieEnabled: typeof navigator !== "undefined" ? navigator.cookieEnabled : true,
      platform: typeof navigator !== "undefined" ? (navigator.platform || "macOS") : "macOS",
      webglRenderer: null as string | null,
      canvasHash: null as string | null,
      webglHash: null as string | null,
    });
    useEffect(() => {
      if (cachedClientEnv) return;
      const id = window.setTimeout(() => {
        setClientEnv(collectLocalClientEnv());
      }, 0);
      return () => window.clearTimeout(id);
    }, []);
    const routeKeyRef = React.useRef(routeKey);
    routeKeyRef.current = routeKey;
    const meta = SERVICE_META[serviceId];
    const svc = aiReport?.services.find((s) => s.id === serviceId) ?? null;

    const exitIp = measuredExit(svc);
    const trace = svc?.exit_trace;
    const cacheTag = `${routeKey}:${serviceId}:${aiReport?.generated_at ?? ""}`;
    const detail = loaded?.tag === cacheTag && loaded.report.service_id === serviceId
      && loaded.report.exit_ip === exitIp ? loaded.report : null;
    const ptr = !hideIp && exitIp ? detail?.ptr ?? svc?.ptr_hostname ?? undefined : undefined;
    const sameExitAsDefault = !!exitIp && exitIp === aiReport?.exit_geo?.ip;
    const svcGeo = sameExitAsDefault ? aiReport?.exit_geo ?? null : null;
    const detailGeo = detail?.geo_sources[0] ?? null;
    const svcCountry = exitIp ? svc?.exit_country_code ?? svcGeo?.country ?? detailGeo?.country ?? null : null;
    const svcCity = svcGeo?.city ?? detailGeo?.city ?? null;
    const svcAsn = svcGeo?.asn ?? (detail?.bgp_topology ? `AS${detail.bgp_topology.source_asn}` : null);
    const svcOrg = svcGeo?.org ?? detail?.bgp_topology?.source_name ?? detail?.rdap_name ?? null;
    const svcIpapiAbuser = sameExitAsDefault ? aiReport?.ipapi_abuser : undefined;
    const svcAbuseConfidence = sameExitAsDefault ? aiReport?.abuseipdb_confidence : undefined;
    const dnsblHits = detail?.dnsbl_listed_count ?? svc?.dnsbl_hits ?? 0;
    const dnsblAnswers = detail?.dnsbl_total_count ?? svc?.dnsbl_total ?? 0;
    const activeEvidence = detail?.exit_evidence ?? svc?.exit_evidence ?? null;
    const dnsblRecord = activeEvidence?.sources.find((s) => s.source === "dnsbl") ?? null;
    const dnsblIsIpv4 = !!exitIp && !exitIp.includes(":");
    const dnsblDisabled = dnsblRecord?.outcome === "disabled";
    const dnsblDisabledReason = dnsblRecord?.reason_code ?? null;
    // DNSBL zones cover IPv4 only. Separate IPv6/bogon (unsupported) from deferred shallow IPv4 checks.
    const dnsblApplicable = dnsblIsIpv4 && dnsblRecord?.outcome !== "unsupported" && !detail?.is_bogon;
    const dnsblQueried = detail && detail.dnsbl.length > 0
      ? detail.dnsbl.length
      : activeEvidence?.verdict.reputation.dnsbl_queried ?? (dnsblDisabled ? 0 : 13);
    const dnsblDeferred = dnsblApplicable && (
      dnsblDisabled ||
      (detail != null &&
        detail.dnsbl.length === 0 &&
        dnsblAnswers === 0 &&
        dnsblRecord?.outcome !== "failed" &&
        dnsblRecord?.outcome !== "timeout")
    );
    const incomplete =
      dnsblApplicable &&
      !dnsblDeferred &&
      (!dnsblAnswers || dnsblAnswers < (dnsblQueried || 13));
    const torVerdict = activeEvidence?.verdict.proxy_attribute.tor_exit;
    const torDetected = svc?.tor_exit === true || torVerdict === true;
    const torChecked =
      torDetected ||
      torVerdict === false ||
      (dnsblApplicable && !dnsblDeferred && dnsblAnswers > 0 && !incomplete);
    const anyEndpointReachable = (svc?.endpoints ?? []).some((e) => e.reachable);
    const requestGenRef = React.useRef(0);
    const mountedRef = React.useRef(true);
    const refreshingAllRef = React.useRef(false);
    const loadedForReportRef = React.useRef<string | null>(null);

    useEffect(() => {
      mountedRef.current = true;
      return () => {
        mountedRef.current = false;
        requestGenRef.current++;
      };
    }, []);

    const loadDetail = useCallback(
      async (force = false, tag = cacheTag) => {
        const gen = ++requestGenRef.current;
        setDetailLoading(true);
        try {
          const [dRes, hRes] = await Promise.allSettled([
            api.probeAiServiceDetail(serviceId, force),
            api.getEvalHistory(),
          ]);
          if (!mountedRef.current || requestGenRef.current !== gen) return;
          if (dRes.status === "fulfilled") setDetail({tag, report: dRes.value});
          else {
            loadedForReportRef.current = null;
            onNotify(formatError(dRes.reason));
          }
          if (hRes.status === "fulfilled") setHistory(hRes.value);
        } finally {
          if (mountedRef.current && requestGenRef.current === gen) {
            setDetailLoading(false);
          }
        }
      },
      [serviceId, cacheTag, onNotify],
    );

    useEffect(() => {
      if (!visible || !hydrated || refreshingAllRef.current || (!aiReport && (previousReport || evalRunning))) return;
      if (loadedForReportRef.current === cacheTag) return;
      loadedForReportRef.current = cacheTag;
      void loadDetail(false);
    }, [loadDetail, visible, hydrated, cacheTag, !!previousReport, evalRunning]);

    const handleRefreshAll = async () => {
      if (refreshingAllRef.current) return;
      refreshingAllRef.current = true;
      try {
        const report = await triggerGlobalEval();
        if (mountedRef.current && report) {
          loadedForReportRef.current = `${routeKeyRef.current}:${serviceId}:${report.generated_at}`;
          await loadDetail(true, loadedForReportRef.current);
        }
      } finally {
        refreshingAllRef.current = false;
      }
    };

    const runRepair = async (key: string, fn: () => Promise<void>) => {
      setRepairBusy(key);
      try {
        await fn();
      } catch (e) {
        onNotify(formatError(e));
      } finally {
        setRepairBusy(null);
      }
    };

    // Build concrete, evidence-backed problem diagnostics + real 1-click fixes
    const repairItems = useMemo(() => {
      const items: {
        id: string;
        severity: "error" | "warning" | "info";
        title: string;
        reason: string;
        actions: { label: string; primary?: boolean; onClick: () => void }[];
      }[] = [];

      if (aiReport && !aiReport.via_proxy) {
        items.push({
          id: "proxy-stopped",
          severity: "error",
          title: tr("代理内核未运行（当前仅检测本机直连网络）"),
          reason: tr("请先在概览或节点页启动 sing-box 代理，才能使用分流节点访问海外大模型服务。"),
          actions: [
            {
              label: tr("一键初始化 AI 开发网络"),
              primary: true,
              onClick: () =>
                void runRepair("init-ai", async () => {
                  const snap = await api.applyNetworkInitPreset("ai_dev");
                  onSnapshotUpdate?.(snap);
                  onNotify(tr("已保存「{0}」网络预设。", tr("AI 隐私开发栈")));
                }),
            },
          ],
        });
      }

      if (exitIp && svc && svc.region_supported === false) {
        items.push({
          id: "region-blocked",
          severity: "error",
          title: tr("当前出口地区 ({0}) 不受 {1} 支持", svc.exit_country_code ?? tr("受限"), meta.short),
          reason: tr("该主机的实测地区在受限列表中。请核对该服务的分流规则和实际连接。"),
          actions: [
            {
              label: tr("锁定四大 AI 核心分流"),
              onClick: () =>
                void runRepair("init-ai-region", async () => {
                  const snap = await api.applyNetworkInitPreset("ai_dev");
                  onSnapshotUpdate?.(snap);
                  onNotify(tr("已锁定 Claude / GPT / Gemini / Antigravity 走 AI 专用出站"));
                }),
            },
          ],
        });
      }

      const ipTypeCategory = classifyIpTypeCategory(svc?.ip_type);
      if (svc && (svc.cf_challenged || (exitIp && isHostingOrRiskType(svc.ip_type)))) {
        items.push({
          id: "waf-hosting",
          severity: svc.cf_challenged ? "error" : "warning",
          title: svc.cf_challenged
            ? tr("CF 挑战拦截")
            : ipTypeCategory === "conflict"
              ? tr("出口 IP 类型存在多源分歧（{0}）", statusLabel(svc.ip_type))
              : tr("出口 IP 属性为{0}", statusLabel(svc.ip_type)),
          reason: svc.cf_challenged
            ? tr("实测网页端返回 cf-mitigated: challenge，建议切换其他节点或通过链式代理对照复测。")
            : tr("数据中心或共享出口更易触发人机验证；可切换节点或通过链式代理组合中转与落地进行复测。"),
          actions: [
            {
              label: tr("配置链式代理"),
              onClick: onJumpToChainHardening,
            },
          ],
        });
      }

      if (detail?.leaks?.coverage && detail.leaks.udp_verdict === "error") {
        items.push({
          id: "udp-exposure",
          severity: "error",
          title: tr("请暂停登录并检查路由"),
          reason: statusLabel(detail.leaks.udp_summary),
          actions: [{ label: tr("详细排查"), onClick: onJumpToLeaksTab }],
        });
      }

      const avgEpMs = (() => {
        const ms = (svc?.endpoints ?? [])
          .filter((e) => e.reachable && e.latency_ms !== null)
          .map((e) => e.latency_ms as number);
        return ms.length > 0 ? Math.round(ms.reduce((a, b) => a + b, 0) / ms.length) : null;
      })();
      const hasUnreachable = (svc?.endpoints ?? []).some((e) => !e.reachable);
      if (hasUnreachable || (avgEpMs !== null && avgEpMs > 900)) {
        items.push({
          id: "latency-quic",
          severity: hasUnreachable ? "error" : "warning",
          title: hasUnreachable
            ? tr("{0} 存在核心端点连接超时", meta.short)
            : tr("{0} 链路延迟/抖动偏高（均值 {1} ms）", meta.short, avgEpMs ?? aiReport?.avg_latency_ms ?? "-"),
          reason:
            tr("跨境线路常对 UDP/443 QUIC 限速丢包，导致浏览器/客户端偶发卡顿与握手超时；阻断 QUIC 回落稳定 TLS/TCP 通常可明显改善。"),
          actions: [
            {
              label: tr("一键阻断 QUIC + 开启 TCP Fast Open"),
              primary: true,
              onClick: () =>
                void runRepair("fix-quic", async () => {
                  const snap = await api.applyNetworkHardening({
                    enableBlockQuic: true,
                    enableTcpFastOpen: true,
                  });
                  onSnapshotUpdate?.(snap);
                  onNotify(tr("已阻断 UDP/443 QUIC 并开启 TCP Fast Open"));
                }),
            },
          ],
        });
      }

      if (sameExitAsDefault && aiReport?.env_consistency.timezone_match === false) {
        items.push({
          id: "tz-mismatch",
          severity: "info",
          title: tr("本机时区与出口 IP 时区不一致"),
          reason: tr("本机 {0} vs 出口 {1}。API / CLI 编程调用无影响；如进行高敏网页注册/绑卡，建议选择相近时区（日本/新加坡/台湾）节点。", aiReport.env_consistency.local_timezone ?? "-", aiReport.env_consistency.exit_timezone ?? "-"),
          actions: [],
        });
      }

      return items;
    }, [language, aiReport, svc, detail, exitIp, sameExitAsDefault, meta.short, onJumpToChainHardening, onSnapshotUpdate, onNotify, onJumpToLeaksTab]);

    const dnsblCategories = useMemo(() => {
      const counts: Record<string, number> = {};
      for (const e of detail?.dnsbl ?? []) {
        counts[e.category] = (counts[e.category] ?? 0) + 1;
      }
      return Object.entries(counts);
    }, [detail?.dnsbl]);

    const filteredDnsbl = useMemo(() => {
      const list = detail?.dnsbl ?? [];
      if (dnsblFilter === "all") return list;
      return list.filter((e) => e.category === dnsblFilter);
    }, [detail?.dnsbl, dnsblFilter]);

    const serviceHistoryRows = useMemo(() => {
      const pts = history?.points ?? [];
      const seen: Array<{
        timestamp: string;
        ip: string | null;
        country: string | null;
        score: number;
        node: string | null;
      }> = [];
      for (let i = pts.length - 1; i >= 0 && seen.length < 8; i--) {
        const p = pts[i];
        const score =
          serviceId === "claude"
            ? p.claude_score
            : serviceId === "openai"
              ? p.gpt_score
              : serviceId === "gemini"
                ? p.gemini_score
                : p.antigravity_score;
        seen.push({
          timestamp: p.timestamp,
          ip: p.exit_ip ?? null,
          country: p.country_code,
          score,
          node: p.samples?.some(s => s.verified && s.service === serviceId) ? p.active_ai_node : null,
        });
      }
      return seen;
    }, [history, serviceId]);

    const score = svc?.score ?? 0;
    const tier = scoreTierShort(score);
    const exitCountryCode = exitIp ? svc?.exit_country_code : null;
    const supported = exitIp ? svc?.region_supported : null;
    const leaks = detail?.leaks?.coverage ? detail.leaks : null;
    const dnsObs = leaks?.dns_observations.find((d) => d.path === "proxy") ??
      leaks?.dns_observations[0];
    const stunObs = leaks?.stun_observations.find((s) => s.path === "proxy_socks5_udp") ??
      leaks?.stun_observations[0];

    return (
      <div className="space-y-5">
        {/* Top Drill-Down Header + 4-Model Segmented Switcher */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <button
              type="button"
              onClick={onBack}
              className="hig-bezel inline-flex h-7 items-center gap-1 rounded-lg px-2.5 text-[11.5px] font-medium text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              {tr("返回")}
            </button>
            <div className="flex items-center gap-2">
              {meta.icon}
              <h2 className="text-[16px] font-semibold tracking-[-0.015em]">
                {meta.title}{tr(" 风险与修复详情")}
              </h2>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div
              role="tablist"
              aria-label={tr("切换大模型")}
              className="inline-flex rounded-lg bg-black/6 p-0.5 text-[11.5px] dark:bg-white/8"
            >
              {SERVICE_IDS.map((id) => (
                <button
                  key={id}
                  type="button"
                  role="tab"
                  aria-selected={serviceId === id}
                  onClick={() => onSelectService(id)}
                  className={`rounded-md px-2.5 py-1 font-medium transition ${
                    serviceId === id
                      ? "bg-[var(--ds-surface-elevated)] text-[var(--ds-text-primary)] shadow-2xs"
                      : "text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
                  }`}
                >
                  {SERVICE_META[id].short}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={onToggleHideIp}
              className="hig-bezel inline-flex h-7 items-center gap-1.5 rounded-lg px-2.5 text-[11px] font-medium text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
            >
              {hideIp ? <EyeOff className="h-3.5 w-3.5 text-[var(--ds-accent)]" /> : <Eye className="h-3.5 w-3.5" />}
              {hideIp ? tr("IP 已脱敏") : tr("隐藏 IP")}
            </button>

            <button
              type="button"
              disabled={evalRunning || detailLoading}
              onClick={() => void handleRefreshAll()}
              className="inline-flex h-7 items-center gap-1.5 rounded-full bg-[var(--ds-accent)] px-3.5 text-[11.5px] font-medium text-[var(--ds-on-accent)] transition hover:opacity-90 disabled:opacity-50"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${evalRunning || detailLoading ? "animate-spin" : ""}`}
              />
              {evalRunning || detailLoading ? tr("深度检测中...") : tr("重新检测")}
            </button>
          </div>
        </div>

        <p className="-mt-2 text-[11.5px] text-[var(--ds-text-secondary)]">{meta.subtitle}</p>

        {/* ① Three-Exit Comparison Strip */}
        <div className="grid grid-cols-1 gap-3 @min-[760px]:grid-cols-3">
          <div className="hig-card rounded-2xl p-4">
            <div className="flex items-center gap-1.5 text-[10.5px] font-semibold uppercase tracking-wide text-[var(--ds-text-secondary)]">
              <Globe className="h-3.5 w-3.5" />
              {tr("本机直连出口 (Direct)")}
            </div>
            <div className="mono mt-2 flex items-center gap-2 text-[16px] font-bold tracking-tight">
              <span>{countryFlag(aiReport?.direct_exit?.country_code)}</span>
              <span className="truncate">
                {aiReport?.direct_exit
                  ? maskIp(aiReport.direct_exit.ip, hideIp)
                  : aiReport?.via_proxy
                    ? tr("无直连对照结果")
                    : maskIp(undefined, hideIp)}
              </span>
            </div>
            <div className="mt-1 truncate text-[11px] text-[var(--ds-text-secondary)]">
              {[aiReport?.direct_exit?.country, aiReport?.direct_exit?.city, aiReport?.direct_exit?.org]
                .filter(Boolean)
                .join(" · ") ||
                (aiReport?.via_proxy && !aiReport?.direct_exit
                  ? tr("直连对照未执行或查询失败")
                  : tr("未检测到直连归属"))}
            </div>
          </div>

          <div className="hig-card rounded-2xl p-4">
            <div className="flex items-center justify-between gap-2 text-[10.5px] font-semibold uppercase tracking-wide text-[var(--ds-text-secondary)]">
              <span className="flex items-center gap-1.5">
                <Cloud className="h-3.5 w-3.5 text-[var(--ds-amber)]" />
                {tr("通用出口参考")}
              </span>
              {aiReport?.cloudflare_colo && (
                <span className="mono text-[10px] text-[var(--ds-accent)]">
                  CF {aiReport.cloudflare_colo}
                </span>
              )}
            </div>
            <div className="mono mt-2 flex items-center gap-2 text-[16px] font-bold tracking-tight">
              <span>{countryFlag(aiReport?.exit_geo?.country_code)}</span>
              <span className="truncate">{maskIp(aiReport?.exit_geo?.ip, hideIp)}</span>
            </div>
            <div className="mt-1 truncate text-[11px] text-[var(--ds-text-secondary)]">
              {[aiReport?.exit_geo?.country, aiReport?.exit_geo?.city, aiReport?.exit_geo?.org]
                .filter(Boolean)
                .join(" · ") || tr("未探测到边缘出口")}
            </div>
          </div>

          <div className="hig-card rounded-2xl p-4">
            <div className="flex items-center justify-between gap-2 text-[10.5px] font-semibold uppercase tracking-wide text-[var(--ds-text-secondary)]">
              <span className="flex items-center gap-1.5">
                {meta.icon}
                {trace?.host ?? meta.short} · {tr("出口实测")}
              </span>
              {exitIp && aiReport?.direct_exit?.ip && (
                <span
                  className={`rounded-full px-1.5 py-0.5 text-[9.5px] font-medium ${
                    exitIp !== aiReport.direct_exit.ip
                      ? "bg-[var(--ds-green)]/14 text-[var(--ds-green)]"
                      : "bg-[var(--ds-amber)]/15 text-[var(--ds-amber)]"
                  }`}
                >
                  {exitIp !== aiReport.direct_exit.ip ? tr("与直连不同") : tr("与直连相同")}
                </span>
              )}
            </div>
            <div className="mono mt-2 flex items-center gap-2 text-[16px] font-bold tracking-tight">
              {exitIp ? <>
                <span>{countryFlag(exitCountryCode)}</span>
                <button
                  type="button"
                  onClick={() => onJumpToIpIntel(exitIp)}
                  className="truncate text-left hover:text-[var(--ds-accent)]"
                  title={tr("点击前往 IP 情报页深入查询")}
                >
                  {maskIp(exitIp, hideIp)}
                </button>
              </> : <span className="text-[var(--ds-text-secondary)]">{tr("出口未确认")}</span>}
            </div>
            <div className="mt-1 truncate text-[11px] text-[var(--ds-text-secondary)]">
              {exitIp ? [
                svcCountry,
                exitIp && svc?.exit_colo ? `CF ${svc.exit_colo}` : null,
                svcOrg,
              ]
                .filter(Boolean)
                .join(" · ") || "—" : tr(missingExitReason(svc))}
            </div>
            {trace && <div className="mt-1 text-[11px] text-[var(--ds-text-secondary)]">
              {[
                addressFamilyLabel(trace.address_family) ?? (exitIp && (exitIp.includes(":") ? "IPv6" : "IPv4")),
                formatRelativeTime(trace.checked_at),
                tr("仅代表该主机"),
              ].filter(Boolean).join(" · ")}
            </div>}
          </div>
        </div>

        {/* ② Trust Score Rainbow Gauge + IP Attributes + Security Matrix (3 Columns) */}
        <div className="grid grid-cols-1 gap-3 @min-[760px]:grid-cols-3">
          {/* Trust Score Card */}
          <div className="hig-card flex flex-col justify-between rounded-2xl p-4">
            <div>
              <div className="text-[10.5px] font-semibold uppercase tracking-wide text-[var(--ds-text-secondary)]">
                {meta.short}{tr(" 信任评分 (Trust Score)")}
              </div>
              <div className="mt-3 flex items-center justify-center gap-2.5">
                <span className={`mono text-4xl font-bold tracking-tight ${scoreTone(score)}`}>
                  {svc ? score : "--"}
                </span>
                {svc && (
                  <span className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${tier.cls}`}>
                    {tier.label}
                  </span>
                )}
              </div>
              <div className="mt-1 text-center text-[11px] text-[var(--ds-text-secondary)]">
                {statusLabel(svc?.score_label ?? tr("等待实证检测完成..."))}
              </div>

              {/* Rainbow Risk Gradient Gauge */}
              <div className="mt-4">
                <div className="relative h-2 w-full rounded-full bg-gradient-to-r from-[#ff453a] via-[#ff9f0a] to-[#30d158]">
                  <div
                    className="absolute top-1/2 h-4 w-1.5 -translate-x-1/2 -translate-y-1/2 rounded-full bg-white shadow-[0_0_6px_rgba(0,0,0,0.45)] transition-all duration-300"
                    style={{ left: `${Math.max(2, Math.min(98, score))}%` }}
                  />
                </div>
                <div className="mono mt-1.5 flex justify-between text-[9.5px] text-[var(--ds-text-secondary)]">
                  <span>{tr("0 高危")}</span>
                  <span>25</span>
                  <span>50</span>
                  <span>75</span>
                  <span>{tr("100 可信")}</span>
                </div>
              </div>

              {/* Transparent Deduction Breakdown */}
              {svc?.breakdown && (
                <div className="mt-3 flex flex-wrap items-center justify-center gap-1.5 text-[10px]">
                  <span className="mono rounded-md bg-black/5 px-1.5 py-0.5 text-[var(--ds-text-secondary)] dark:bg-white/8">
                    IP {visibleIpScore(svc) ?? "—"}
                  </span>
                  <span className="mono rounded-md bg-black/5 px-1.5 py-0.5 text-[var(--ds-text-secondary)] dark:bg-white/8">
                    {tr("门禁 ")}{svc.breakdown.gate_waf_score}
                  </span>
                  <span className="mono rounded-md bg-black/5 px-1.5 py-0.5 text-[var(--ds-text-secondary)] dark:bg-white/8">
                    {tr("链路 ")}{svc.breakdown.link_quality_score}
                  </span>
                </div>
              )}
            </div>

            <div className="mt-3 space-y-1.5 border-t border-[var(--ds-separator)] pt-3">
              <div className="flex items-center justify-between text-[11.5px]">
                <span className="text-[var(--ds-text-secondary)]">{meta.short}{tr(" 支持地区")}</span>
                <span
                  className={`rounded-full px-2 py-0.5 text-[10.5px] font-medium ${
                    supported === true
                      ? "bg-[var(--ds-green)]/14 text-[var(--ds-green)]"
                      : supported === false
                        ? "bg-[var(--ds-red)]/14 text-[var(--ds-red)]"
                        : "bg-black/6 text-[var(--ds-text-secondary)] dark:bg-white/10"
                  }`}
                >
                  {supported === true
                    ? tr("正常支持")
                    : supported === false
                      ? tr("地区受限")
                      : tr("待确认")}
                </span>
              </div>
              {svc?.breakdown && svc.breakdown.deductions.length > 0 && (
                <div className="flex flex-wrap gap-1 pt-1">
                  {svc.breakdown.deductions.map((d, i) => (
                    <span
                      key={i}
                      className="mono rounded bg-[var(--ds-red)]/10 px-1.5 py-0.5 text-[9.5px] text-[var(--ds-red)]"
                    >
                      {d}
                    </span>
                  ))}
                </div>
              )}
            </div>
          </div>

          {exitIp ? <>
          {/* IP Attributes & Native/Broadcast Card */}
          <div className="hig-card rounded-2xl p-4 text-[12px]">
            <div className="text-[10.5px] font-semibold uppercase tracking-wide text-[var(--ds-text-secondary)]">
              {meta.short}{tr(" 出口 IP 属性")}
            </div>
            <div className="mt-2.5 divide-y divide-[var(--ds-separator)] text-[11.5px]">
              <div className="flex items-center justify-between gap-2 py-1.5">
                <span className="text-[var(--ds-text-secondary)]">{tr("地区 / 城市")}</span>
                <span className="truncate font-medium">
                  {[svcCountry, svcCity]
                    .filter(Boolean)
                    .join(" · ") || "-"}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2 py-1.5">
                <span className="text-[var(--ds-text-secondary)]">{tr("IP 原生性")}</span>
                {detail?.ip_native === true ? (
                  <span className="rounded-full bg-[var(--ds-green)]/14 px-2 py-0.5 text-[10.5px] font-medium text-[var(--ds-green)]">
                    {tr("原生 IP (")}{detail.rdap_country})
                  </span>
                ) : detail?.ip_native === false ? (
                  <span className="rounded-full bg-[var(--ds-amber)]/15 px-2 py-0.5 text-[10.5px] font-medium text-[var(--ds-amber)]">
                    {tr("广播 IP (注册国 ")}{detail.rdap_country})
                  </span>
                ) : (
                  <span className="text-[var(--ds-text-secondary)]">
                    {detailLoading ? tr("校验中...") : tr("待确认")}
                  </span>
                )}
              </div>
              <div className="flex items-center justify-between gap-2 py-1.5">
                <span className="text-[var(--ds-text-secondary)]">{tr("IP 属性")}</span>
                <span
                  className={`rounded-full px-2 py-0.5 text-[10.5px] font-medium ${
                    ipTypeTone(svc?.ip_type) === "green"
                      ? "bg-[var(--ds-green)]/14 text-[var(--ds-green)]"
                      : ipTypeTone(svc?.ip_type) === "amber"
                        ? "bg-[var(--ds-amber)]/15 text-[var(--ds-amber)]"
                        : ipTypeTone(svc?.ip_type) === "red"
                          ? "bg-[var(--ds-red)]/14 text-[var(--ds-red)]"
                          : "bg-black/6 text-[var(--ds-text-secondary)] dark:bg-white/10"
                  }`}
                >
                  {statusLabel(svc?.ip_type || "类型未知")}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2 py-1.5">
                <span className="text-[var(--ds-text-secondary)]">ASN / RIR</span>
                <span className="mono truncate">
                  {svcAsn ?? "-"}
                  {detail?.rdap_rir ? ` · ${detail.rdap_rir}` : ""}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2 py-1.5">
                <span className="shrink-0 text-[var(--ds-text-secondary)]">{tr("运营商")}</span>
                <span className="truncate font-medium" title={svcOrg ?? undefined}>
                  {svcOrg ?? "-"}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2 py-1.5">
                <span className="shrink-0 text-[var(--ds-text-secondary)]">RPKI / PTR</span>
                <span className="mono truncate text-[10.5px]" title={ptr}>
                  {detail?.rpki_status || detail?.bgp_topology?.rpki_state
                    ? tr(
                        rpkiLabelKey(
                          normalizeRpkiState(
                            detail?.rpki_status,
                            detail?.bgp_topology?.rpki_state,
                          ),
                        ),
                      )
                    : "-"}
                  {ptr ? ` · ${ptr}` : ""}
                </span>
              </div>
              {(() => {
                const activeEv = detail?.exit_evidence ?? svc?.exit_evidence ?? null;
                const cov = extractCoverageParts(activeEv?.coverage);
                const regDiff = registrationDiffInfo(activeEv);
                const priorUnconfirmed = priorRiskUnconfirmedSources(svc?.exit_evidence ?? activeEv);
                const conflict = hasEvidenceConflict(activeEv) || hasEvidenceConflict(svc?.exit_evidence);
                if (!cov && !regDiff && !activeEv?.stale && !priorUnconfirmed && !conflict) return null;
                return (
                  <div className="space-y-1 py-1.5 text-[10.5px] text-[var(--ds-text-secondary)]">
                    {cov && (
                      <div className="flex flex-wrap items-center justify-between gap-1">
                        <span>{tr("证据覆盖")}</span>
                        <span className="mono">
                          {tr("已应答 {0}/{1}", cov.answered, cov.total)}
                          {cov.timeout > 0 ? tr(" · 超时 {0}", cov.timeout) : ""}
                          {cov.failed - cov.timeout > 0 ? tr(" · 失败 {0}", cov.failed - cov.timeout) : ""}
                        </span>
                      </div>
                    )}
                    {regDiff && (
                      <div className="text-[10px]">
                        {tr("部署地 {0} 与注册地 {1} 不同（仅作归属说明，不构成漂移）", regDiff.observed, regDiff.registered)}
                      </div>
                    )}
                    {priorUnconfirmed && (
                      <div className="text-[10px] font-medium text-[var(--ds-amber)]">
                        {tr("上次命中，本次未能确认")}
                        {priorUnconfirmed.length > 0 ? ` (${priorUnconfirmed.join(", ")})` : ""}
                      </div>
                    )}
                    {conflict && (
                      <div className="text-[10px] text-[var(--ds-amber)]">
                        {tr("多源结论存在分歧，请核对下方来源")}
                      </div>
                    )}
                    {activeEv?.stale && (
                      <div className="text-[10px] text-[var(--ds-amber)]">
                        {tr("历史证据已过期，仅供参考")}
                      </div>
                    )}
                  </div>
                );
              })()}
            </div>
          </div>

          {/* Security Risk Card */}
          <div className="hig-card rounded-2xl p-4 text-[12px]">
            <div className="text-[10.5px] font-semibold uppercase tracking-wide text-[var(--ds-text-secondary)]">
              {meta.short}{tr(" 出口 IP 安全检测")}
            </div>
            <div className="mt-2.5 divide-y divide-[var(--ds-separator)] text-[11.5px]">
              <div className="flex items-center justify-between py-1.5">
                <span className="text-[var(--ds-text-secondary)]">{tr("VPN / 公开代理")}</span>
                <span
                  className={`rounded-full px-2 py-0.5 text-[10.5px] font-medium ${
                    proxyDetectionState(svc?.ip_type) === "detected"
                      ? "bg-[var(--ds-red)]/14 text-[var(--ds-red)]"
                      : proxyDetectionState(svc?.ip_type) === "unknown"
                        ? "bg-black/6 text-[var(--ds-text-secondary)] dark:bg-white/10"
                        : "bg-[var(--ds-green)]/14 text-[var(--ds-green)]"
                  }`}
                >
                  {proxyDetectionState(svc?.ip_type) === "detected"
                    ? tr("已检出")
                    : proxyDetectionState(svc?.ip_type) === "unknown"
                      ? tr("待确认")
                      : tr("未检测到")}
                </span>
              </div>
              <div className="flex items-center justify-between py-1.5">
                <span className="text-[var(--ds-text-secondary)]">{tr("Tor 退出节点")}</span>
                <span
                  className={`rounded-full px-2 py-0.5 text-[10.5px] font-medium ${
                    torDetected
                      ? "bg-[var(--ds-red)]/14 text-[var(--ds-red)]"
                      : torChecked
                        ? "bg-[var(--ds-green)]/14 text-[var(--ds-green)]"
                        : "bg-black/6 text-[var(--ds-text-secondary)] dark:bg-white/10"
                  }`}
                >
                  {torDetected
                    ? tr("命中 Tor")
                    : torChecked
                      ? tr("未检测到")
                      : dnsblDeferred
                        ? dnsblDisabledReason === "external_intel_disabled"
                          ? tr("未启用外部情报")
                          : tr("待深度检测")
                        : tr("待确认")}
                </span>
              </div>
              <div className="flex items-center justify-between py-1.5">
                <span className="text-[var(--ds-text-secondary)]">Cloudflare WAF</span>
                <span
                  className={`rounded-full px-2 py-0.5 text-[10.5px] font-medium ${
                    svc?.cf_challenged
                      ? "bg-[var(--ds-amber)]/15 text-[var(--ds-amber)]"
                      : anyEndpointReachable
                        ? "bg-[var(--ds-green)]/14 text-[var(--ds-green)]"
                        : "bg-black/6 text-[var(--ds-text-secondary)] dark:bg-white/10"
                  }`}
                >
                  {svc?.cf_challenged
                    ? tr("触发人机挑战")
                    : anyEndpointReachable
                      ? tr("直接放行")
                      : tr("待确认")}
                </span>
              </div>
              <div className="flex items-center justify-between py-1.5">
                <span className="text-[var(--ds-text-secondary)]">{tr("ProxyCheck 风险分")}</span>
                <span
                  className={`mono rounded-full px-2 py-0.5 text-[10.5px] font-medium ${
                    svc?.risk_source_score == null
                      ? "bg-black/6 text-[var(--ds-text-secondary)] dark:bg-white/10"
                      : svc.risk_source_score >= 66
                        ? "bg-[var(--ds-red)]/14 text-[var(--ds-red)]"
                        : svc.risk_source_score >= 33
                          ? "bg-[var(--ds-amber)]/15 text-[var(--ds-amber)]"
                          : "bg-[var(--ds-green)]/14 text-[var(--ds-green)]"
                  }`}
                >
                  {svc?.risk_source_score !== null && svc?.risk_source_score !== undefined
                    ? `Risk ${svc.risk_source_score}/100${svc.subnet_devices ? tr(" · 邻居 {0}", svc.subnet_devices) : ""}`
                    : tr("未返回")}
                </span>
              </div>
              <div className="flex items-center justify-between py-1.5">
                <span className="text-[var(--ds-text-secondary)]">{tr("全球黑名单 (DNSBL)")}</span>
                <span
                  className={`mono rounded-full px-2 py-0.5 text-[10.5px] font-medium ${
                    dnsblHits > 0
                      ? "bg-[var(--ds-red)]/14 text-[var(--ds-red)]"
                      : !dnsblApplicable || dnsblDeferred
                        ? "bg-black/6 text-[var(--ds-text-secondary)] dark:bg-white/10"
                        : incomplete
                          ? "bg-[var(--ds-amber)]/15 text-[var(--ds-amber)]"
                          : "bg-[var(--ds-green)]/14 text-[var(--ds-green)]"
                  }`}
                >
                  {dnsblHits > 0
                    ? tr("命中 {0} 项", dnsblHits)
                    : !dnsblApplicable
                      ? !dnsblIsIpv4
                        ? tr("不适用 (IPv6)")
                        : tr("待确认")
                      : dnsblDeferred
                        ? dnsblDisabledReason === "external_intel_disabled"
                          ? tr("未启用外部情报")
                          : tr("待深度检测")
                        : incomplete
                          ? tr("检查未完成")
                          : tr("0/{0} 纯净", dnsblAnswers)}
                </span>
              </div>
              <div className="flex items-center justify-between py-1.5">
                <span className="text-[var(--ds-text-secondary)]">{tr("滥用记录 (BYOK)")}</span>
                <span
                  className={`rounded-full px-2 py-0.5 text-[10.5px] font-medium ${
                    svcIpapiAbuser || (svcAbuseConfidence ?? 0) >= 15
                      ? "bg-[var(--ds-red)]/14 text-[var(--ds-red)]"
                      : svcIpapiAbuser === false ||
                          (svcAbuseConfidence !== null && svcAbuseConfidence !== undefined)
                        ? "bg-[var(--ds-green)]/14 text-[var(--ds-green)]"
                        : "bg-black/6 text-[var(--ds-text-secondary)] dark:bg-white/10"
                  }`}
                >
                  {svcIpapiAbuser
                    ? tr("ipapi 滥用标记")
                    : svcAbuseConfidence !== null &&
                        svcAbuseConfidence !== undefined
                      ? `AbuseIPDB ${svcAbuseConfidence}%`
                      : svcIpapiAbuser === false ? tr("无记录") : tr("待确认")}
                </span>
              </div>
            </div>
          </div>
          </> : <div className="hig-card flex flex-col justify-center gap-1 rounded-2xl p-5 @min-[760px]:col-span-2">
            <div className="text-[13px] font-semibold">{tr("出口未确认")}</div>
            <p className="text-[12px] text-[var(--ds-text-secondary)]">
              {tr("缺少独立出口样本，无法判断该服务的 IP 属性和信誉。仍可查看下方各主机的连接结果。")}
            </p>
          </div>}
        </div>

        {/* ③ Actionable Root-Cause & One-Click Repair Card (NodalRoute Core Advantage) */}
        <div className="hig-card overflow-hidden rounded-2xl">
          <div className="flex items-center justify-between border-b border-[var(--ds-separator)] px-4 py-3">
            <div className="flex items-center gap-2">
              <Wrench className="h-4 w-4 text-[var(--ds-accent)]" />
              <span className="text-[13px] font-semibold">{tr("根因诊断与一键修复方案")}</span>
            </div>
            <span className="text-[11px] text-[var(--ds-text-secondary)]">
              {repairItems.length > 0
                ? tr("发现 {0} 项可优化点", repairItems.length)
                : tr("暂无修复建议")}
            </span>
          </div>

          {repairItems.length === 0 ? (
            <div className="flex items-center gap-2.5 px-4 py-4 text-[12px] text-[var(--ds-green)]">
              <CheckCircle2 className="h-4 w-4 shrink-0" />
              <span>{tr("本次检测未发现需要调整的设置。")}</span>
            </div>
          ) : (
            <div className="divide-y divide-[var(--ds-separator)]">
              {repairItems.map((item) => (
                <div
                  key={item.id}
                  className="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5"
                >
                  <div className="flex min-w-0 flex-1 items-start gap-2.5">
                    {item.severity === "error" ? (
                      <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-[var(--ds-red)]" />
                    ) : item.severity === "warning" ? (
                      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[var(--ds-amber)]" />
                    ) : (
                      <Zap className="mt-0.5 h-4 w-4 shrink-0 text-[var(--ds-accent)]" />
                    )}
                    <div className="min-w-0">
                      <div className="text-[12.5px] font-semibold">{item.title}</div>
                      <p className="mt-0.5 text-[11.5px] leading-relaxed text-[var(--ds-text-secondary)]">
                        {item.reason}
                      </p>
                    </div>
                  </div>
                  {item.actions.length > 0 && (
                    <div className="flex shrink-0 flex-wrap items-center gap-2">
                      {item.actions.map((act) => (
                        <button
                          key={act.label}
                          type="button"
                          disabled={repairBusy !== null}
                          onClick={act.onClick}
                          className={
                            act.primary
                              ? "inline-flex h-7 items-center gap-1 rounded-full bg-[var(--ds-accent)] px-3 text-[11.5px] font-medium text-[var(--ds-on-accent)] transition hover:opacity-90 disabled:opacity-50"
                              : "hig-bezel inline-flex h-7 items-center gap-1 rounded-full px-3 text-[11.5px] font-medium disabled:opacity-50"
                          }
                        >
                          <Link2 className="h-3 w-3" />
                          {act.label}
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>

        {/* ④ Availability · DNS Leak · UDP/STUN Leak (3 Columns) */}
        <div className="grid grid-cols-1 gap-3 @min-[760px]:grid-cols-3">
          {/* Endpoint Availability */}
          <div className="hig-card rounded-2xl p-4 text-[12px]">
            <div className="flex items-center justify-between">
              <span className="text-[10.5px] font-semibold uppercase tracking-wide text-[var(--ds-text-secondary)]">
                {meta.short}{tr(" 可用性检测")}
              </span>
              <button
                type="button"
                disabled={evalRunning}
                onClick={() => void triggerGlobalEval()}
                className="hig-bezel rounded-md px-2 py-0.5 text-[10.5px] font-medium disabled:opacity-45"
              >
                {tr("刷新")}
              </button>
            </div>
            <div className="mt-2.5 divide-y divide-[var(--ds-separator)] text-[11.5px]">
              {(svc?.endpoints ?? []).map((ep) => {
                const badge = !ep.reachable
                  ? { txt: tr("超时"), cls: "bg-[var(--ds-red)]/14 text-[var(--ds-red)]" }
                  : ep.cf_mitigated
                    ? { txt: "WAF", cls: "bg-[var(--ds-amber)]/15 text-[var(--ds-amber)]" }
                    : ep.geo_blocked
                      ? { txt: tr("拒访"), cls: "bg-[var(--ds-red)]/14 text-[var(--ds-red)]" }
                      : (ep.latency_ms ?? 0) > 800
                        ? { txt: tr("较慢"), cls: "bg-[var(--ds-amber)]/15 text-[var(--ds-amber)]" }
                        : { txt: tr("正常"), cls: "bg-[var(--ds-green)]/14 text-[var(--ds-green)]" };
                return (
                  <div key={ep.host} className="flex items-center justify-between gap-2 py-1.5">
                    <span className="mono truncate text-[11px]" title={`${ep.name} (${ep.host})`}>
                      {ep.host}
                    </span>
                    <div className="flex shrink-0 items-center gap-1.5">
                      <span className={`rounded-full px-1.5 py-0.5 text-[10px] font-medium ${badge.cls}`}>
                        {badge.txt}
                      </span>
                      <span className="mono w-12 text-right text-[11px] text-[var(--ds-text-secondary)]">
                        {ep.latency_ms !== null ? `${ep.latency_ms}ms` : "-"}
                      </span>
                    </div>
                  </div>
                );
              })}
              <div className="flex items-center justify-between gap-2 py-1.5">
                <span className="text-[var(--ds-text-secondary)]">{tr("官方服务状态")}</span>
                <span
                  className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
                    svc?.official_indicator === "none"
                      ? "bg-[var(--ds-green)]/14 text-[var(--ds-green)]"
                      : "bg-[var(--ds-amber)]/15 text-[var(--ds-amber)]"
                  }`}
                >
                  {svc?.official_indicator && svc.official_indicator !== "unknown" ? statusLabel(svc.official_status || tr("状态未知")) : tr("状态未知")}
                </span>
              </div>
            </div>
          </div>

          {/* DNS Leak Card */}
          <div className="hig-card rounded-2xl p-4 text-[12px]">
            <div className="flex items-center justify-between">
              <span className="text-[10.5px] font-semibold uppercase tracking-wide text-[var(--ds-text-secondary)]">
                {tr("通用网络 · DNS 泄露检测")}
              </span>
              <button
                type="button"
                onClick={onJumpToLeaksTab}
                className="hig-bezel rounded-md px-2 py-0.5 text-[10.5px] font-medium"
              >
                {tr("详细排查")}
              </button>
            </div>
            <div className="mt-2.5 divide-y divide-[var(--ds-separator)] text-[11.5px]">
              <div className="flex items-center justify-between py-1.5">
                <span className="text-[var(--ds-text-secondary)]">{tr("状态")}</span>
                <span
                  className={`rounded-full px-2 py-0.5 text-[10.5px] font-medium ${
                    leaks?.dns_verdict === "ok"
                      ? "bg-[var(--ds-green)]/14 text-[var(--ds-green)]"
                      : leaks?.dns_verdict === "error"
                        ? "bg-[var(--ds-red)]/14 text-[var(--ds-red)]"
                        : "bg-[var(--ds-amber)]/15 text-[var(--ds-amber)]"
                  }`}
                >
                  {leaks
                    ? leaks.dns_verdict === "ok"
                      ? tr("已有样本")
                      : tr("需浏览器复核")
                    : detailLoading
                      ? tr("探测中...")
                      : tr("待测")}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2 py-1.5">
                <span className="text-[var(--ds-text-secondary)]">{tr("DNS 出口")}</span>
                <span className="mono truncate font-medium">
                  {dnsObs ? maskIp(dnsObs.resolver_ip, hideIp) : "-"}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2 py-1.5">
                <span className="shrink-0 text-[var(--ds-text-secondary)]">{tr("解析商")}</span>
                <span className="truncate text-[var(--ds-text-secondary)]">
                  {dnsObs?.geo ?? maskIp(leaks?.system_dns_servers[0], hideIp)}
                </span>
              </div>
            </div>
          </div>

          {/* UDP / STUN Leak Card */}
          <div className="hig-card rounded-2xl p-4 text-[12px]">
            <div className="flex items-center justify-between">
              <span className="text-[10.5px] font-semibold uppercase tracking-wide text-[var(--ds-text-secondary)]">
                {tr("通用网络 · UDP / STUN 泄露检测")}
              </span>
              <button
                type="button"
                onClick={onJumpToLeaksTab}
                className="hig-bezel rounded-md px-2 py-0.5 text-[10.5px] font-medium"
              >
                {tr("深度查询")}
              </button>
            </div>
            <div className="mt-2.5 divide-y divide-[var(--ds-separator)] text-[11.5px]">
              <div className="flex items-center justify-between py-1.5">
                <span className="text-[var(--ds-text-secondary)]">{tr("状态")}</span>
                <span
                  className={`rounded-full px-2 py-0.5 text-[10.5px] font-medium ${
                    leaks?.udp_verdict === "ok"
                      ? "bg-[var(--ds-green)]/14 text-[var(--ds-green)]"
                      : leaks?.udp_verdict === "error"
                        ? "bg-[var(--ds-red)]/14 text-[var(--ds-red)]"
                        : "bg-[var(--ds-amber)]/15 text-[var(--ds-amber)]"
                  }`}
                >
                  {leaks
                    ? leaks.udp_verdict === "ok"
                      ? tr("已有样本")
                      : leaks.udp_verdict === "error" ? tr("本机地址已暴露") : tr("需浏览器复核")
                    : detailLoading
                      ? tr("探测中...")
                      : tr("待测")}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2 py-1.5">
                <span className="text-[var(--ds-text-secondary)]">{tr("UDP 映射出口")}</span>
                <span className="mono truncate font-medium">
                  {stunObs?.mapped_ip ? maskIp(stunObs.mapped_ip, hideIp) : "-"}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2 py-1.5">
                <span className="shrink-0 text-[var(--ds-text-secondary)]">{tr("STUN 通道")}</span>
                <span className="mono truncate text-[var(--ds-text-secondary)]">
                  {stunObs?.ok
                    ? `${stunObs.server}${stunObs.latency_ms ? ` · ${stunObs.latency_ms}ms` : ""}`
                    : stunObs?.error ?? "-"}
                </span>
              </div>
            </div>
          </div>
        </div>

        {/* ⑤ Deep Protocol Intel: BGP Upstream Topology + 13-Source DNSBL Matrix + Multi-Source Geo */}
        {detail?.bgp_topology && (
          <div className="hig-card rounded-2xl p-4">
            <BgpTopologyGraph topology={detail.bgp_topology} hideIp={hideIp} />
          </div>
        )}

        {/* 13-Source Global DNSBL Matrix */}
        {detail && detail.dnsbl.length > 0 && (
          <div className="hig-card rounded-2xl p-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="text-[13px] font-semibold">{tr("全球威胁与垃圾邮件黑名单 (DNSBL)")}</div>
                <div className="mt-1.5 flex flex-wrap gap-1.5">
                  <button
                    type="button"
                    onClick={() => setDnsblFilter("all")}
                    className={`rounded-full px-2.5 py-0.5 text-[11px] font-medium transition ${
                      dnsblFilter === "all"
                        ? "bg-[var(--ds-accent)] text-[var(--ds-on-accent)]"
                        : "bg-black/5 text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)] dark:bg-white/8"
                    }`}
                  >
                    {tr("全部 (")}{detail.dnsbl.length})
                  </button>
                  {dnsblCategories.map(([cat, count]) => (
                    <button
                      key={cat}
                      type="button"
                      onClick={() => setDnsblFilter(cat)}
                      className={`rounded-full px-2.5 py-0.5 text-[11px] font-medium transition ${
                        dnsblFilter === cat
                          ? "bg-[var(--ds-accent)] text-[var(--ds-on-accent)]"
                          : "bg-black/5 text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)] dark:bg-white/8"
                      }`}
                    >
                      {statusLabel(cat)} ({count})
                    </button>
                  ))}
                </div>
              </div>

              <div className="flex items-center gap-2 text-center">
                <div className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/75 px-3 py-1.5">
                  <div className="mono text-[14px] font-bold">{detail.dnsbl_total_count}/{detail.dnsbl.length}</div>
                  <div className="text-[9.5px] text-[var(--ds-text-secondary)]">{tr("检测源")}</div>
                </div>
                <div className="rounded-xl border border-[var(--ds-green)]/30 bg-[var(--ds-green)]/10 px-3 py-1.5">
                  <div className="mono text-[14px] font-bold text-[var(--ds-green)]">
                    {Math.max(0, detail.dnsbl_total_count - detail.dnsbl_listed_count)}
                  </div>
                  <div className="text-[9.5px] text-[var(--ds-green)]">{tr("纯净")}</div>
                </div>
                <div className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/75 px-3 py-1.5">
                  <div
                    className={`mono text-[14px] font-bold ${
                      detail.dnsbl_listed_count > 0 ? "text-[var(--ds-red)]" : ""
                    }`}
                  >
                    {detail.dnsbl_listed_count}
                  </div>
                  <div className="text-[9.5px] text-[var(--ds-text-secondary)]">{tr("黑名单")}</div>
                </div>
              </div>
            </div>

            <div className="mt-3 grid grid-cols-1 gap-2 @min-[560px]:grid-cols-2 @min-[840px]:grid-cols-3">
              {filteredDnsbl.map((entry) => (
                <div
                  key={entry.zone}
                  className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/75 px-3 py-2.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-[12px] font-semibold">{entry.name}</span>
                    <span
                      className={`shrink-0 rounded-full px-2 py-0.5 text-[10px] font-medium ${
                        entry.listed
                          ? "bg-[var(--ds-red)]/14 text-[var(--ds-red)]"
                          : entry.error
                            ? "bg-[var(--ds-amber)]/15 text-[var(--ds-amber)]"
                            : "bg-[var(--ds-green)]/14 text-[var(--ds-green)]"
                      }`}
                    >
                      {entry.listed ? tr("命中") : entry.error ? tr("检查未完成") : tr("纯净")}
                    </span>
                  </div>
                  <div className="mono mt-0.5 truncate text-[10px] text-[var(--ds-text-secondary)]">
                    {entry.zone}
                  </div>
                  <div className="mt-1.5 flex items-center justify-between text-[10px] text-[var(--ds-text-secondary)]">
                    <span className="rounded bg-black/5 px-1.5 py-0.5 dark:bg-white/8">
                      {statusLabel(entry.category)}
                    </span>
                    <span className="mono">{entry.latency_ms} ms</span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Multi-Source Geolocation Comparison & Evidence Sources */}
        {detail && (detail.geo_sources.length > 0 || (detail.exit_evidence?.sources.length ?? 0) > 0) && (
          <div className="hig-card rounded-2xl p-4">
            <div className="mb-2.5 flex items-center gap-2 text-[13px] font-semibold">
              <Network className="h-4 w-4 text-[var(--ds-accent)]" />
              {tr("地理位置与归属（多源实证对比）")}
            </div>
            {detail.geo_sources.length > 0 && (
              <div className="grid grid-cols-1 gap-2 @min-[560px]:grid-cols-3">
                {detail.geo_sources.map((gs) => (
                  <div
                    key={gs.source}
                    className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/75 px-3 py-2.5 text-[11.5px]"
                  >
                    <div className="text-[10.5px] font-medium text-[var(--ds-text-secondary)]">
                      {gs.source}
                    </div>
                    <div className="mt-1 flex items-center gap-1.5 font-semibold">
                      <span>{countryFlag(gs.country_code)}</span>
                      <span className="truncate">
                        {scrubIpAddresses(
                          [gs.country ?? gs.country_code, gs.city].filter(Boolean).join(" / ") || "-",
                          hideIp,
                        )}
                      </span>
                    </div>
                    {gs.note && (
                      <div className="mono mt-0.5 truncate text-[10px] text-[var(--ds-text-secondary)]">
                        {scrubIpAddresses(gs.note, hideIp)}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
            {detail.exit_evidence && detail.exit_evidence.sources.length > 0 && (
              <div className={`${detail.geo_sources.length > 0 ? "mt-3 border-t border-[var(--ds-separator)] pt-2.5 " : ""}flex flex-wrap gap-1.5 text-[10.5px]`}>
                {detail.exit_evidence.sources.map((src, i) => (
                  <span
                    key={`${src.source}-${i}`}
                    className="mono rounded-full bg-black/5 px-2 py-0.5 text-[var(--ds-text-secondary)] dark:bg-white/8"
                  >
                    {src.source}: {tr(sourceOutcomeLabelKey(src.outcome))}
                  </span>
                ))}
              </div>
            )}
          </div>
        )}

        {/* ⑥ Local Device Environment Consistency + Per-Model 24h Exit IP History */}
        <div className="grid grid-cols-1 gap-3 @min-[760px]:grid-cols-2">
          <div className="hig-card rounded-2xl p-4 text-[12px]">
            <div className="text-[10.5px] font-semibold uppercase tracking-wide text-[var(--ds-text-secondary)]">
              {meta.short}{tr(" 用户设备与环境一致性")}
            </div>
            <div className="mt-2.5 divide-y divide-[var(--ds-separator)] text-[11.5px]">
              <div className="flex items-center justify-between gap-2 py-1.5">
                <span className="text-[var(--ds-text-secondary)]">{tr("时区")}</span>
                <div className="flex items-center gap-1.5">
                  {sameExitAsDefault && aiReport?.env_consistency.timezone_match !== null &&
                    aiReport?.env_consistency.timezone_match !== undefined && (
                      <span
                        className={`rounded-full px-1.5 py-0.5 text-[10px] font-medium ${
                          aiReport.env_consistency.timezone_match
                            ? "bg-[var(--ds-green)]/14 text-[var(--ds-green)]"
                            : "bg-[var(--ds-amber)]/15 text-[var(--ds-amber)]"
                        }`}
                      >
                        {aiReport.env_consistency.timezone_match ? tr("时区一致") : tr("时区不一致")}
                      </span>
                    )}
                  <span className="mono">{aiReport?.env_consistency.local_timezone ?? "-"}</span>
                </div>
              </div>
              <div className="flex items-center justify-between gap-2 py-1.5">
                <span className="text-[var(--ds-text-secondary)]">{tr("系统 Locale / 语言")}</span>
                <span className="mono truncate">
                  {aiReport?.env_consistency.local_locale ?? clientEnv.languages}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2 py-1.5">
                <span className="text-[var(--ds-text-secondary)]">{tr("运行平台 / Cookie")}</span>
                <span className="mono">
                  {clientEnv.platform} · {clientEnv.cookieEnabled ? tr("Cookie 已启用") : tr("禁用")}
                </span>
              </div>
              {clientEnv.webglRenderer && (
                <div className="flex items-center justify-between gap-2 py-1.5">
                  <span className="shrink-0 text-[var(--ds-text-secondary)]">{tr("WebGL 渲染器")}</span>
                  <span className="mono truncate text-[10.5px]" title={clientEnv.webglRenderer}>
                    {clientEnv.webglRenderer}
                  </span>
                </div>
              )}
              <div className="flex items-center justify-between gap-2 py-1.5">
                <span className="text-[var(--ds-text-secondary)]">{tr("Canvas / WebGL 指纹")}</span>
                <span className="mono text-[10.5px]">
                  {clientEnv.canvasHash ?? "-"} / {clientEnv.webglHash ?? "-"}
                </span>
              </div>
            </div>
          </div>

          <div className="hig-card rounded-2xl p-4 text-[12px]">
            <div className="flex items-center justify-between">
              <div>
                <div className="text-[10.5px] font-semibold uppercase tracking-wide text-[var(--ds-text-secondary)]">
                  {tr("通用出口与 {0} 评分", meta.short)}
                </div>
                <div className="mt-0.5 text-[10.5px] text-[var(--ds-text-secondary)]">
                  {tr("近 24 小时的 IP 来自通用检测，服务可能使用其他出口。")}
                </div>
              </div>
              {serviceHistoryRows.length > 0 && (
                <button
                  type="button"
                  onClick={() =>
                    api
                      .clearEvalHistory()
                      .then((empty) => {
                        setHistory(empty);
                        onNotify(tr("已清除本地出口 IP 历史记录"));
                      })
                      .catch((e) => onNotify(formatError(e)))
                  }
                  className="hig-bezel inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[10.5px] text-[var(--ds-text-secondary)] hover:text-[var(--ds-red)]"
                >
                  <Trash2 className="h-3 w-3" />
                  {tr("清除")}
                </button>
              )}
            </div>

            <div className="mt-2.5 divide-y divide-[var(--ds-separator)] text-[11.5px]">
              {serviceHistoryRows.length === 0 ? (
                <div className="py-6 text-center text-[11.5px] text-[var(--ds-text-secondary)]">
                  {tr("暂无历史记录，等待首次自动评估完成。")}
                </div>
              ) : (
                serviceHistoryRows.map((row, idx) => (
                  <div
                    key={`${row.timestamp}-${idx}`}
                    className="flex items-center justify-between gap-2 py-1.5"
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      <span className="mono shrink-0 text-[10.5px] text-[var(--ds-text-secondary)]">
                        {formatRelativeTime(row.timestamp)}
                      </span>
                      <span>{countryFlag(row.country)}</span>
                      <span className="mono truncate font-medium">
                        {row.ip ? maskIp(row.ip, hideIp) : "-"}
                      </span>
                      {row.node && row.node !== row.ip && (
                        <span className="truncate text-[10.5px] text-[var(--ds-text-secondary)]">
                          · {maskNodeName(row.node, hideIp)}
                        </span>
                      )}
                    </div>
                    <span className={`mono shrink-0 font-bold ${scoreTone(row.score)}`}>
                      {row.score}
                    </span>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </div>
    );
  },
);
