import { tr, useLanguage } from "../interface";
import React, { useEffect, useId, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlignJustify,
  AlignLeft,
  ArrowUpDown,
  CaseSensitive,
  Check,
  ChevronDown,
  ChevronRight,
  Cpu,
  Crosshair,
  Download,
  EyeOff,
  Filter,
  Gauge,
  Globe,
  Info,
  Play,
  RefreshCw,
  Search,
  Server,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  X,
} from "lucide-react";
import type {
  ProxiesSnapshot,
  ProxyGroupInfo,
  ProxyNodeInfo,
  RoutingMode,
  SelfHostedNodeRecord,
} from "../types";
import { useRouteKey } from "../evalStore";
import { isInventory, isProxyNode, isSelector, previewGroups, proxyGroups } from "../proxyGroups";
import { indexSelfHostedByTag } from "../selfHosted";
import { refreshSelfHostedFleet, useSelfHostedFleet } from "../selfHostedPatrolStore";
import { api, formatError, hasAiLabel, maskNodeName } from "../api";
import { copyTextToClipboard } from "../utils/clipboard";
import { ConfirmSheet } from "../components/ConfirmSheet";
import { ContextMenu, type ContextMenuItem } from "../components/ContextMenu";
import { SelfHostedFleetSheet } from "../components/SelfHostedFleetSheet";
import { SelfHostedNodeSheet, type SelfHostedSheetTab } from "../components/SelfHostedNodeSheet";

type ProxySortMode = "default" | "delay" | "name";
type ProxyInfoMode = "compact" | "detailed";

interface ProxyViewPrefs {
  showHiddenGroups: boolean;
  hideUnavailableNodes: boolean;
  sortMode: ProxySortMode;
  infoMode: ProxyInfoMode;
}

const PREFS_STORAGE_KEY = "nodalroute_proxies_view_prefs_v1";

const DEFAULT_VIEW_PREFS: ProxyViewPrefs = {
  showHiddenGroups: false,
  hideUnavailableNodes: false,
  sortMode: "default",
  infoMode: "compact",
};

function loadViewPrefs(): ProxyViewPrefs {
  try {
    const raw = localStorage.getItem(PREFS_STORAGE_KEY);
    if (!raw) return DEFAULT_VIEW_PREFS;
    const parsed = JSON.parse(raw) as Partial<ProxyViewPrefs>;
    return {
      showHiddenGroups: Boolean(parsed.showHiddenGroups),
      hideUnavailableNodes: Boolean(parsed.hideUnavailableNodes),
      sortMode:
        parsed.sortMode === "delay" || parsed.sortMode === "name" ? parsed.sortMode : "default",
      infoMode: parsed.infoMode === "detailed" ? "detailed" : DEFAULT_VIEW_PREFS.infoMode,
    };
  } catch {
    return DEFAULT_VIEW_PREFS;
  }
}

function formatProtocolLabel(raw?: string | null): string {
  if (!raw) return "Selector";
  const low = raw.toLowerCase();
  if (low === "anytls") return "AnyTLS";
  if (low === "hysteria2") return "Hysteria2";
  if (low === "hysteria") return "Hysteria";
  if (low === "vless") return "VLESS";
  if (low === "vmess") return "VMess";
  if (low === "shadowsocks" || low === "ss") return "Shadowsocks";
  if (low === "trojan") return "Trojan";
  if (low === "tuic") return "TUIC";
  if (low === "wireguard") return "WireGuard";
  if (low === "selector") return "Selector";
  if (low === "urltest") return "URLTest";
  if (low === "direct") return "Direct";
  if (low === "block" || low === "reject") return "Reject";
  return raw.charAt(0).toUpperCase() + raw.slice(1);
}

interface Props {
  visible: boolean;
  session: string | null;
  kernelReady: boolean;
  waitingPort: number | null;
  routingMode: RoutingMode;
  activeProfileId: string | null;
  hasKernel: boolean;
  busy: boolean;
  downloadingKernel: boolean;
  hideIp: boolean;
  onStartProfile: (id: string) => void;
  onDownloadKernel: () => void;
  onOpenSettings: () => void;
  onGoSubscriptions: () => void;
  onNotify: (msg: string) => void;
}

interface CompiledOutbound {
  tag?: string;
  type?: string;
  outbounds?: string[];
  default?: string;
}

function extractStaticProxiesSnapshot(compiledJson: unknown): ProxiesSnapshot {
  const groups: ProxyGroupInfo[] = [];
  const nodes: Record<string, ProxyNodeInfo> = {};
  if (!compiledJson || typeof compiledJson !== "object") {
    return { groups, nodes };
  }
  const rawOutbounds = (compiledJson as { outbounds?: unknown }).outbounds;
  if (!Array.isArray(rawOutbounds)) {
    return { groups, nodes };
  }

  const standaloneTags: string[] = [];
  for (const item of rawOutbounds as CompiledOutbound[]) {
    if (!item || typeof item.tag !== "string" || typeof item.type !== "string") continue;
    if (Array.isArray(item.outbounds) && item.outbounds.length > 0) {
      groups.push({
        name: item.tag,
        type: item.type,
        now: item.default ?? null,
        all: item.outbounds.filter((m): m is string => typeof m === "string"),
      });
    } else {
      nodes[item.tag] = {
        name: item.tag,
        type: item.type,
        udp: null,
        delay_ms: null,
        alive: null,
      };
      if (isProxyNode(item.type)) {
        standaloneTags.push(item.tag);
      }
    }
  }

  if (groups.length === 0 && standaloneTags.length > 0) {
    groups.push({
      name: tr("全部节点"),
      type: "preview",
      now: standaloneTags[0] ?? null,
      all: standaloneTags,
    });
  }

  const policies = previewGroups(groups);
  return { groups: policies, nodes, global_outbound: policies.find(g => g.follow)?.name };
}

function modeLabel(mode: RoutingMode): string {
  if (mode === "global") return tr("全局代理");
  if (mode === "direct") return tr("全局直连");
  return tr("规则分流");
}

export const ProxiesPage: React.FC<Props> = React.memo(({
  visible: pageVisible,
  session,
  kernelReady,
  waitingPort,
  routingMode,
  activeProfileId,
  hasKernel,
  busy,
  downloadingKernel,
  hideIp,
  onStartProfile,
  onDownloadKernel,
  onOpenSettings,
  onGoSubscriptions,
  onNotify,
}) => {
  useLanguage();
  const routeKey = useRouteKey();
  const selecting = useRef<string | null>(null);
  const [switching, setSwitching] = useState<{ group: string; node: string } | null>(null);
  const [loadFailed, setLoadFailed] = useState(false);
  const [testingNodes, setTestingNodes] = useState<Set<string>>(() => new Set());
  const [data, setData] = useState<ProxiesSnapshot | null>(null);
  const [previewData, setPreviewData] = useState<ProxiesSnapshot | null>(null);
  const [groupFilters, setGroupFilters] = useState<Record<string, string>>({});
  const [searchOpen, setSearchOpen] = useState<Record<string, boolean>>({});
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>({});
  const [sortByDelayOverride, setSortByDelayOverride] = useState<Record<string, boolean>>({});
  const [timedOutNodes, setTimedOutNodes] = useState<Record<string, boolean>>({});
  const [testingGroup, setTestingGroup] = useState<string | null>(null);
  const [menu, setMenu] = useState<{ x: number; y: number; items: ContextMenuItem[] } | null>(null);
  const [selfHostedNodes, setSelfHostedNodes] = useState<SelfHostedNodeRecord[]>([]);
  const [selfHostedSheetTarget, setSelfHostedSheetTarget] = useState<{
    profileId: string;
    profileName?: string;
    nodeTag: string;
    tab: SelfHostedSheetTab;
  } | null>(null);
  const [pendingUnbind, setPendingUnbind] = useState<{
    profileId: string;
    nodeTag: string;
  } | null>(null);
  const [fleetOpen, setFleetOpen] = useState(false);
  const { overview: fleetOverview, summary: fleetSummary } = useSelfHostedFleet();
  const [viewPrefs, setViewPrefs] = useState<ProxyViewPrefs>(loadViewPrefs);
  const [viewMenuOpen, setViewMenuOpen] = useState(false);

  const viewMenuTriggerId = useId();
  const viewMenuPopoverId = useId();
  const viewAnchorName = useMemo(
    () => `--proxy-view-${viewMenuTriggerId.replace(/[^a-zA-Z0-9_-]/g, "")}`,
    [viewMenuTriggerId],
  );
  const supportsFocusGroup =
    typeof HTMLElement !== "undefined" && "focusGroup" in HTMLElement.prototype;
  const viewTriggerRef = useRef<HTMLButtonElement | null>(null);
  const viewPopoverRef = useRef<HTMLDivElement | null>(null);
  const viewMenuGroupRef = useRef<HTMLDivElement | null>(null);
  const openViaKeyboardRef = useRef(false);

  const updateViewPrefs = (patch: Partial<ProxyViewPrefs>) => {
    setViewPrefs((prev) => {
      const next = { ...prev, ...patch };
      try {
        localStorage.setItem(PREFS_STORAGE_KEY, JSON.stringify(next));
      } catch {
        // ignore storage failures
      }
      return next;
    });
    if (patch.sortMode !== undefined) {
      // Clear per-group sort overrides so the global sort choice applies immediately everywhere
      setSortByDelayOverride({});
    }
  };

  useEffect(() => {
    const pop = viewPopoverRef.current;
    if (!pop) return;

    const positionFallback = () => {
      if (CSS.supports("position-area: block-end")) return;
      const trigger = viewTriggerRef.current;
      if (!trigger) return;
      const tr = trigger.getBoundingClientRect();
      const pr = pop.getBoundingClientRect();
      const width = pr.width || 228;
      const height = pr.height || 310;
      const margin = 10;
      let left = tr.right - width;
      if (left < margin) left = margin;
      if (left + width > window.innerWidth - margin) {
        left = Math.max(margin, window.innerWidth - width - margin);
      }
      let top = tr.bottom + 6;
      if (top + height > window.innerHeight - margin && tr.top - height - 6 >= margin) {
        top = tr.top - height - 6;
      }
      pop.style.left = `${Math.round(left)}px`;
      pop.style.top = `${Math.round(top)}px`;
    };

    const onToggle = (ev: Event) => {
      const toggleEvt = ev as ToggleEvent;
      const isOpen = toggleEvt.newState === "open";
      setViewMenuOpen(isOpen);
      if (isOpen) {
        positionFallback();
        if (openViaKeyboardRef.current) {
          openViaKeyboardRef.current = false;
          const firstItem = viewMenuGroupRef.current?.querySelector<HTMLButtonElement>(
            "button:not(:disabled)",
          );
          firstItem?.focus({ preventScroll: true });
        }
      }
    };

    const onResize = () => {
      if (pop.matches(":popover-open")) {
        positionFallback();
      }
    };

    pop.addEventListener("toggle", onToggle);
    window.addEventListener("resize", onResize);
    return () => {
      pop.removeEventListener("toggle", onToggle);
      window.removeEventListener("resize", onResize);
    };
  }, []);

  const handleViewMenuKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (e.nativeEvent.isComposing || e.keyCode === 229) return;
    const group = viewMenuGroupRef.current;
    if (!group) return;
    if (e.key === "Escape") {
      e.preventDefault();
      viewPopoverRef.current?.hidePopover();
      viewTriggerRef.current?.focus();
      return;
    }
    if (e.key === "Tab") {
      viewPopoverRef.current?.hidePopover();
      return;
    }
    if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(e.key)) return;
    if ("focusGroup" in HTMLElement.prototype) return;
    const items = Array.from(group.querySelectorAll<HTMLButtonElement>("button:not(:disabled)"));
    if (items.length === 0) return;
    const current = items.indexOf(document.activeElement as HTMLButtonElement);
    const nextIdx =
      e.key === "Home"
        ? 0
        : e.key === "End"
          ? items.length - 1
          : current < 0
            ? 0
            : (current + (e.key === "ArrowUp" ? -1 : 1) + items.length) % items.length;
    e.preventDefault();
    items[nextIdx].focus({ preventScroll: true });
  };

  const toggleViewMenu = () => {
    const pop = viewPopoverRef.current as
      | (HTMLDivElement & { showPopover: (opts?: { source?: HTMLElement }) => void; hidePopover: () => void })
      | null;
    if (!pop) return;
    if (pop.matches(":popover-open")) {
      pop.hidePopover();
    } else {
      pop.showPopover(viewTriggerRef.current ? { source: viewTriggerRef.current } : undefined);
    }
  };

  const loadVersion = useRef(0);
  const selfHostedReqRef = useRef(0);
  const currentSession = useRef(session);
  currentSession.current = session;
  const loadLive = async () => {
    if (!session || currentSession.current !== session) return;
    const version = ++loadVersion.current;
    try {
      const result = await api.getProxies();
      if (version !== loadVersion.current || session !== currentSession.current) return;
      setLoadFailed(false);
      setData(result);
      return result;
    } catch (e) {
      if (version === loadVersion.current && session === currentSession.current) {
        // A failed read can mean the serving controller lost its verified
        // plan. Never leave previously confirmed choices actionable.
        setData(null);
        setMenu(null);
        setLoadFailed(true);
        onNotify(formatError(e));
      }
    }
  };

  const loadPreview = async () => {
    if (!activeProfileId) return;
    const version = ++loadVersion.current;
    try {
      const out = await api.previewCompile(activeProfileId);
      if (version === loadVersion.current) {
        setLoadFailed(false);
        setPreviewData(extractStaticProxiesSnapshot(out.compiled_json));
      }
    } catch (e) {
      if (version === loadVersion.current) {
        setLoadFailed(true);
        onNotify(formatError(e));
      }
    }
  };

  const loadSelfHostedNodes = async (profileId = activeProfileId) => {
    const reqId = ++selfHostedReqRef.current;
    if (!profileId) {
      setSelfHostedNodes([]);
      return;
    }
    try {
      const list = await api.listSelfHostedNodes(profileId);
      if (reqId === selfHostedReqRef.current) setSelfHostedNodes(list);
    } catch {
      if (reqId === selfHostedReqRef.current) setSelfHostedNodes([]);
    }
  };

  useEffect(() => {
    setData(null);
    setLoadFailed(false);
    setTestingNodes(new Set());
    setPreviewData(null);
    setTimedOutNodes({});
    setMenu(null);
    setSelfHostedSheetTarget(null);
    setTestingGroup(null);
    selecting.current = null;
    setSwitching(null);
    if (!session) void loadPreview();
    void loadSelfHostedNodes(activeProfileId);
    void refreshSelfHostedFleet();
    return () => {
      loadVersion.current++;
      selfHostedReqRef.current++;
    };
  }, [session, activeProfileId]);

  // A retained tab must also reflect tray changes, automatic switches and rollbacks.
  useEffect(() => {
    setMenu(null);
    if (pageVisible && session && !selecting.current) void loadLive();
  }, [pageVisible, session, activeProfileId, routeKey]);

  // Native URLTest updates its choice without sending a route-change event.
  const trackingAuto = data?.groups.some(g => g.automatic && g.now === g.automatic);
  useEffect(() => {
    if (!pageVisible || !session || !trackingAuto) return;
    const timer = window.setInterval(() => {
      if (!selecting.current && document.visibilityState === "visible") void loadLive();
    }, 30_000);
    return () => window.clearInterval(timer);
  }, [pageVisible, session, trackingAuto]);

  const selfHostedByTag = useMemo(
    () => indexSelfHostedByTag(selfHostedNodes),
    [selfHostedNodes],
  );

  const effectiveData = kernelReady ? data : previewData;
  const { visibleGroups, primary, policyCount, hiddenGroupCount, manualGroups, hiddenMembers } = useMemo(
    () => proxyGroups(effectiveData, routingMode, viewPrefs.showHiddenGroups),
    [effectiveData, routingMode, viewPrefs.showHiddenGroups],
  );
  const hasCustomViewPrefs =
    viewPrefs.showHiddenGroups ||
    viewPrefs.hideUnavailableNodes ||
    viewPrefs.sortMode !== "default" ||
    viewPrefs.infoMode !== DEFAULT_VIEW_PREFS.infoMode;

  const totalUniqueNodes = useMemo(() => {
    if (!effectiveData) return 0;
    return Object.values(effectiveData.nodes).filter(
      (n) => isProxyNode(n.type),
    ).length;
  }, [effectiveData]);

  const allCollapsed = useMemo(() => {
    return visibleGroups.length > 0 && visibleGroups.every((g) => !!collapsed[g.name]);
  }, [visibleGroups, collapsed]);

  const toggleAllCollapsed = () => {
    const nextState: Record<string, boolean> = {};
    for (const g of visibleGroups) {
      nextState[g.name] = !allCollapsed;
    }
    setCollapsed(nextState);
  };

  const ensureKernelForAction = (): boolean => {
    if (kernelReady) return true;
    if (!hasKernel) {
      onNotify(tr("尚未注册 sing-box 内核：请先在「偏好设置 (⌘,)」注册 sing-box 路径，再启动代理"));
    } else {
      onNotify(tr("sing-box 内核未启动：请先点击上方「启动代理」后再切换节点或测速"));
    }
    return false;
  };

  const handleSelect = async (group: ProxyGroupInfo, node: string) => {
    if (!session || session !== currentSession.current || selecting.current ||
        !isSelector(group) || !data?.controller_id) return;
    selecting.current = session;
    setSwitching({ group: group.name, node });
    try {
      await api.selectProxy(data.controller_id, group.name, node);
      const latest = await loadLive();
      if (latest && (latest.controller_id !== data.controller_id ||
          latest.groups.find(g => g.name === group.name)?.now !== node)) {
        onNotify(tr("未能确认节点切换，请刷新策略组并检查当前节点。"));
      }
    } catch (e) {
      if (session !== currentSession.current) return;
      onNotify(formatError(e));
      await loadLive();
    } finally {
      if (selecting.current === session) {
        selecting.current = null;
        setSwitching(null);
      }
    }
  };

  const handleTestSingle = async (nodeName: string) => {
    if (!ensureKernelForAction() || testingNodes.has(nodeName)) return;
    setTestingNodes(prev => new Set(prev).add(nodeName));
    try {
      const ms = await api.testProxyDelay(nodeName);
      if (currentSession.current !== session) return;
      setTimedOutNodes((prev) => ({ ...prev, [nodeName]: !(ms > 0) }));
      await loadLive();
    } catch (err) {
      if (currentSession.current !== session) return;
      setTimedOutNodes((prev) => ({ ...prev, [nodeName]: true }));
      onNotify(formatError(err));
    } finally {
      if (currentSession.current === session) {
        setTestingNodes(prev => {
          const next = new Set(prev);
          next.delete(nodeName);
          return next;
        });
      }
    }
  };

  const handleTestGroup = async (groupName: string, members: string[]) => {
    if (!ensureKernelForAction() || testingGroup !== null) return;
    setTestingGroup(groupName);
    const targets = members.filter((m) => m !== "direct" && m !== "REJECT");
    try {
      const results = await api.testProxiesBatch(targets);
      if (currentSession.current !== session) return;
      setTimedOutNodes((prev) => {
        const next = { ...prev };
        for (const [name, delay] of Object.entries(results)) {
          next[name] = delay === null || delay === 0;
        }
        return next;
      });
      await loadLive();
    } catch (err) {
      if (currentSession.current === session) onNotify(formatError(err));
    } finally {
      if (currentSession.current === session) setTestingGroup(null);
    }
  };

  const revealNode = (groupName: string, activeNode: string | null) => {
    setCollapsed((prev) => ({ ...prev, [groupName]: false }));
    setGroupFilters((prev) => ({ ...prev, [groupName]: "" }));
    if (!activeNode) return;
    requestAnimationFrame(() => {
      const row = document.getElementById(JSON.stringify([groupName, activeNode]));
      row?.querySelector<HTMLButtonElement>("button[aria-pressed]")?.focus({ preventScroll: true });
      const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      row?.scrollIntoView({ behavior: reduceMotion ? "instant" : "smooth", block: "center" });
      if (!reduceMotion) row?.animate([{ backgroundColor: "var(--ds-control-bg)" }, {}], 900);
    });
  };

  const locateSelfHostedNode = (profileId: string, nodeTag: string) => {
    if (profileId !== activeProfileId) {
      onNotify(tr("该自建节点属于其他订阅配置，切换至该配置后即可定位。"));
      return;
    }
    const targetGroup =
      visibleGroups.find((g) => g.all.includes(nodeTag)) ??
      effectiveData?.groups.find((g) => g.all.includes(nodeTag));
    if (!targetGroup) {
      onNotify(tr("当前可见策略组中未找到节点「{0}」（可尝试开启显示隐藏代理组）。", nodeTag));
      return;
    }
    setFleetOpen(false);
    if (!visibleGroups.some((g) => g.name === targetGroup.name)) {
      updateViewPrefs({ showHiddenGroups: true });
    }
    window.setTimeout(() => revealNode(targetGroup.name, nodeTag), 60);
  };

  if (!kernelReady && !activeProfileId) {
    return (
      <div className="py-10">
        <div className="hig-card flex flex-col items-center rounded-2xl p-10 text-center">
          <div className="flex h-12 w-12 items-center justify-center rounded-2xl bg-[var(--ds-accent)]/12 text-[var(--ds-accent)]">
            <Globe className="h-6 w-6" />
          </div>
          <h2 className="mt-4 text-[15px] font-semibold tracking-tight">{tr("暂无可用配置")}</h2>
          <p className="mt-1 max-w-sm text-[12px] text-[var(--ds-text-secondary)]">
            {tr("请先在「订阅服务」导入 Clash YAML、sing-box JSON 或节点链接，即可在此管理策略组与测速。")}
          </p>
          <button
            type="button"
            onClick={onGoSubscriptions}
            className="mt-5 rounded-full bg-[var(--ds-accent)] px-5 py-2 text-[12.5px] font-medium text-[var(--ds-on-accent)] transition hover:opacity-90"
          >
            {tr("前往订阅服务")}
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="hig-bento-scope space-y-5 pb-4">
      {/* Apple HIG Page Header */}
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-[20px] font-semibold tracking-tight">{tr("策略组与节点")}</h1>
          <p className="mt-0.5 text-[12px] text-[var(--ds-text-secondary)] tabular-nums">
            {effectiveData
              ? tr("{0} 个策略组{1} · {2} 个出站节点", policyCount, hiddenGroupCount > 0 ? tr("（已隐藏 {0} 个）", hiddenGroupCount) : "", totalUniqueNodes)
              : loadFailed ? tr("节点列表加载失败，请点击刷新重试。") : tr("加载配置中...")}
            {" · "}
            {modeLabel(routingMode)}
            {kernelReady && routingMode === "global" && data?.global_outbound && !primary &&
              <> · {tr("全局出口 · {0}", maskNodeName(data.global_outbound, hideIp))}</>}
            {!kernelReady && tr(" · 静态预览")}
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setFleetOpen(true)}
            className={`hig-bezel relative inline-flex h-7 items-center gap-1.5 rounded-lg px-2.5 text-[11.5px] font-medium ${
              fleetSummary.attention
                ? "border-[var(--ds-red)]/45 text-[var(--ds-red)]"
                : "text-[var(--ds-text-primary)]"
            }`}
            title={tr("打开多服务器自建节点集中管理与定期巡检")}
          >
            <Server
              className={`h-3.5 w-3.5 ${
                fleetSummary.attention ? "text-[var(--ds-red)]" : "text-[var(--ds-accent)]"
              }`}
            />
            <span>{tr("自建服务器")}</span>
            {fleetSummary.totalNodes > 0 && (
              <span className="mono rounded-full bg-[var(--ds-control-bg)] px-1.5 py-0.5 text-[10px]">
                {fleetSummary.totalNodes}
              </span>
            )}
            {(fleetSummary.inProgressCount > 0 || fleetOverview.patrol_all_in_progress) && (
              <RefreshCw className="h-3 w-3 animate-spin text-[var(--ds-accent)]" />
            )}
            {fleetSummary.attention && (
              <span
                role="img"
                aria-label={tr("自建服务器存在异常")}
                className="h-1.5 w-1.5 rounded-full bg-[var(--ds-red)]"
              />
            )}
          </button>

          {visibleGroups.length > 1 && (
            <button
              type="button"
              onClick={toggleAllCollapsed}
              className="hig-bezel inline-flex h-7 items-center gap-1 rounded-lg px-2.5 text-[11.5px] font-medium text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
            >
              {allCollapsed ? tr("全部展开") : tr("全部折叠")}
            </button>
          )}
          <button
            type="button"
            onClick={kernelReady ? loadLive : loadPreview}
            className="hig-bezel inline-flex h-7 items-center gap-1.5 rounded-lg px-2.5 text-[11.5px] font-medium"
            title={tr("刷新全部策略组状态")}
          >
            <RefreshCw className="h-3.5 w-3.5 text-[var(--ds-accent)]" />
            {tr("刷新")}
          </button>

          {/* Apple Top-Right Display, Sort & Density Popover Menu */}
          <button
            ref={viewTriggerRef}
            id={viewMenuTriggerId}
            type="button"
            style={{ anchorName: viewAnchorName } as React.CSSProperties}
            aria-haspopup="menu"
            aria-expanded={viewMenuOpen}
            aria-controls={viewMenuPopoverId}
            aria-label={tr("显示与排序选项")}
            title={tr("显示与排序选项")}
            onClick={toggleViewMenu}
            onKeyDown={(e) => {
              if (e.nativeEvent.isComposing || e.keyCode === 229) return;
              if (e.key === "ArrowDown" || e.key === "Enter" || e.key === " ") {
                if (e.key === "ArrowDown") {
                  e.preventDefault();
                  openViaKeyboardRef.current = true;
                  const pop = viewPopoverRef.current as
                    | (HTMLDivElement & { showPopover: (opts?: { source?: HTMLElement }) => void })
                    | null;
                  if (pop && !pop.matches(":popover-open")) {
                    pop.showPopover(
                      viewTriggerRef.current ? { source: viewTriggerRef.current } : undefined,
                    );
                  } else {
                    const first = viewMenuGroupRef.current?.querySelector<HTMLButtonElement>(
                      "button:not(:disabled)",
                    );
                    first?.focus({ preventScroll: true });
                  }
                } else {
                  openViaKeyboardRef.current = true;
                }
              }
            }}
            className={`hig-bezel relative inline-flex h-7 w-7 items-center justify-center rounded-lg transition ${
              viewMenuOpen
                ? "border-[var(--ds-accent)]/60 bg-[var(--ds-accent)]/14 text-[var(--ds-accent)]"
                : "text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
            }`}
          >
            <SlidersHorizontal className="h-3.5 w-3.5" />
            {hasCustomViewPrefs && !viewMenuOpen && (
              <span
                aria-hidden="true"
                className="absolute right-1 top-1 h-1.5 w-1.5 rounded-full bg-[var(--ds-accent)]"
              />
            )}
          </button>

          <div
            ref={viewPopoverRef}
            id={viewMenuPopoverId}
            style={{ positionAnchor: viewAnchorName } as React.CSSProperties}
            {...({ popover: "auto" } as Record<string, string>)}
            className="hig-popover-menu"
          >
            <div
              ref={viewMenuGroupRef}
              {...({ focusgroup: "menu nomemory" } as Record<string, string>)}
              role={supportsFocusGroup ? undefined : "menu"}
              aria-labelledby={viewMenuTriggerId}
              onKeyDown={handleViewMenuKeyDown}
              className="flex flex-col"
            >
              {/* Group 1: Display Content */}
              <div className="px-2.5 pb-1 pt-1 text-[11px] font-medium text-[var(--ds-text-secondary)]">
                {tr("显示内容")}
              </div>
              <button
                type="button"
                role="menuitemcheckbox"
                aria-checked={viewPrefs.showHiddenGroups}
                onClick={() => updateViewPrefs({ showHiddenGroups: !viewPrefs.showHiddenGroups })}
                className="hig-popover-menu-item"
              >
                <Filter className="h-3.5 w-3.5 shrink-0 text-[var(--ds-text-secondary)]" />
                <span className="flex-1">{tr("显示隐藏代理组")}</span>
                {viewPrefs.showHiddenGroups && (
                  <Check aria-hidden="true" className="h-3.5 w-3.5 shrink-0 text-[var(--ds-accent)]" />
                )}
              </button>
              <button
                type="button"
                role="menuitemcheckbox"
                aria-checked={viewPrefs.hideUnavailableNodes}
                onClick={() =>
                  updateViewPrefs({ hideUnavailableNodes: !viewPrefs.hideUnavailableNodes })
                }
                className="hig-popover-menu-item"
              >
                <EyeOff className="h-3.5 w-3.5 shrink-0 text-[var(--ds-text-secondary)]" />
                <span className="flex-1">{tr("隐藏不可用节点")}</span>
                {viewPrefs.hideUnavailableNodes && (
                  <Check aria-hidden="true" className="h-3.5 w-3.5 shrink-0 text-[var(--ds-accent)]" />
                )}
              </button>

              <hr aria-hidden="true" className="my-1.5 border-0 border-t border-[var(--ds-separator)]" />

              {/* Group 2: Sort */}
              <div role="group" aria-label={tr("排序")}>
                <div className="px-2.5 pb-1 pt-0.5 text-[11px] font-medium text-[var(--ds-text-secondary)]">{tr("排序")}</div>
                <button
                  type="button"
                  role="menuitemradio"
                  aria-checked={viewPrefs.sortMode === "default"}
                  onClick={() => updateViewPrefs({ sortMode: "default" })}
                  className="hig-popover-menu-item"
                >
                  <span
                    aria-hidden="true"
                    className="flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-full border border-current text-[9px] font-bold leading-none text-[var(--ds-text-secondary)]"
                  >
                    D
                  </span>
                  <span className="flex-1">{tr("默认")}</span>
                  {viewPrefs.sortMode === "default" && (
                    <Check aria-hidden="true" className="h-3.5 w-3.5 shrink-0 text-[var(--ds-accent)]" />
                  )}
                </button>
                <button
                  type="button"
                  role="menuitemradio"
                  aria-checked={viewPrefs.sortMode === "delay"}
                  onClick={() => updateViewPrefs({ sortMode: "delay" })}
                  className="hig-popover-menu-item"
                >
                  <Gauge className="h-3.5 w-3.5 shrink-0 text-[var(--ds-text-secondary)]" />
                  <span className="flex-1">{tr("延迟")}</span>
                  {viewPrefs.sortMode === "delay" && (
                    <Check aria-hidden="true" className="h-3.5 w-3.5 shrink-0 text-[var(--ds-accent)]" />
                  )}
                </button>
                <button
                  type="button"
                  role="menuitemradio"
                  aria-checked={viewPrefs.sortMode === "name"}
                  onClick={() => updateViewPrefs({ sortMode: "name" })}
                  className="hig-popover-menu-item"
                >
                  <CaseSensitive className="h-3.5 w-3.5 shrink-0 text-[var(--ds-text-secondary)]" />
                  <span className="flex-1">{tr("名称")}</span>
                  {viewPrefs.sortMode === "name" && (
                    <Check aria-hidden="true" className="h-3.5 w-3.5 shrink-0 text-[var(--ds-accent)]" />
                  )}
                </button>
              </div>

              <hr aria-hidden="true" className="my-1.5 border-0 border-t border-[var(--ds-separator)]" />

              {/* Group 3: Info Mode */}
              <div role="group" aria-label={tr("信息模式")}>
                <div className="px-2.5 pb-1 pt-0.5 text-[11px] font-medium text-[var(--ds-text-secondary)]">{tr("信息模式")}</div>
                <button
                  type="button"
                  role="menuitemradio"
                  aria-checked={viewPrefs.infoMode === "compact"}
                  onClick={() => updateViewPrefs({ infoMode: "compact" })}
                  className="hig-popover-menu-item"
                >
                  <AlignLeft className="h-3.5 w-3.5 shrink-0 text-[var(--ds-text-secondary)]" />
                  <span className="flex-1">{tr("简洁信息")}</span>
                  {viewPrefs.infoMode === "compact" && (
                    <Check aria-hidden="true" className="h-3.5 w-3.5 shrink-0 text-[var(--ds-accent)]" />
                  )}
                </button>
                <button
                  type="button"
                  role="menuitemradio"
                  aria-checked={viewPrefs.infoMode === "detailed"}
                  onClick={() => updateViewPrefs({ infoMode: "detailed" })}
                  className="hig-popover-menu-item"
                >
                  <AlignJustify className="h-3.5 w-3.5 shrink-0 text-[var(--ds-text-secondary)]" />
                  <span className="flex-1">{tr("详细信息")}</span>
                  {viewPrefs.infoMode === "detailed" && (
                    <Check aria-hidden="true" className="h-3.5 w-3.5 shrink-0 text-[var(--ds-accent)]" />
                  )}
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Calm Apple Status Banner when Kernel is Idle */}
      {waitingPort !== null ? (
        <div role="status" className="hig-card rounded-2xl px-4 py-3.5">
          <div className="text-[13px] font-semibold">{tr("正在等待端口 {0} 释放", waitingPort)}</div>
          <p className="mt-0.5 text-[11.5px] text-[var(--ds-text-secondary)]">
            {tr("端口可用后会自动重试，无需修改设置。")}
          </p>
        </div>
      ) : !kernelReady && (
        <div className="hig-card flex flex-wrap items-center justify-between gap-3 rounded-2xl px-4 py-3.5">
          <div className="flex min-w-0 items-center gap-3.5">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-[9px] bg-[var(--ds-accent)]/14 text-[var(--ds-accent)]">
              <Cpu className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <div className="text-[13px] font-semibold tracking-[-0.01em]">
                {hasKernel ? tr("sing-box 内核未启动") : tr("尚未安装 sing-box 内核")}
              </div>
              <p className="mt-0.5 text-[11.5px] text-[var(--ds-text-secondary)]">
                {hasKernel
                  ? tr("启动代理后可测速，并在手动选择组中切换节点。")
                  : tr("节点切换与测速需要 sing-box 内核支持，可一键下载官方最新版或手动指定路径。")}
              </p>
            </div>
          </div>

          {hasKernel && activeProfileId ? (
            <button
              type="button"
              disabled={busy}
              onClick={() => onStartProfile(activeProfileId)}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-full bg-[var(--ds-accent)] px-4 py-1.5 text-[12px] font-medium text-[var(--ds-on-accent)] transition hover:opacity-90 disabled:opacity-40"
            >
              <Play className="h-3 w-3 fill-current" />
              {tr("启动代理")}
            </button>
          ) : (
            <div className="flex shrink-0 items-center gap-2">
              <button
                type="button"
                disabled={downloadingKernel}
                onClick={onDownloadKernel}
                className="inline-flex items-center gap-1.5 rounded-full bg-[var(--ds-accent)] px-4 py-1.5 text-[12px] font-medium text-[var(--ds-on-accent)] disabled:opacity-40"
              >
                <Download className="h-3.5 w-3.5" />
                {downloadingKernel ? tr("下载中...") : tr("一键下载 sing-box")}
              </button>
              <button
                type="button"
                onClick={onOpenSettings}
                className="hig-bezel rounded-full px-3.5 py-1.5 text-[12px] font-medium"
              >
                {tr("手动指定")}
              </button>
            </div>
          )}
        </div>
      )}

      {kernelReady && routingMode === "direct" && (
        <div className="flex items-center gap-2.5 rounded-xl border border-[var(--ds-amber)]/35 bg-[var(--ds-amber)]/10 px-4 py-2.5 text-[12px]">
          <Info className="h-4 w-4 shrink-0 text-[var(--ds-amber)]" />
          <span>{tr("当前处于「全局直连」模式，所有流量直接走 direct 出站，策略组选择将在切换回规则或全局模式后生效。")}</span>
        </div>
      )}

      {/* Proxy Group Grouped Cards */}
      <div className="space-y-4">
        {effectiveData &&
          visibleGroups.map((group) => {
            const isCollapsed = !!collapsed[group.name];
            const filterText = (groupFilters[group.name] ?? "").toLowerCase();
            const groupSortMode: ProxySortMode = sortByDelayOverride[group.name]
              ? "delay"
              : viewPrefs.sortMode;
            const isSortedByDelay = groupSortMode === "delay";
            const isAiGroup = hasAiLabel(group.name);
            const ungrouped = group.type === "Ungrouped";
            const inventory = ungrouped || isInventory(group);
            const generated = !!group.follow;
            const title = ungrouped ? tr("其他节点") : inventory ? tr("全部节点")
              : generated ? tr("全局代理") : group.name;
            const selectable = kernelReady && isSelector(group);
            const auto = group.type.toLowerCase() === "urltest" || !!group.automatic;
            const follow = group.follow && !effectiveData.nodes[group.follow] ? group.follow : null;
            const current = group.effective || (group.now === group.automatic ? null : group.now);
            const readOnly = kernelReady && !selectable;
            const behavior = ungrouped ? tr("全局模式下可选")
              : inventory ? tr("仅测速")
              : generated && group !== primary ? tr("全局模式下生效")
              : group.automatic && kernelReady ? group.now === group.automatic ? tr("自动选择")
                : follow && group.now === follow ? tr("跟随 {0}", follow) : tr("已固定")
              : auto ? tr("自动选择 · 延迟优先")
              : isSelector(group) ? tr("手动选择") : tr("只读");
            const strategies = [group.automatic, follow].filter((s): s is string => !!s);
            const members = group.all.filter(n => !strategies.includes(n));
            const choiceLabel = (name: string) => name === group.automatic ? tr("自动选择")
              : name === follow ? tr("跟随 {0}", name) : name;

            const isNodeUnavailable = (nodeName: string) => {
              if (!kernelReady) return false;
              const upper = nodeName.toUpperCase();
              if (upper === "DIRECT" || upper === "REJECT") return false;
              const info = effectiveData.nodes[nodeName];
              return (
                Boolean(timedOutNodes[nodeName]) ||
                info?.alive === false ||
                info?.delay_ms === 0
              );
            };

            const textFiltered = members.filter((n) => n.toLowerCase().includes(filterText));
            const availFiltered = viewPrefs.hideUnavailableNodes
              ? textFiltered.filter((n) => n === group.now || !isNodeUnavailable(n))
              : textFiltered;
            const hiddenUnavailableCount = textFiltered.length - availFiltered.length;

            const delayRank = (nodeName: string) => {
              if (isNodeUnavailable(nodeName)) return Number.MAX_SAFE_INTEGER;
              const ms = effectiveData.nodes[nodeName]?.delay_ms;
              return ms != null && ms > 0 ? ms : Number.MAX_SAFE_INTEGER - 1;
            };

            const sorted =
              groupSortMode === "delay"
                ? [...availFiltered].sort((a, b) => delayRank(a) - delayRank(b))
                : groupSortMode === "name"
                  ? [...availFiltered].sort((a, b) =>
                      a.localeCompare(b, undefined, { numeric: true, sensitivity: "base" }),
                    )
                  : availFiltered;

            const visible = [...strategies.filter(n => choiceLabel(n).toLowerCase().includes(filterText)), ...sorted];
            const isCompact = viewPrefs.infoMode === "compact";

            return (
              <section
                key={group.name}
                id={`proxy-group-${group.name}`}
                aria-label={title}
                className="hig-card overflow-hidden rounded-2xl"
              >
                {/* Refined Apple Group Header */}
                <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
                  <button
                    type="button"
                    aria-expanded={!isCollapsed}
                    onClick={() => setCollapsed((p) => ({ ...p, [group.name]: !isCollapsed }))}
                    className="flex min-w-0 flex-1 items-center gap-3 text-left active:scale-100!"
                  >
                    <div
                      className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-[8px] ${
                        isAiGroup
                          ? "bg-[var(--ds-indigo)]/15 text-[var(--ds-indigo)]"
                          : "bg-[var(--ds-accent)]/14 text-[var(--ds-accent)]"
                      }`}
                    >
                      {inventory || generated ? (
                        <Globe className="h-3.5 w-3.5" />
                      ) : auto ? (
                        <Activity className="h-3.5 w-3.5" />
                      ) : isAiGroup ? (
                        <Sparkles className="h-3.5 w-3.5" />
                      ) : (
                        <SlidersHorizontal className="h-3.5 w-3.5" />
                      )}
                    </div>

                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="truncate text-[14px] font-semibold tracking-[-0.01em]">
                          {title}
                        </span>
                        {group === primary && !generated && (
                          <span className="text-[11px] font-semibold text-[var(--ds-accent)]">{tr("全局出口")}</span>
                        )}
                        {kernelReady && current ? (
                          <span className="inline-flex max-w-[180px] items-center gap-1.5 truncate rounded-full bg-[var(--ds-accent)]/12 px-2 py-0.5 text-[11px] font-medium text-[var(--ds-accent)]">
                            <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--ds-accent)]" />
                            <span className="truncate">{maskNodeName(current, hideIp)}</span>
                          </span>
                        ) : !kernelReady && (
                          <span className="rounded-full bg-black/5 px-2 py-0.5 text-[10.5px] text-[var(--ds-text-secondary)] dark:bg-white/8">
                            {tr("静态预览")}
                          </span>
                        )}
                      </div>
                      <div className="mt-0.5 text-[11px] text-[var(--ds-text-secondary)] tabular-nums">
                        {behavior} · {sorted.length}{tr(" 个节点")}
                        {hiddenUnavailableCount > 0 && tr("（已隐藏 {0} 个不可用）", hiddenUnavailableCount)}
                      </div>
                    </div>
                  </button>

                  {/* Grouped Apple Toolbar Cluster */}
                  <div className="flex shrink-0 items-center gap-1.5">
                    {searchOpen[group.name] && (
                      <div className="relative flex items-center">
                        <Search className="pointer-events-none absolute left-2.5 h-3 w-3 text-[var(--ds-text-secondary)]" />
                        <input
                          autoFocus
                          value={groupFilters[group.name] ?? ""}
                          onChange={(e) =>
                            setGroupFilters((p) => ({ ...p, [group.name]: e.target.value }))
                          }
                          placeholder={tr("过滤节点...")}
                          className="hig-input h-7 w-36 rounded-lg pl-7 pr-6 text-[11.5px]"
                        />
                        {groupFilters[group.name] && (
                          <button
                            type="button"
                            aria-label={tr("清除搜索")}
                            onClick={() => setGroupFilters((p) => ({ ...p, [group.name]: "" }))}
                            className="absolute right-1.5 text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
                          >
                            <X className="h-3 w-3" />
                          </button>
                        )}
                      </div>
                    )}

                    {kernelReady && <button
                      type="button"
                      disabled={testingGroup !== null}
                      onClick={() => handleTestGroup(group.name, members)}
                      className="hig-bezel inline-flex h-7 items-center gap-1.5 rounded-lg px-2.5 text-[11.5px] font-medium disabled:opacity-40"
                      title={testingGroup !== null && testingGroup !== group.name
                        ? tr("正在测试「{0}」，请等待测速结束。", testingGroup)
                        : tr("测试整组节点延迟")}
                    >
                      <Gauge
                        className={`h-3.5 w-3.5 text-[var(--ds-accent)] ${
                          testingGroup === group.name ? "animate-pulse" : ""
                        }`}
                      />
                      {testingGroup === group.name ? tr("测速中") : tr("测速")}
                    </button>}

                    <div className="inline-flex h-7 items-center rounded-lg border border-[var(--ds-separator)] bg-[var(--ds-control-bg)] p-0.5">
                      <button
                        type="button"
                        onClick={() =>
                          setSearchOpen((p) => ({ ...p, [group.name]: !p[group.name] }))
                        }
                        className={`flex h-6 w-6 items-center justify-center rounded-md transition ${
                          searchOpen[group.name]
                            ? "bg-[var(--ds-surface-elevated)] text-[var(--ds-accent)] shadow-2xs"
                            : "text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
                        }`}
                        title={tr("筛选节点")}
                      >
                        <Search className="h-3.5 w-3.5" />
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          setSortByDelayOverride((p) => ({
                            ...p,
                            [group.name]: !isSortedByDelay,
                          }))
                        }
                        className={`flex h-6 w-6 items-center justify-center rounded-md transition ${
                          isSortedByDelay
                            ? "bg-[var(--ds-surface-elevated)] text-[var(--ds-accent)] shadow-2xs"
                            : "text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
                        }`}
                        title={isSortedByDelay ? tr("恢复默认排序") : tr("按延迟升序排列")}
                      >
                        <ArrowUpDown className="h-3.5 w-3.5" />
                      </button>
                      {kernelReady && group.now && <button
                        type="button"
                        onClick={() => revealNode(group.name, group.now)}
                        className="flex h-6 w-6 items-center justify-center rounded-md text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)] disabled:opacity-35"
                        title={tr("定位当前选中节点")}
                      >
                        <Crosshair className="h-3.5 w-3.5" />
                      </button>}
                    </div>

                    <button
                      type="button"
                      aria-label={isCollapsed ? tr("展开策略组") : tr("折叠策略组")}
                      onClick={() => setCollapsed((p) => ({ ...p, [group.name]: !isCollapsed }))}
                      className="flex h-7 w-7 items-center justify-center rounded-lg text-[var(--ds-text-secondary)] hover:bg-[var(--ds-control-bg)] hover:text-[var(--ds-text-primary)]"
                    >
                      {isCollapsed ? (
                        <ChevronRight className="h-4 w-4" />
                      ) : (
                        <ChevronDown className="h-4 w-4" />
                      )}
                    </button>
                  </div>
                </div>

                {/* Size-Aware Apple Node Bento Grid */}
                {!isCollapsed && (
                  <div className={`border-t border-[var(--ds-separator)] ${readOnly ? "px-4 py-1.5" : "p-3"}`}>
                    <div className={`hig-node-grid ${readOnly ? "gap-x-6! gap-y-0!" : ""}`} role="list">
                      {visible.map((nodeName) => {
                        const strategy = strategies.includes(nodeName);
                        const displayName = strategy ? choiceLabel(nodeName) : maskNodeName(choiceLabel(nodeName), hideIp);
                        const info = effectiveData.nodes[nodeName];
                        const selected = kernelReady && group.now === nodeName;
                        const pending = switching?.group === group.name && switching.node === nodeName;
                        const owner = manualGroups.get(nodeName);
                        const hiddenOnly = !owner && hiddenMembers.has(nodeName);
                        const hint = ungrouped ? tr("全局模式下可选")
                          : owner ? tr("可在「{0}」中切换", owner)
                          : hiddenOnly ? tr("可在显示选项中开启「显示隐藏代理组」。") : tr("未加入手动组");
                        const testing = testingNodes.has(nodeName);
                        const unavailable = isNodeUnavailable(nodeName);
                        const shBinding = selfHostedByTag.get(nodeName);
                        const canManageSelfHosted =
                          !strategy && Boolean(activeProfileId) && isProxyNode(info?.type);
                        const delay = unavailable ? null : info?.delay_ms;
                        const hasDelay = delay != null && delay > 0;
                        const dotClass = unavailable
                          ? "bg-[var(--ds-red)]"
                          : !hasDelay
                            ? "bg-[var(--ds-text-secondary)]/40"
                            : delay < 250
                              ? "bg-[var(--ds-green)]"
                              : delay < 600
                                ? "bg-[var(--ds-amber)]"
                                : "bg-[var(--ds-red)]";
                        const delayTextClass = unavailable
                          ? "text-[var(--ds-red)]"
                          : !hasDelay
                            ? "text-[var(--ds-text-secondary)]"
                            : delay < 250
                              ? "text-[var(--ds-green)]"
                              : delay < 600
                                ? "text-[var(--ds-amber)]"
                                : "text-[var(--ds-red)]";

                        return (
                          <div
                            role="listitem"
                            id={JSON.stringify([group.name, nodeName])}
                            key={nodeName}
                            title={readOnly ? `${displayName} · ${hint}` : undefined}
                            style={{ contentVisibility: "auto", containIntrinsicSize: isCompact ? "auto 42px" : "auto 60px" }}
                            onContextMenu={(e) => {
                              e.preventDefault();
                              if (strategy) return;
                              setMenu({
                                x: e.clientX,
                                y: e.clientY,
                                items: [
                                  ...(selectable && !switching ? [{
                                    id: "select",
                                    label: tr("切换到此节点"),
                                    onSelect: () => handleSelect(group, nodeName),
                                  }] : []),
                                  ...(readOnly && owner && (!viewPrefs.hideUnavailableNodes || !unavailable) ? [{
                                    id: "reveal",
                                    label: tr("在「{0}」中显示", owner),
                                    onSelect: () => revealNode(owner, nodeName),
                                  }] : []),
                                  ...(kernelReady && !testing ? [{
                                    id: "delay",
                                    label: tr("测试节点延迟"),
                                    onSelect: () => handleTestSingle(nodeName),
                                  }] : []),
                                  ...(canManageSelfHosted && activeProfileId ? [{
                                    id: "self-hosted-manage",
                                    label: shBinding
                                      ? tr("管理自建服务器")
                                      : tr("连接自建服务器"),
                                    separatorBefore: true,
                                    onSelect: () => {
                                      setSelfHostedSheetTarget({
                                        profileId: activeProfileId,
                                        nodeTag: nodeName,
                                        tab: "security",
                                      });
                                    },
                                  }] : []),
                                  ...(canManageSelfHosted && shBinding?.ssh && activeProfileId ? [{
                                    id: "self-hosted-monitor",
                                    label: tr("服务器监控（只读）"),
                                    onSelect: () => {
                                      setSelfHostedSheetTarget({
                                        profileId: activeProfileId,
                                        nodeTag: nodeName,
                                        tab: "monitor",
                                      });
                                    },
                                  }, {
                                    id: "self-hosted-diagnose",
                                    label: tr("大模型联合诊断（只读）"),
                                    onSelect: () => {
                                      setSelfHostedSheetTarget({
                                        profileId: activeProfileId,
                                        nodeTag: nodeName,
                                        tab: "diagnose",
                                      });
                                    },
                                  }, {
                                    id: "self-hosted-upgrade",
                                    label: tr("升级与回滚评估（只读）"),
                                    onSelect: () => {
                                      setSelfHostedSheetTarget({
                                        profileId: activeProfileId,
                                        nodeTag: nodeName,
                                        tab: "upgrade",
                                      });
                                    },
                                  }] : []),
                                  ...(canManageSelfHosted && shBinding && activeProfileId ? [{
                                    id: "self-hosted-unbind",
                                    label: tr("解绑自建节点"),
                                    danger: true,
                                    onSelect: () => {
                                      setPendingUnbind({
                                        profileId: activeProfileId,
                                        nodeTag: nodeName,
                                      });
                                    },
                                  }] : []),
                                  {
                                    id: "copy",
                                    label: tr("复制节点名称"),
                                    separatorBefore: kernelReady || canManageSelfHosted,
                                    onSelect: () => {
                                      void copyTextToClipboard(
                                        nodeName,
                                        onNotify,
                                        tr("已复制 {0}", nodeName),
                                      );
                                    },
                                  },
                                ],
                              });
                            }}
                            className={`relative transition ${readOnly ? "" : "rounded-xl px-3.5"} ${
                              isCompact
                                ? "flex h-[42px] items-center justify-between gap-2.5"
                                : "flex min-h-[60px] flex-col justify-center gap-1.5 py-2.5"
                            } ${
                              !selectable
                                ? readOnly ? "" : "bg-[var(--ds-control-bg)]/50"
                                : selected
                                  ? "bg-[var(--ds-accent)]/14 ring-1 ring-[var(--ds-accent)]/65"
                                  : "border border-[var(--ds-separator)] bg-[var(--ds-surface)]/80 hover:border-[var(--ds-text-secondary)]/30 hover:bg-[var(--ds-surface)]"
                            }`}
                          >
                            {selectable && (
                              <button
                                type="button"
                                className="absolute inset-0 rounded-xl"
                                aria-label={displayName}
                                aria-pressed={selected}
                                aria-disabled={!!switching}
                                onKeyDown={e => {
                                  if ((e.key === "Enter" || e.key === " ") &&
                                      (e.nativeEvent.isComposing || e.keyCode === 229 || e.repeat)) e.preventDefault();
                                }}
                                onClick={() => handleSelect(group, nodeName)}
                              />
                            )}
                            <div className="flex min-w-0 flex-1 items-center gap-2">
                              {selected && selectable && (
                                <span className="flex h-4 w-4 shrink-0 items-center justify-center rounded-full bg-[var(--ds-accent)] text-white">
                                  <Check className="h-2.5 w-2.5 stroke-[3]" />
                                </span>
                              )}
                              <div className="min-w-0">
                                <div className="flex items-center gap-1.5 min-w-0">
                                  <div className={`truncate text-[13px] tracking-[-0.01em] ${selected
                                    ? "font-semibold text-[var(--ds-text-primary)]" : "font-medium"}`}>
                                    {displayName}
                                  </div>
                                  {shBinding && (
                                    <span
                                      className="inline-flex shrink-0 items-center gap-0.5 rounded-full bg-[var(--ds-accent)]/12 px-1.5 py-0.5 text-[9.5px] font-medium text-[var(--ds-accent)]"
                                      title={
                                        shBinding.trusted_cert_pin
                                          ? tr("自建节点 · 已绑定可信叶证书指纹")
                                          : tr("自建节点")
                                      }
                                    >
                                      <ShieldCheck className="h-2.5 w-2.5" />
                                      {!isCompact && (shBinding.trusted_cert_pin ? tr("已钉证") : tr("自建"))}
                                    </span>
                                  )}
                                </div>
                              </div>
                              {pending && (
                                <span role="status" className="shrink-0 text-[11px] text-[var(--ds-accent)]">
                                  {tr("切换中…")}
                                </span>
                              )}
                            </div>

                            {!strategy && <div className="flex items-center justify-between gap-2">
                              {!isCompact && (
                                <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                                  <span className="mono rounded-md bg-black/6 px-1.5 py-0.5 text-[10px] font-medium text-[var(--ds-text-secondary)] dark:bg-white/10">
                                    {formatProtocolLabel(info?.type)}
                                  </span>
                                  {info?.udp === true && (
                                    <span className="mono rounded-md bg-black/5 px-1.5 py-0.5 text-[10px] text-[var(--ds-text-secondary)] dark:bg-white/8">
                                      udp
                                    </span>
                                  )}
                                </div>
                              )}
                              {(kernelReady || (canManageSelfHosted && activeProfileId)) && (
                                <div className="ml-auto flex shrink-0 items-center gap-1">
                                  {kernelReady && (
                                    <button
                                      type="button"
                                      disabled={testing}
                                      onClick={() => handleTestSingle(nodeName)}
                                      className={`relative mono inline-flex shrink-0 items-center gap-1.5 rounded-md px-1.5 py-0.5 text-right font-medium tabular-nums transition hover:bg-black/6 dark:hover:bg-white/10 ${isCompact ? "text-[12px]" : "text-[11.5px]"} ${readOnly && !hasDelay && !unavailable ? "text-[var(--ds-accent)]" : delayTextClass}`}
                                      aria-label={tr("测试「{0}」的延迟", nodeName)}
                                      title={tr("点击单独测速")}
                                    >
                                      {!isCompact && <span className={`h-1.5 w-1.5 rounded-full ${dotClass}`} />}
                                      {testing ? tr("测速中") : unavailable ? tr("超时") : hasDelay ? `${delay} ms` : tr("测速")}
                                    </button>
                                  )}
                                  {canManageSelfHosted && activeProfileId && (
                                    <button
                                      type="button"
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        setSelfHostedSheetTarget({
                                          profileId: activeProfileId,
                                          nodeTag: nodeName,
                                          tab: "security",
                                        });
                                      }}
                                      className={`relative inline-flex shrink-0 items-center gap-1 rounded-md px-1.5 py-0.5 font-medium transition hover:bg-black/6 dark:hover:bg-white/10 ${isCompact ? "text-[11px]" : "text-[11px]"} ${
                                        shBinding
                                          ? "text-[var(--ds-accent)]"
                                          : "text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
                                      }`}
                                      aria-label={shBinding ? tr("管理自建服务器「{0}」", nodeName) : tr("连接自建服务器「{0}」", nodeName)}
                                      title={shBinding ? tr("管理自建服务器") : tr("连接自建服务器")}
                                    >
                                      <ShieldCheck className="h-3 w-3 shrink-0" />
                                      {!isCompact && <span>{shBinding ? tr("管理") : tr("自建")}</span>}
                                    </button>
                                  )}
                                </div>
                              )}
                            </div>}
                          </div>
                        );
                      })}
                    </div>

                    {visible.length === 0 && (
                      <div className="py-6 text-center text-[12px] text-[var(--ds-text-secondary)]">
                        {groupFilters[group.name]
                          ? tr("未找到匹配「{0}」的节点", groupFilters[group.name])
                          : tr("当前策略组无可用节点（可在右上角关闭「隐藏不可用节点」）")}
                      </div>
                    )}
                  </div>
                )}
              </section>
            );
          })}
      </div>

      {effectiveData && visibleGroups.length === 0 && (
        <div className="hig-card rounded-2xl p-10 text-center text-[12px] text-[var(--ds-text-secondary)]">
          {tr("当前配置中未解析出可展示的策略组或代理节点，请前往「分流覆写」页检查编译后的 sing-box JSON 与告警。")}
        </div>
      )}

      {menu && <ContextMenu x={menu.x} y={menu.y} items={menu.items} onClose={() => setMenu(null)} />}

      {fleetOpen && (
        <SelfHostedFleetSheet
          open={fleetOpen}
          hideIp={hideIp}
          activeProfileId={activeProfileId ?? null}
          candidates={activeProfileId ? Object.entries(effectiveData?.nodes ?? {})
            .filter(([name, n]) => /^(shadowsocks|ss|hy2|hysteria2)$/i.test(n.type) &&
              !fleetOverview.items.some(i => i.binding.profile_id === activeProfileId && i.current_node_tag === name && i.endpoint_present_in_profile))
            .map(([name]) => name) : []}
          onRemoved={() => void loadSelfHostedNodes(activeProfileId)}
          onClose={() => setFleetOpen(false)}
          onLocateNode={locateSelfHostedNode}
          onOpenNodeManage={(pid, tag, tab = "security") => {
            const matchedItem = fleetOverview.items.find(
              (i) => i.binding.profile_id === pid && (i.current_node_tag ?? i.binding.last_node_tag) === tag,
            );
            setSelfHostedSheetTarget({
              profileId: pid,
              profileName: matchedItem && !matchedItem.is_active_profile ? matchedItem.profile_name : undefined,
              nodeTag: tag,
              tab,
            });
          }}
          onNotify={onNotify}
        />
      )}

      {selfHostedSheetTarget && (
        <SelfHostedNodeSheet
          key={`${selfHostedSheetTarget.profileId}:${selfHostedSheetTarget.nodeTag}`}
          profileId={selfHostedSheetTarget.profileId}
          profileName={selfHostedSheetTarget.profileName}
          nodeTag={selfHostedSheetTarget.nodeTag}
          hideIp={hideIp}
          kernelReady={kernelReady && selfHostedSheetTarget.profileId === activeProfileId}
          pageVisible={pageVisible}
          initialTab={selfHostedSheetTarget.tab}
          onClose={() => {
            setSelfHostedSheetTarget(null);
          }}
          onChanged={() => {
            void loadSelfHostedNodes(activeProfileId);
            void refreshSelfHostedFleet();
            if (kernelReady) void loadLive();
            else void loadPreview();
          }}
          onNotify={onNotify}
        />
      )}

      {pendingUnbind && (
        <ConfirmSheet
          title={tr("解绑自建节点")}
          message={tr(
            "确定解除节点「{0}」的自建绑定吗？将同时清除 SSH 配置、本地可信证书指纹与定期巡检策略（不会修改远端服务器）。",
            maskNodeName(pendingUnbind.nodeTag, hideIp),
          )}
          action={tr("确认解绑")}
          onCancel={() => setPendingUnbind(null)}
          onConfirm={async () => {
            const target = pendingUnbind;
            try {
              await api.unbindSelfHostedNode(target.profileId, target.nodeTag);
              if (target.profileId === activeProfileId) {
                void loadSelfHostedNodes(activeProfileId);
              }
              void refreshSelfHostedFleet();
              onNotify(tr("已解除自建节点绑定并清理本地可信指纹。"));
            } catch (err) {
              onNotify(formatError(err));
            } finally {
              setPendingUnbind(null);
            }
          }}
        />
      )}
    </div>
  );
});
