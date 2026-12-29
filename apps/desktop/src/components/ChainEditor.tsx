import { useEffect, useMemo, useRef, useState } from "react";
import { ArrowRight, RefreshCw } from "lucide-react";
import { api, formatError, maskNodeName } from "../api";
import { scrubIpAddresses } from "../ipPrivacy";
import {
  chainChoices,
  chainImpact,
  chainNodes,
  chainScope,
  isolatedChainScope,
  isGroup,
  type ChainAction,
  type ChainChange,
  type ChainPreview,
  type ChainRuleItem,
} from "../chain";
import { tr, useLanguage } from "../interface";
import type { RuntimeSnapshot } from "../types";
import { ConfirmSheet } from "./ConfirmSheet";
import { Group, Row } from "./settings/Controls";
import "./settings/settings.css";

function resultInfo(
  status: string,
  canReloadTun = false,
): { text: string; tone: "ok" | "warn" | "error" } {
  const messages: Record<string, { text: string; tone: "ok" | "warn" | "error" }> = {
    draft: { text: tr("草稿保存在本机，启动时不会自动应用。"), tone: "warn" },
    pending: { text: tr("链式代理规则已保存，启动内核后即可生效。"), tone: "ok" },
    removed: { text: tr("已删除该链式代理规则，原节点不受影响。"), tone: "ok" },
    tun_pending: {
      text: canReloadTun
        ? tr("链式代理规则已保存，点击下方「重载 TUN 生效」即可应用。")
        : tr("链式代理规则已保存，请重新开启 TUN 使其生效。"),
      tone: "warn",
    },
    tun_kill_switch_pending: {
      text: tr("链式代理规则已保存。当前断线保护已开启，解除保护并重载 TUN 后即可生效。"),
      tone: "warn",
    },
    tun_switched: {
      text: tr("已核对 TUN 策略组选择，尚未验证实际流量。"),
      tone: "ok",
    },
    tun_applied: {
      text: tr("TUN 已重载并核对策略组选择，尚未验证实际流量。"),
      tone: "ok",
    },
    global_partial: {
      text: tr("策略组已选中链式节点，但全局出口未跟随。请核对当前选择。"),
      tone: "warn",
    },
    global_unknown: {
      text: tr("无法确认全局出口是否跟随，已停止重试。请核对两项选择。"),
      tone: "warn",
    },
    verified: {
      text: tr("链式代理已生效并验证通过，目标流量已确认经由新链路。"),
      tone: "ok",
    },
    verified_after_error: {
      text: tr("链式代理已生效并验证通过（写入曾短暂超时，回读与新连接均已确认）。"),
      tone: "ok",
    },
    unverified: {
      text: tr("链式代理已应用并切换到目标策略组。当前组未匹配自动公网对照，可在「网络检测」核对出口。"),
      tone: "ok",
    },
    http_only: {
      text: tr("链式代理已生效并观测到目标链路，但测试站点返回了非 200 状态或人机验证。"),
      tone: "warn",
    },
    updated: { text: tr("规则状态已更新，策略组已同步核对。"), tone: "ok" },
    rolled_back: { text: tr("目标链路复测失败，已自动恢复原规则和原选择。"), tone: "error" },
    reload_restored: { text: tr("重载内核失败，已自动恢复原配置和选择。"), tone: "error" },
    reload_unknown: { text: tr("重载未完成，请检查内核状态与下方规则。"), tone: "error" },
    reload_mismatch: { text: tr("重载后的策略组选择已变化，已停止自动切换。"), tone: "warn" },
    write_failed: { text: tr("未能切换到链式节点，请检查内核连接。"), tone: "error" },
    write_unknown: { text: tr("切换结果不明，已停止重试，请核对当前选择。"), tone: "warn" },
    read_failed: { text: tr("无法回读策略组状态，请检查内核连接并刷新。"), tone: "error" },
    mismatch: { text: tr("回读结果与预期不符，请核对当前策略组选择。"), tone: "warn" },
    rollback_failed: { text: tr("无法确认回滚结果，请核对规则和当前选择。"), tone: "error" },
    superseded: { text: tr("线路或网络已变化，已停止自动回滚并保留当前选择。"), tone: "warn" },
    acknowledged: { text: tr("已确认并保留当前状态。"), tone: "ok" },
  };
  return messages[status] ?? { text: tr("无法检查当前配置"), tone: "error" };
}

function consumerLabel(tag: string, display: (t: string) => string) {
  if (tag === "dns") return tr("远程 DNS 解析");
  if (tag === "rule_set") return tr("规则集下载");
  if (tag === "GLOBAL") return tr("全局模式");
  if (tag === "独立路由或默认出口") return tr("默认路由");
  return display(tag);
}

export function ChainEditor({ profileId, onApplied, title, hideIp, active = true, revision }: {
  hideIp: boolean;
  profileId?: string | null;
  title?: string;
  active?: boolean;
  revision?: number;
  onApplied?: (snapshot: RuntimeSnapshot) => void;
}) {
  const language = useLanguage();
  const [preview, setPreview] = useState<ChainPreview | null>(null);
  const [transit, setTransit] = useState("");
  const [landing, setLanding] = useState("");
  const [target, setTarget] = useState("");
  const [confirm, setConfirm] = useState<ChainChange | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [feedback, setFeedback] = useState<{ text: string; tone: "ok" | "warn" | "error" } | null>(null);
  const generation = useRef(0);
  const mountedRef = useRef(false);
  const busyRef = useRef(false);
  const confirmRef = useRef<ChainChange | null>(null);
  busyRef.current = busy;
  confirmRef.current = confirm;

  function choose(exit: string, relay: string, nextGroup?: string) {
    setLanding(exit);
    setTransit(relay);
    if (nextGroup !== undefined) setTarget(nextGroup);
    setFeedback(null);
  }

  async function refresh(initial = false) {
    if (!profileId) return;
    const seq = ++generation.current;
    setBusy(true);
    setError("");
    try {
      const data = await api.chainPreview(profileId);
      if (seq !== generation.current) return;
      setPreview(data);
      if (initial && data.draft) {
        choose(data.draft.landing, data.draft.transit, "");
      }
    } catch (reason) {
      if (seq === generation.current) {
        setPreview(null);
        setError(formatError(reason));
      }
    } finally {
      if (seq === generation.current) setBusy(false);
    }
  }

  useEffect(() => {
    mountedRef.current = false;
    void refresh(true).finally(() => {
      mountedRef.current = true;
    });
    return () => { generation.current++; };
  }, [profileId]);

  useEffect(() => {
    if (!mountedRef.current || !active || !profileId) return;
    if (busyRef.current || confirmRef.current) return;
    void refresh(false);
  }, [active, revision]);

  const nodes = useMemo(() => chainNodes(preview ?? {}), [preview]);
  // Distinguish two masked nodes on the same subnet without changing their IPC tags.
  const names = useMemo(() => {
    const labels = new Map<string, string>();
    if (hideIp) {
      for (const tag of nodes.keys()) {
        const masked = maskNodeName(tag, true);
        if (masked !== tag) labels.set(tag, `${masked} (#${labels.size + 1})`);
      }
    }
    return labels;
  }, [hideIp, nodes]);
  const display = (tag: string) => names.get(tag) ?? maskNodeName(tag, hideIp);

  const choices = useMemo(() => chainChoices(nodes, new Map(), []), [nodes]);
  const { exits, relays } = choices;
  const scope = useMemo(
    () => isolatedChainScope(nodes, choices, landing, transit, target, preview?.global_follow),
    [nodes, choices, landing, transit, target, preview?.global_follow],
  );
  const { groups, group, groupConsumers, hasAnySelector, cycleBlocked } = scope;
  const isTunLive = !!preview?.tun_live;
  const isLive = !!(preview?.running || isTunLive);
  const canReloadTun = isTunLive && !preview?.kill_switch;
  const globalFollow = preview?.global_follow ?? null;
  const globalSelection = preview?.global_selection ?? null;
  const globalMismatch =
    isLive &&
    preview?.routing_mode === "global" &&
    !!globalFollow &&
    !!globalSelection &&
    globalSelection !== globalFollow;
  const willFollowGlobal = globalMismatch && group === globalFollow;

  const pairValid =
    !!transit &&
    !!landing &&
    transit !== landing &&
    relays.some(n => n.tag === transit) &&
    exits.some(n => n.tag === landing);
  const recovery = preview?.recovery;
  const locked = busy || !!recovery || !!preview?.repair_only;
  const canApply = !locked && pairValid && !!group;
  const removable = useMemo(() => new Set(preview?.offline_removals ?? []), [preview]);

  const listSep = language === "en" ? ", " : "、";
  const formatConsumers = (consumers: string[]) =>
    consumers.map(tag => consumerLabel(tag, display)).join(listSep);

  const consumersText = useMemo(
    () => formatConsumers(groupConsumers),
    [groupConsumers, names, hideIp, language],
  );

  const inPlaceConflicts = (r: ChainRuleItem) =>
    chainScope(nodes, choices, r.landing_tag, "", r.group ?? "").conflicts;

  const missingSelection =
    (!!transit && !relays.some(n => n.tag === transit)) ||
    (!!landing && !exits.some(n => n.tag === landing));

  const guidance = !profileId
    ? tr("请先在左侧或顶部选择一个订阅配置。")
    : !preview
      ? (error ? "" : tr("正在读取当前订阅节点…"))
      : preview.repair_only
        ? tr("已保存的链式规则无法编译。请先停止内核和 TUN，在下方删除失效规则，或恢复原节点。")
        : !exits.length || relays.length < 2
          ? tr("当前订阅至少需要 2 个代理节点才能组合链式代理。")
          : !hasAnySelector
            ? tr("当前订阅缺少可切换的策略组（selector），无法挂载链式节点。")
            : cycleBlocked
              ? tr("所选中转节点会与策略组形成循环，请更换中转节点。")
              : missingSelection
                ? tr("当前配置中缺少节点，请核对名称")
                : !transit && !landing
                  ? tr("依次选择中转节点和落地节点，系统会在所选策略组中创建独立链式节点。")
                  : !transit
                    ? tr("请选择第 1 步的中转节点。")
                    : !landing
                      ? tr("请选择第 2 步的落地节点。")
                      : transit === landing
                        ? tr("中转节点和落地节点不能相同，请重新选择。")
                        : !group
                          ? tr("请选择第 3 步的生效策略组，然后点击右侧按钮应用。")
                          : "";

  async function submit(change: ChainChange) {
    const seq = generation.current;
    setBusy(true);
    setFeedback(null);
    setError("");
    try {
      const response = await api.changeChain(change);
      if (seq !== generation.current) return;
      const v = response.verification;
      const info = resultInfo(response.status, canReloadTun);
      const detail = v?.host
        ? " " + tr("（{0} · HTTP {1} · 对照 {2}）", v.host, v.http ?? "—", v.control_http ?? "—")
        : "";
      setFeedback({ text: info.text + detail, tone: info.tone });
      if (change.action !== "draft") await onApplied?.(response.snapshot);
    } catch (reason) {
      if (seq === generation.current) setFeedback({ text: formatError(reason), tone: "error" });
    } finally {
      if (seq === generation.current) await refresh();
    }
  }

  async function handleReloadTun() {
    if (busy || !canReloadTun) return;
    const seq = generation.current;
    setBusy(true);
    setFeedback(null);
    setError("");
    try {
      const snap = await api.reloadTun();
      if (seq !== generation.current) return;
      setFeedback({ text: tr("TUN 已重载，链式代理配置已同步。"), tone: "ok" });
      await onApplied?.(snap);
    } catch (reason) {
      if (seq === generation.current) {
        const cancelled =
          typeof reason === "object" &&
          reason !== null &&
          "code" in reason &&
          (reason as { code?: string }).code === "authorization_cancelled";
        setFeedback(
          cancelled
            ? { text: tr("已取消管理员授权，当前 TUN 保持不变。"), tone: "warn" }
            : { text: formatError(reason), tone: "error" },
        );
      }
    } finally {
      if (seq === generation.current) await refresh();
    }
  }

  async function handleFollowGlobal() {
    if (busy || !globalFollow) return;
    const seq = generation.current;
    setBusy(true);
    setFeedback(null);
    setError("");
    try {
      const proxies = await api.getProxies();
      if (seq !== generation.current) return;
      if (!proxies.controller_id) {
        setFeedback({ text: tr("无法回读策略组状态，请检查内核连接并刷新。"), tone: "error" });
        return;
      }
      await api.selectProxy(proxies.controller_id, "GLOBAL", globalFollow);
      if (seq !== generation.current) return;
      const observed = await api.getProxies();
      if (seq !== generation.current) return;
      if (observed.controller_id !== proxies.controller_id ||
          observed.groups.find(g => g.name === "GLOBAL")?.now !== globalFollow) {
        setFeedback(resultInfo("global_unknown"));
        return;
      }
      setFeedback({ text: tr("全局代理已切换为跟随「{0}」。", display(globalFollow)), tone: "ok" });
    } catch (reason) {
      if (seq === generation.current) setFeedback({ text: formatError(reason), tone: "error" });
    } finally {
      if (seq === generation.current) await refresh();
    }
  }

  function prepare(change: Omit<ChainChange, "profile" | "version">, direct = false) {
    if (!profileId || !preview || busy) return;
    const full: ChainChange = { profile: profileId, version: preview.version, ...change };
    if (full.action === "draft" || direct) void submit(full);
    else setConfirm(full);
  }

  function ruleLoaded(r: ChainRuleItem) {
    return r.loaded_in_runtime ?? (!!preview?.running && !!r.active_in_config);
  }

  function ruleBadge(r: ChainRuleItem) {
    if (preview?.repair_only || !nodes.has(r.landing_tag) || !nodes.has(r.transit_tag)) {
      return { text: tr("配置已失效"), cls: "bg-[var(--ds-red)]/14 text-[var(--ds-red)]" };
    }
    if (!r.enabled) {
      return { text: tr("已停用"), cls: "bg-[var(--ds-text-secondary)]/14 text-[var(--ds-text-secondary)]" };
    }
    const loaded = ruleLoaded(r);
    if (isLive && r.active_in_group) {
      if (preview?.routing_mode === "global" && globalSelection !== r.group) {
        return { text: tr("组内已选 · 全局未跟随"), cls: "bg-[var(--ds-amber)]/14 text-[var(--ds-amber)]" };
      }
      return { text: tr("生效中"), cls: "bg-[var(--ds-green)]/14 text-[var(--ds-green)]" };
    }
    if (isLive && loaded) {
      return { text: tr("已就绪 · 未选中"), cls: "bg-[var(--ds-amber)]/14 text-[var(--ds-amber)]" };
    }
    if (isTunLive && r.active_in_config && !loaded) {
      return { text: tr("待重载 TUN"), cls: "bg-[var(--ds-amber)]/14 text-[var(--ds-amber)]" };
    }
    if (r.active_in_config) {
      return { text: tr("待启动生效"), cls: "bg-[var(--ds-accent)]/14 text-[var(--ds-accent)]" };
    }
    return { text: tr("未生效"), cls: "bg-[var(--ds-amber)]/14 text-[var(--ds-amber)]" };
  }

  const actionTitle = (action: ChainAction) =>
    action === "acknowledge" ? tr("保留当前状态")
      : action === "remove" ? tr("删除链式代理")
      : action === "disable" ? tr("停用链式代理")
      : (preview?.running || canReloadTun) ? tr("应用链式代理") : tr("保存链式代理");

  const impactNote = (c: ChainChange) => {
    const { replaced, released } = chainImpact(preview?.rules ?? [], c);
    return (replaced
      ? tr("将替换该落地节点已有的链路「{0} → {1}」。", display(replaced.transit_tag), display(replaced.landing_tag))
      : "")
      + (released
        ? tr("策略组「{0}」将改用「{1}」。", display(released.group), display(released.tag))
          + (released.proxy_only ? "" : tr("该出口可能直连，网站会看到本机 IP。"))
        : "");
  };

  const confirmMessage = (c: ChainChange) => {
    if (c.action === "acknowledge") {
      return tr("请先核对当前规则和节点。确认后清除本次恢复记录，不会重新写入或切组。");
    }
    if (c.action === "remove") {
      return tr("确定删除链式代理「{0} → {1}」？原节点不受影响。", display(c.transit), display(c.landing))
        + impactNote(c)
        + (preview?.running
          ? tr("重载内核可能短暂断开现有连接。")
          : c.reload_tun
            ? tr("将重载 TUN 使其生效（只需一次管理员授权）。")
            : "");
    }
    if (c.action === "disable") {
      return tr("确定停用链式代理「{0} → {1}」？停用后可在下方随时重新启用。", display(c.transit), display(c.landing))
        + impactNote(c)
        + (preview?.running
          ? tr("重载内核可能短暂断开现有连接。")
          : c.reload_tun
            ? tr("将重载 TUN 使其生效（只需一次管理员授权）。")
            : "");
    }
    const base = c.isolated
      ? tr("将在策略组「{0}」中创建并切换到独立链式节点「{1} → {2}」，原节点及其他策略组不受影响。",
          display(c.group), display(c.transit), display(c.landing))
      : tr("仅当前订阅 · {0} · {1} → {2}。", display(c.group), display(c.transit), display(c.landing));
    const actionConsumers = c.isolated
      ? isolatedChainScope(nodes, choices, c.landing, c.transit, c.group, globalFollow).groupConsumers
      : [];
    const sharedNote = c.isolated && actionConsumers.length > 0
      ? tr("注意：「{0}」同时承载 {1}。", display(c.group), formatConsumers(actionConsumers))
      : "";
    const globalNote = c.follow_global && globalFollow === c.group
      ? tr("同时将全局代理切回跟随「{0}」。", display(c.group))
      : "";
    const runtimeNote = preview?.running
      ? tr("应用时会重载内核（可能短暂断开现有连接），并自动核对策略组切换结果。")
      : c.reload_tun
        ? tr("将重载 TUN 使其生效（只需一次管理员授权），并自动切换至该链式节点。")
        : preview?.tun && preview?.kill_switch
          ? tr("当前已开启断线保护，规则将先保存，解除保护并重载 TUN 后生效。")
          : preview?.tun
            ? tr("保存后点击「重载 TUN 生效」即可应用。")
            : tr("当前内核未运行，保存后将在下次启动时生效。");
    return base + impactNote(c) + sharedNote + globalNote + runtimeNote;
  };

  return (
    <div className="min-w-0 space-y-3 text-[13px]">
      <Group
        title={title ?? tr("链式代理")}
        note={tr("流量路径：本机 → 中转节点 → 落地节点 → 目标网站。网站看到的是落地节点的出口 IP，多一跳可能增加延迟。")}
      >
        {recovery && (
          <Row
            title={tr("上次操作尚未核实")}
            hint={
              (recovery.profile === profileId
                ? ""
                : tr("请切换到订阅「{0}」核对恢复记录。", display(recovery.profile_name ?? recovery.profile)))
              + tr(
                "{0} · 原选择 {1} · 预期 {2} · 当前 {3} · {4}",
                display(recovery.group) + " → " + display(recovery.landing),
                display(recovery.previous),
                display(recovery.expected),
                display(recovery.current ?? "—"),
                recovery.state === "before" ? tr("原规则") : recovery.state === "after" ? tr("新规则") : tr("规则已变化"),
              )
              + (recovery.previous_global ? tr(" · 全局出口原选 {0} · 预期 {1} · 当前 {2}",
                display(recovery.previous_global), display(recovery.group), display(recovery.current_global ?? "—")) : "")
            }
          >
            <button
              type="button"
              disabled={busy || recovery.profile !== profileId}
              className="pref-button"
              onClick={() => prepare({ action: "acknowledge", landing, transit, group })}
            >
              {tr("保留当前状态")}
            </button>
          </Row>
        )}

        {/* Step 1 & Step 2: Relay -> Landing */}
        <div className="pref-commands pref-chain">
          <label className="min-w-0 flex-1">
            <span className="mb-1.5 block text-[11px] text-[var(--ds-text-secondary)]">
              {tr("1. 中转节点（第一跳）")}
            </span>
            <select
              className="pref-field w-full truncate"
              aria-label={tr("中转节点")}
              value={transit}
              disabled={locked || !relays.length}
              onChange={e => {
                const nextTransit = e.target.value;
                const nextScope = isolatedChainScope(nodes, choices, landing, nextTransit, target, globalFollow);
                choose(landing, nextTransit, target && !nextScope.groups.some(g => g.tag === target) ? "" : undefined);
              }}
            >
              <option value="">{tr("选择中转节点")}</option>
              {relays.map(n => (
                <option key={n.tag} value={n.tag} disabled={n.tag === landing}>
                  {isGroup(n) ? tr("{0}（策略组）", display(n.tag)) : display(n.tag)}
                </option>
              ))}
            </select>
          </label>
          <ArrowRight aria-hidden className="h-[29px] w-4 shrink-0 text-[var(--ds-text-secondary)]" />
          <label className="min-w-0 flex-1">
            <span className="mb-1.5 block text-[11px] text-[var(--ds-text-secondary)]">
              {tr("2. 落地节点（最终出口）")}
            </span>
            <select
              className="pref-field w-full truncate"
              aria-label={tr("落地节点")}
              value={landing}
              disabled={locked || !exits.length}
              onChange={e => choose(e.target.value, transit)}
            >
              <option value="">{tr("选择落地节点")}</option>
              {exits.map(n => (
                <option key={n.tag} value={n.tag} disabled={n.tag === transit}>
                  {display(n.tag)}
                </option>
              ))}
            </select>
          </label>
        </div>

        {/* Step 3: Target Strategy Group + Primary Action */}
        <div className="pref-commands pref-chain">
          <label className="min-w-0 flex-1">
            <span className="mb-1.5 block text-[11px] text-[var(--ds-text-secondary)]">
              {tr("3. 生效策略组")}
            </span>
            <select
              className="pref-field w-full truncate"
              aria-label={tr("目标策略组")}
              value={group}
              disabled={locked || !groups.length}
              onChange={e => {
                setTarget(e.target.value);
                setFeedback(null);
              }}
            >
              {!groups.length ? (
                <option value="">{tr("当前配置没有可用策略组")}</option>
              ) : (
                groups.map(n => {
                  const sel = preview?.selections?.[n.tag];
                  const label = sel ? tr("{0}（当前：{1}）", display(n.tag), display(sel)) : display(n.tag);
                  return (
                    <option key={n.tag} value={n.tag}>
                      {label}
                    </option>
                  );
                })
              )}
            </select>
          </label>
          <div className="flex shrink-0 items-center gap-2">
            <button
              type="button"
              className="pref-button"
              disabled={busy || !profileId}
              onClick={() => {
                setFeedback(null);
                void refresh();
              }}
            >
              <RefreshCw aria-hidden="true" className={`size-3.5 ${busy ? "motion-safe:animate-spin" : ""}`} />
              <span>{tr("刷新")}</span>
            </button>
            <button
              type="button"
              className="pref-button pref-primary"
              disabled={!canApply}
              onClick={() => {
                const impact = chainImpact(preview?.rules ?? [], {
                  action: "apply",
                  landing,
                  transit,
                  group,
                });
                const existing = preview?.rules.find(
                  r => r.enabled && r.isolated && r.landing_tag === landing && r.transit_tag === transit && r.group === group,
                );
                const instantSwitch = isLive && !!existing && ruleLoaded(existing) && !impact.replaced && !impact.released;
                const offlineSafe = !isLive && !preview?.tun && !impact.replaced && !impact.released;
                prepare(
                  {
                    action: "apply",
                    landing,
                    transit,
                    group,
                    isolated: true,
                    reload_tun: canReloadTun && !instantSwitch,
                    follow_global: willFollowGlobal,
                  },
                  instantSwitch || offlineSafe,
                );
              }}
            >
              {(preview?.running || canReloadTun) ? tr("应用链式代理") : tr("保存链式代理")}
            </button>
          </div>
        </div>

        {/* Global mode / pending TUN status notices */}
        {globalMismatch && globalFollow && (
          <div className="pref-row">
            <div className="min-w-0 flex-1">
              <p className="text-[12.5px] font-medium text-[var(--ds-amber)]">
                {tr(
                  "当前为全局代理模式，全局出口固定在「{0}」，未跟随策略组「{1}」",
                  display(globalSelection ?? ""),
                  display(globalFollow),
                )}
              </p>
              <p className="pref-hint">
                {tr("链式节点位于策略组内，将全局代理切回跟随「{0}」后即可在全局模式生效。", display(globalFollow))}
              </p>
            </div>
            <button
              type="button"
              className="pref-button shrink-0"
              disabled={busy}
              onClick={() => void handleFollowGlobal()}
            >
              {tr("跟随 {0}", display(globalFollow))}
            </button>
          </div>
        )}

        {isTunLive && preview?.tun_needs_reload && (
          <div className="pref-row">
            <div className="min-w-0 flex-1">
              <p className="text-[12.5px] font-medium text-[var(--ds-amber)]">
                {preview.kill_switch
                  ? tr("链式规则已保存，当前断线保护已开启")
                  : tr("链式规则尚未同步到当前运行的 TUN")}
              </p>
              <p className="pref-hint">
                {preview.kill_switch
                  ? tr("请先在概览解除断线保护，再重载 TUN 使其生效。")
                  : tr("点击右侧按钮即可一次授权重载 TUN，无需手动开关。")}
              </p>
            </div>
            {canReloadTun && (
              <button
                type="button"
                className="pref-button pref-primary shrink-0"
                disabled={busy}
                onClick={() => void handleReloadTun()}
              >
                {tr("重载 TUN 生效")}
              </button>
            )}
          </div>
        )}

        {/* Live Preview Summary, Guidance, and Feedback */}
        {(guidance || canApply || feedback || error) && (
          <div className="pref-commands flex-col items-start gap-1.5">
            {guidance && <p className="pref-hint w-full">{guidance}</p>}
            {canApply && (
              <>
                <p className="pref-hint w-full text-[var(--ds-text-primary)]/90">
                  {preview?.running
                    ? tr(
                        "将在「{0}」中创建独立链式节点「{1} → {2}」并切换（当前选择：{3}），原节点不受影响。",
                        display(group),
                        display(transit),
                        display(landing),
                        display(preview.selections[group] ?? "—"),
                      )
                    : canReloadTun
                      ? tr(
                          "将在「{0}」中创建独立链式节点「{1} → {2}」，一次授权重载 TUN 后自动切换使用。",
                          display(group),
                          display(transit),
                          display(landing),
                        )
                      : preview?.tun
                        ? tr(
                            "将在「{0}」中创建独立链式节点「{1} → {2}」，保存后重载 TUN 即可生效。",
                            display(group),
                            display(transit),
                            display(landing),
                          )
                        : tr(
                            "将在「{0}」中创建独立链式节点「{1} → {2}」，内核启动后即可使用。",
                            display(group),
                            display(transit),
                            display(landing),
                          )}
                </p>
                {groupConsumers.length > 0 && (
                  <p className="pref-hint w-full text-[var(--ds-amber)]">
                    {tr(
                      "提示：「{0}」同时承载 {1}，切换该组时这些流量也会经由新链路。",
                      display(group),
                      consumersText,
                    )}
                  </p>
                )}
              </>
            )}
            {feedback && (
              <p
                role="status"
                className={`w-full break-words text-[12px] ${
                  feedback.tone === "error"
                    ? "text-[var(--ds-red)]"
                    : feedback.tone === "warn"
                      ? "text-[var(--ds-amber)]"
                      : "text-[var(--ds-green)]"
                }`}
              >
                {scrubIpAddresses(feedback.text, hideIp)}
              </p>
            )}
            {error && (
              <p role="alert" className="w-full break-words text-[12px] text-[var(--ds-red)]">
                {scrubIpAddresses(error, hideIp)}
              </p>
            )}
          </div>
        )}
      </Group>

      {preview && (
        <Group title={tr("已配置的链式代理")}>
          {preview.rules.length === 0 ? (
            <Row
              title={tr("尚未添加链式代理规则")}
              hint={tr("在上方依次选择中转节点、落地节点与生效策略组，点击应用即可自动创建独立链式节点。")}
            >
              <span />
            </Row>
          ) : (
            preview.rules.map(r => {
              const badge = ruleBadge(r);
              const ruleGroup = r.group ?? "";
              const isIsolated = !!r.isolated;
              const offlineRemovable = removable.has(r.landing_tag);
              const canOperateDirectly =
                !preview.repair_only &&
                !!ruleGroup &&
                (isIsolated || inPlaceConflicts(r).length === 0);
              const ruleNodesPresent =
                relays.some(n => n.tag === r.transit_tag) &&
                exits.some(n => n.tag === r.landing_tag) &&
                r.transit_tag !== r.landing_tag;
              const canActivate =
                canOperateDirectly &&
                ruleNodesPresent &&
                (isIsolated
                  ? isolatedChainScope(nodes, choices, r.landing_tag, r.transit_tag, ruleGroup, globalFollow).groups.some(
                      g => g.tag === ruleGroup,
                    )
                  : chainScope(nodes, choices, r.landing_tag, r.transit_tag, ruleGroup).group === ruleGroup);
              const loaded = ruleLoaded(r);
              const ruleFollowGlobal = globalMismatch && ruleGroup === globalFollow;
              const detailParts = [
                ruleGroup ? tr("策略组：{0}", display(ruleGroup)) : tr("未指定策略组"),
                isIsolated ? tr("独立链式节点") : tr("直接绑定原节点"),
              ];
              if (preview.repair_only) {
                detailParts.push(tr("未写入当前配置，请检查节点类型、循环引用和覆写规则"));
              } else if (!nodes.has(r.landing_tag) || !nodes.has(r.transit_tag)) {
                detailParts.push(tr("当前配置中缺少节点，请核对名称"));
              } else if (r.enabled && isLive && loaded && !r.active_in_group) {
                detailParts.push(tr("节点已就绪，点击「切换使用」即可立即生效"));
              } else if (r.enabled && isTunLive && r.active_in_config && !loaded) {
                detailParts.push(
                  preview.kill_switch
                    ? tr("规则已保存，解除断线保护并重载 TUN 后生效")
                    : tr("规则已保存，点击「重载 TUN 并启用」即可一步生效"),
                );
              }

              return (
                <div key={r.id} className="pref-row">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2 font-medium">
                      <span className="truncate">
                        {display(r.transit_tag)} → {display(r.landing_tag)}
                      </span>
                      <span className={`rounded-full px-2 py-0.5 text-[10.5px] font-medium ${badge.cls}`}>
                        {badge.text}
                      </span>
                    </div>
                    <p className="pref-hint">{detailParts.join(" · ")}</p>
                  </div>
                  <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                    {!r.enabled && canActivate && (
                      <button
                        type="button"
                        className="pref-button"
                        disabled={locked}
                        onClick={() =>
                          prepare({
                            action: "apply",
                            landing: r.landing_tag,
                            transit: r.transit_tag,
                            group: ruleGroup,
                            isolated: isIsolated,
                            reload_tun: canReloadTun,
                            follow_global: ruleFollowGlobal,
                          })
                        }
                      >
                        {tr("启用")}
                      </button>
                    )}
                    {r.enabled &&
                      isLive &&
                      loaded &&
                      !r.active_in_group &&
                      canActivate && (
                        <button
                          type="button"
                          className="pref-button pref-primary"
                          disabled={locked}
                          onClick={() =>
                            prepare(
                              {
                                action: "apply",
                                landing: r.landing_tag,
                                transit: r.transit_tag,
                                group: ruleGroup,
                                isolated: isIsolated,
                                reload_tun: false,
                                follow_global: ruleFollowGlobal,
                              },
                              true,
                            )
                          }
                        >
                          {tr("切换使用")}
                        </button>
                      )}
                    {r.enabled &&
                      canReloadTun &&
                      r.active_in_config &&
                      !loaded &&
                      canActivate && (
                        <button
                          type="button"
                          className="pref-button pref-primary"
                          disabled={locked}
                          onClick={() =>
                            prepare({
                              action: "apply",
                              landing: r.landing_tag,
                              transit: r.transit_tag,
                              group: ruleGroup,
                              isolated: isIsolated,
                              reload_tun: true,
                              follow_global: ruleFollowGlobal,
                            })
                          }
                        >
                          {tr("重载 TUN 并启用")}
                        </button>
                      )}
                    {r.enabled && canOperateDirectly && (
                      <button
                        type="button"
                        className="pref-button"
                        disabled={locked}
                        onClick={() =>
                          prepare({
                            action: "disable",
                            landing: r.landing_tag,
                            transit: r.transit_tag,
                            group: ruleGroup,
                            isolated: isIsolated,
                            reload_tun: canReloadTun,
                          })
                        }
                      >
                        {tr("停用")}
                      </button>
                    )}
                    {!preview.repair_only && (
                      <button
                        type="button"
                        className="pref-button"
                        disabled={locked}
                        onClick={() => choose(r.landing_tag, r.transit_tag, ruleGroup)}
                      >
                        {tr("编辑")}
                      </button>
                    )}
                    {(offlineRemovable || canOperateDirectly) && (
                      <button
                        type="button"
                        className="pref-button pref-danger"
                        disabled={busy || !!recovery}
                        onClick={() =>
                          prepare({
                            action: "remove",
                            landing: r.landing_tag,
                            transit: r.transit_tag,
                            group: offlineRemovable ? "" : ruleGroup,
                            isolated: isIsolated,
                            reload_tun: canReloadTun,
                          })
                        }
                      >
                        {tr("删除")}
                      </button>
                    )}
                  </div>
                </div>
              );
            })
          )}
        </Group>
      )}

      {confirm && (
        <ConfirmSheet
          title={actionTitle(confirm.action)}
          action={actionTitle(confirm.action)}
          destructive={confirm.action === "remove"}
          onCancel={() => setConfirm(null)}
          onConfirm={() => submit(confirm)}
          message={confirmMessage(confirm)}
        />
      )}
    </div>
  );
}
