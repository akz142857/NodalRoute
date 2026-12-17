import { useEffect, useMemo, useRef, useState } from "react";
import { ArrowRight, RefreshCw } from "lucide-react";
import { api, formatError, maskNodeName } from "../api";
import { chainChoices, chainNodes, chainScope, isGroup, reachable, type ChainAction, type ChainChange, type ChainPreview } from "../chain";
import { tr } from "../interface";
import type { RuntimeSnapshot } from "../types";
import { ConfirmSheet } from "./ConfirmSheet";
import { Group, Row } from "./settings/Controls";
import "./settings/settings.css";

function resultText(status: string) {
  const messages: Record<string, string> = {
    draft: tr("草稿保存在本机，启动时不会自动应用。"),
    pending: tr("规则已保存。下次启动后请手动选择目标组并复测。"),
    removed: tr("已删除当前订阅的规则。"),
    tun_pending: tr("规则已保存。请重新开启 TUN 并检查目标组。"),
    verified: tr("新连接经过目标组和落地，目标与对照均有响应。出口 IP 未确认。"),
    verified_after_error: tr("写入返回异常，回读和新连接已确认目标线路。出口 IP 未确认。"),
    unverified: tr("已回读选择，未能验证新连接或独立对照。请检查网络活动。"),
    http_only: tr("已观察到目标线路和 HTTP 响应，服务可用性与出口 IP 未确认。"),
    updated: tr("规则已更新，已核对策略组选择。"),
    rolled_back: tr("目标复测失败，已恢复原规则并回读原选择。"),
    reload_restored: tr("重载失败，已恢复原配置和选择。"),
    reload_unknown: tr("重载未完成，请检查内核和当前规则。"),
    reload_mismatch: tr("重载后的组选择已变化，已停止切换。"),
    write_failed: tr("未切换到落地，请检查内核连接。"),
    write_unknown: tr("写入结果不明，已停止重试。请核对当前选择。"),
    read_failed: tr("无法回读，请检查内核连接并刷新。"),
    mismatch: tr("回读与预期不符，已停止写入，请核对当前选择。"),
    rollback_failed: tr("无法确认回滚结果，请核对规则和当前选择。"),
    superseded: tr("线路或网络已变化，已停止自动回滚，保留当前选择。"),
    acknowledged: tr("已保留当前状态。"),
  };
  return messages[status] ?? tr("无法检查当前配置");
}

export function ChainEditor({profileId, onApplied, title, hideIp}: {
  hideIp: boolean;
  profileId?: string | null; title?: string; onApplied?: (snapshot: RuntimeSnapshot) => void;
}) {
  const [preview, setPreview] = useState<ChainPreview | null>(null);
  const [transit, setTransit] = useState("");
  const [landing, setLanding] = useState("");
  const [target, setTarget] = useState("");
  const [confirm, setConfirm] = useState<ChainChange | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState("");
  const generation = useRef(0);
  function choose(exit: string, relay: string) {
    setLanding(exit);
    setTransit(relay);
    setTarget("");
    setResult("");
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
      if (initial && data.draft) choose(data.draft.landing, data.draft.transit);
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
    void refresh(true);
    return () => { generation.current++; };
  }, [profileId]);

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
  const { exits, relays, forward, reverse } = choices;
  const blockedExits = reachable(forward, transit), blockedRelays = reachable(reverse, landing);
  const { group, groups, conflicts } = chainScope(nodes, choices, landing, transit, target);
  const valid = exits.some(n => n.tag === landing) && relays.some(n => n.tag === transit) && !blockedExits.has(landing);
  const saved = preview?.rules.find(r => r.landing_tag === landing && r.transit_tag === transit);
  const recovery = preview?.recovery;
  const scopeBlocked = !group || conflicts.length > 0;
  const otherRefs = chainScope(nodes, choices, landing, "", group).conflicts;
  const locked = busy || !!recovery || !!preview?.repair_only;
  const removable = new Set(preview?.offline_removals);
  const hint = !profileId ? tr("请先选择订阅配置") : !preview ? (error ? "" : tr("正在检查当前配置…"))
    : preview.repair_only ? tr("已保存的链路无法编译。请先停止内核和 TUN，在下方删除失效规则，或恢复原节点。")
    : !exits.length || relays.length < 2 ? tr("当前配置没有可搭配的节点")
    : (landing && !nodes.has(landing)) || (transit && !nodes.has(transit)) ? tr("当前配置中缺少节点，请核对名称")
    : (landing && transit && !valid) || (transit && exits.every(n => blockedExits.has(n.tag))) || (landing && relays.every(n => blockedRelays.has(n.tag)))
      ? tr("没有可搭配的节点，请更换选择以避免循环。")
    : !valid ? "" : !groups.length ? tr("没有包含该落地的选择组，只能保存草稿。")
    : !group ? tr("请选择目标策略组。未选择时只保存草稿。")
    : conflicts.length ? tr("还会影响 {0}。请拆分独立落地或取消。", conflicts.map(v => v === "独立路由或默认出口" ? tr("独立路由或默认出口") : display(v)).join("、"))
    : preview.running ? tr("当前选择为 {0}。应用时只切换 {1}。", display(preview.selections[group] ?? "—"), display(group))
    : preview.tun ? tr("保存后请重新开启 TUN。") : tr("内核未运行，保存后待应用。");

  async function submit(change: ChainChange) {
    const seq = generation.current;
    setBusy(true);
    setResult("");
    setError("");
    try {
      const response = await api.changeChain(change);
      if (seq !== generation.current) return;
      const v = response.verification;
      setResult(resultText(response.status) + (v?.host ? " " + tr("{0} · HTTP {1} · 对照 {2}", v.host, v.http ?? "—", v.control_http ?? "—") : ""));
      if (change.action !== "draft") await onApplied?.(response.snapshot);
    } catch (reason) {
      if (seq === generation.current) setResult(formatError(reason));
    } finally {
      if (seq === generation.current) await refresh();
    }
  }
  function prepare(action: ChainAction) {
    if (!profileId || !preview || busy) return;
    const change = { profile: profileId, version: preview.version, action, landing, transit, group };
    if (action === "draft") void submit(change);
    else setConfirm(change);
  }
  const label = (action: ChainAction) => action === "acknowledge" ? tr("保留当前状态")
    : action === "remove" ? tr("删除") : action === "disable" ? tr("停用规则")
    : preview?.running ? tr("应用并复测") : tr("保存规则");

  return <div className="min-w-0 space-y-3 text-[13px]">
    <Group title={title ?? tr("链式代理")} note={tr("流量先经中转节点，再从落地节点访问网站。")}>
      {recovery && <Row title={tr("上次操作尚未核实")} hint={
        (recovery.profile === profileId ? "" : tr("请切换到订阅「{0}」核对恢复记录。", display(recovery.profile_name ?? recovery.profile))) + tr("{0} · 原选择 {1} · 预期 {2} · 当前 {3} · {4}",
        display(recovery.group) + " → " + display(recovery.landing), display(recovery.previous), display(recovery.expected), display(recovery.current ?? "—"),
        recovery.state === "before" ? tr("原规则") : recovery.state === "after" ? tr("新规则") : tr("规则已变化"))}>
        <button disabled={busy || recovery.profile !== profileId} className="pref-button" onClick={() => prepare("acknowledge")}>{label("acknowledge")}</button>
      </Row>}
      <div className="pref-commands pref-chain">
        <label className="min-w-0 flex-1">
          <span className="mb-1.5 block text-[11px] text-[var(--ds-text-secondary)]">{tr("中转节点")}</span>
          <select className="pref-field w-full truncate" aria-label={tr("中转节点")} value={transit}
            disabled={locked || !relays.length} onChange={e => choose(landing, e.target.value)}>
            <option value="">{tr("选择中转节点")}</option>
            {relays.map(n => <option key={n.tag} value={n.tag} disabled={blockedRelays.has(n.tag)}>
              {isGroup(n) ? tr("{0}（策略组）", display(n.tag)) : display(n.tag)}
            </option>)}
          </select>
        </label>
        <ArrowRight aria-hidden className="h-[29px] w-4 shrink-0 text-[var(--ds-text-secondary)]" />
        <label className="min-w-0 flex-1">
          <span className="mb-1.5 block text-[11px] text-[var(--ds-text-secondary)]">{tr("落地节点")}</span>
          <select className="pref-field w-full truncate" aria-label={tr("落地节点")} value={landing}
            disabled={locked || !exits.length} onChange={e => choose(e.target.value, transit)}>
            <option value="">{tr("选择落地节点")}</option>
            {exits.map(n => <option key={n.tag} value={n.tag} disabled={blockedExits.has(n.tag)}>{display(n.tag)}</option>)}
          </select>
        </label>
        <button className="pref-button" disabled={busy || !profileId} onClick={() => {setResult(""); void refresh();}}
          aria-label={tr("刷新")} title={tr("刷新")}><RefreshCw className="size-3.5" /></button>
      </div>
      {(valid || hint || result || error) && <div className="pref-commands">
        {valid && groups.length > 0 && <select className="pref-field flex-1 truncate" aria-label={tr("目标策略组")} value={group}
          disabled={locked} onChange={e => {setTarget(e.target.value); setResult("");}}>
          <option value="">{tr("目标策略组")}</option>
          {groups.map(n => <option key={n.tag} value={n.tag}>{display(n.tag)}</option>)}
        </select>}
        {valid && !recovery && !preview?.repair_only && <>
          {saved && group && !otherRefs.length && !removable.has(saved.landing_tag) && <>
            <button className="pref-button" disabled={busy} onClick={() => prepare("remove")}>{tr("删除")}</button>
            {saved.enabled && <button className="pref-button" disabled={busy} onClick={() => prepare("disable")}>{tr("停用规则")}</button>}
          </>}
          <button className="pref-button" disabled={busy} onClick={() => prepare(scopeBlocked ? "draft" : "apply")}>
            {scopeBlocked ? tr("保存草稿") : label("apply")}</button>
        </>}
        {hint && <p className="pref-hint w-full">{hint}</p>}
        {result && <p className="w-full break-words" role="status">{maskNodeName(result, hideIp)}</p>}
        {error && <p role="alert" className="w-full break-words text-[var(--ds-red)]">{maskNodeName(error, hideIp)}</p>}
      </div>}
    </Group>
    {!!preview?.rules.length && <Group title={tr("转发规则")}>
      {preview.rules.map(r => <Row key={r.id} title={display(r.transit_tag) + " → " + display(r.landing_tag)}
        hint={preview.repair_only ? tr("未写入当前配置，请检查节点类型、循环引用和覆写规则") : !r.enabled ? tr("已停用") : !nodes.has(r.landing_tag) || !nodes.has(r.transit_tag) ? tr("当前配置中缺少节点，请核对名称")
          : nodes.get(r.landing_tag)?.detour === r.transit_tag ? tr("已写入配置预览，启动或重载内核后使用")
          : tr("未写入当前配置，请检查节点类型、循环引用和覆写规则")}>
        {removable.has(r.landing_tag) ?
          <button className="pref-button" disabled={busy} onClick={() => profileId && setConfirm({
            profile: profileId, version: preview.version, action: "remove", group: "",
            landing: r.landing_tag, transit: r.transit_tag,
          })}>{tr("删除")}</button>
          : !preview.repair_only && <button className="pref-button" disabled={locked} onClick={() => choose(r.landing_tag, r.transit_tag)}>{tr("检查规则")}</button>}
      </Row>)}
    </Group>}
    {confirm && <ConfirmSheet title={label(confirm.action)} action={label(confirm.action)}
      destructive={confirm.action === "remove"} onCancel={() => setConfirm(null)} onConfirm={() => submit(confirm)}
      message={confirm.action === "acknowledge" ? tr("请先核对当前规则和节点。确认后清除本次恢复记录，不会重新写入或切组。")
        : confirm.action === "remove" && !confirm.group ? tr("仅删除当前订阅的规则 {0} → {1}，不会启动内核。", display(confirm.transit), display(confirm.landing))
        : tr("仅当前订阅 · {0} · {1} → {2}。", display(confirm.group), display(confirm.transit), display(confirm.landing))
          + (preview?.running ? tr("重载可能断开所有现有连接。") + (confirm.action === "apply" ? tr("将通过内核向匹配的服务和 Cloudflare 发起一次检测。") : "")
            : preview?.tun ? tr("保存后请重新开启 TUN。") : tr("内核未运行，保存后待应用。"))} />}
  </div>;
}
