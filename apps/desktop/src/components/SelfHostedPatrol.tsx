import { useState } from "react";
import { scrubIpAddresses } from "../ipPrivacy";
import { api, formatError, formatRelativeTime } from "../api";
import { coreText, tr } from "../interface";
import { PATROL_INTERVAL_OPTIONS_MINS } from "../selfHosted";
import { refreshSelfHostedFleet, useSelfHostedFleet } from "../selfHostedPatrolStore";
import type { SelfHostedFleetNodeItem } from "../types";

export function disabledReasonLabel(reason: string | null): string {
  switch (reason) {
    case "ssh_rebound":
      return tr("SSH 绑定已变更，定期巡检已自动停用");
    case "subscription_node_changed":
      return tr("订阅节点或端点已变动，定期巡检已自动停用");
    case "subscription_source_changed":
      return tr("订阅来源已更改或取消，定期巡检已自动停用");
    case "ssh_unbound":
      return tr("SSH 绑定已移除，定期巡检已自动停用");
    case "binding_changed":
    case "binding_removed":
      return tr("节点绑定状态已变动，定期巡检已自动停用");
    case "protocol_unsupported":
      return tr("当前协议不支持定期安全巡检，已自动停用");
    default:
      return reason ? tr("定期巡检已安全停用（{0}）", reason) : "";
  }
}

export function intervalLabel(mins: number): string {
  if (mins < 60) return tr("每 {0} 分钟", mins);
  const hours = Math.round(mins / 60);
  return tr("每 {0} 小时", hours);
}

export function PatrolControls({
  item,
  policyBusy,
  onChange: handleTogglePatrol,
}: {
  item: SelfHostedFleetNodeItem;
  policyBusy: boolean;
  onChange: (item: SelfHostedFleetNodeItem, enabled: boolean, mins: number) => Promise<void>;
}) {
  const canPatrol = !!item.binding.ssh && item.protocol_supported_for_audit && item.endpoint_present_in_profile;
  return (
    <>
      <label className="inline-flex items-center gap-1.5 cursor-pointer select-none">
        <input
          type="checkbox"
          checked={item.patrol_policy.enabled}
          disabled={policyBusy || (!item.patrol_policy.enabled && !canPatrol)}
          onChange={(e) => void handleTogglePatrol(item, e.target.checked, item.patrol_policy.interval_mins)}
          className="accent-[var(--ds-accent)]"
        />
        <span className="font-medium text-[var(--ds-text-primary)]">{tr("定期只读安全巡检")}</span>
      </label>

      <select
        aria-label={tr("定期巡检周期")}
        value={item.patrol_policy.interval_mins}
        disabled={policyBusy || !canPatrol}
        onChange={(e) => {
          const mins = Number(e.target.value);
          void handleTogglePatrol(item, item.patrol_policy.enabled, mins);
        }}
        className="hig-bezel h-6 rounded-md px-1.5 text-[11px] tabular-nums disabled:opacity-40"
      >
        {PATROL_INTERVAL_OPTIONS_MINS.map((m) => (
          <option key={m} value={m}>
            {intervalLabel(m)}
          </option>
        ))}
      </select>

      {!canPatrol && (
        <span className="text-[10.5px] text-[var(--ds-text-secondary)]">
          {!item.binding.ssh
            ? tr("需先绑定 SSH")
            : !item.protocol_supported_for_audit
              ? tr("仅支持 SS2022 / HY2")
              : tr("节点已不在当前配置")}
        </span>
      )}
    </>
  );
}

export function PatrolSummary({ id, disabled, hideIp }: { id: string; disabled: boolean; hideIp: boolean }) {
  const scrub = (text: string) => scrubIpAddresses(text, hideIp);
  const { overview, error: storeError } = useSelfHostedFleet();
  const item = overview.items.find((i) => i.binding.id === id);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  if (!item) return storeError ? <p role="alert">{scrub(storeError)}</p> : null;
  const { patrol_policy: policy, patrol_state: state } = item;
  const change = async (_item: SelfHostedFleetNodeItem, enabled: boolean, mins: number) => {
    setSaving(true);
    setError("");
    try {
      await api.setSelfHostedPatrolPolicy(id, enabled, mins);
      await refreshSelfHostedFleet();
    } catch (e) {
      setError(formatError(e));
    } finally {
      setSaving(false);
    }
  };
  return (
    <section className="space-y-2 rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/70 p-3.5 text-xs">
      <div className="flex flex-wrap items-center gap-2">
        <PatrolControls item={item} policyBusy={disabled || saving} onChange={change} />
        {policy.enabled && state.next_check_at && (
          <span className="ml-auto text-[var(--ds-text-secondary)]">
            {tr("下次巡检 {0}", new Date(state.next_check_at).toLocaleString())}
          </span>
        )}
      </div>
      <p className="text-[var(--ds-text-secondary)]">
        {policy.disabled_reason
          ? disabledReasonLabel(policy.disabled_reason)
          : tr("开启后，应用运行期间会在后台检查服务器并提醒异常。")}
      </p>
      {state.last_error && <p className="break-words text-[var(--ds-amber)]">{scrub(coreText(state.last_error))}</p>}
      {state.history.length > 0 && (
        <details>
          <summary className="cursor-pointer text-[var(--ds-accent)]">
            {tr("巡检记录 ({0})", state.history.length)}
          </summary>
          {state.history.map((entry, i) => (
            <p key={i} className="mt-2 break-words">
              {formatRelativeTime(entry.checked_at)} · {scrub(coreText(entry.summary))}
            </p>
          ))}
        </details>
      )}
      {(error || storeError) && (
        <p role="alert" className="text-[var(--ds-red)]">
          {scrub(error || storeError || "")}
        </p>
      )}
    </section>
  );
}
