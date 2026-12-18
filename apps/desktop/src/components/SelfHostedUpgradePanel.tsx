import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowUpCircle,
  ClipboardCheck,
  HelpCircle,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { api, formatError, formatRelativeTime } from "../api";
import { tr, useLanguage } from "../interface";
import type {
  RemoteUpgradeAssessment,
  RemoteVersionComparison,
  SelfHostedNodeStatus,
  UpgradePlanReadiness,
} from "../types";
import { BulletCard, InlineBanner, StatusPill, type BadgeTone } from "./SelfHostedUi";

export interface UpgradePanelProps {
  profileId: string;
  nodeTag: string;
  status: SelfHostedNodeStatus | null;
  activeTab: boolean;
  disabled: boolean;
  onAuditRefreshed?: () => void;
  onNotify: (msg: string) => void;
}

function comparisonMeta(cmp: RemoteVersionComparison): { label: string; tone: BadgeTone } {
  switch (cmp) {
    case "behind_baseline":
      return { label: tr("低于锁定基线"), tone: "warn" };
    case "matches_baseline":
      return { label: tr("已与锁定基线一致"), tone: "ok" };
    case "ahead_of_baseline":
      return { label: tr("高于锁定基线（勿默认降级）"), tone: "danger" };
    case "prerelease_or_custom":
      return { label: tr("预发布 / 自定义版本"), tone: "indigo" };
    default:
      return { label: tr("版本未知"), tone: "neutral" };
  }
}

function readinessMeta(readiness: UpgradePlanReadiness): { label: string; tone: BadgeTone } {
  switch (readiness) {
    case "ready_for_manual_plan":
      return { label: tr("满足人工升级评估前提"), tone: "accent" };
    case "no_upgrade_needed":
      return { label: tr("无需升级至锁定基线"), tone: "ok" };
    case "downgrade_warning":
      return { label: tr("阻断：存在降级风险"), tone: "danger" };
    case "blocked":
      return { label: tr("存在阻断条件"), tone: "danger" };
    default:
      return { label: tr("需先执行只读体检"), tone: "warn" };
  }
}

export const SelfHostedUpgradePanel: React.FC<UpgradePanelProps> = ({
  profileId,
  nodeTag,
  status,
  activeTab,
  disabled,
  onAuditRefreshed,
  onNotify,
}) => {
  useLanguage();
  const bindingId = status?.binding?.id ?? null;
  const sshKey = status?.binding?.ssh
    ? `${status.binding.ssh.user}@${status.binding.ssh.host}:${status.binding.ssh.port}`
    : "";
  const hasBinding = Boolean(status?.binding);
  const hasSsh = Boolean(status?.binding?.ssh);
  const protocolSupported = Boolean(status?.protocol_supported_for_audit);

  const [loading, setLoading] = useState(false);
  const [refreshingAudit, setRefreshingAudit] = useState(false);
  const [assessment, setAssessment] = useState<RemoteUpgradeAssessment | null>(null);
  const [error, setError] = useState("");
  const reqSeqRef = useRef(0);
  const refreshingRef = useRef(false);
  // Keep callback props in refs so parent re-renders NEVER recreate `loadAssessment`,
  // re-fire the effect, or cancel an in-flight SSH audit.
  const onAuditRefreshedRef = useRef(onAuditRefreshed);
  onAuditRefreshedRef.current = onAuditRefreshed;
  const onNotifyRef = useRef(onNotify);
  onNotifyRef.current = onNotify;

  useEffect(() => {
    return () => {
      reqSeqRef.current += 1;
    };
  }, []);

  const loadAssessment = useCallback(
    async (refreshAudit: boolean) => {
      if (!hasBinding) {
        reqSeqRef.current += 1;
        setAssessment(null);
        setError("");
        return;
      }
      if (!refreshAudit && refreshingRef.current) return;
      const seq = ++reqSeqRef.current;
      setError("");
      if (refreshAudit) {
        refreshingRef.current = true;
        setRefreshingAudit(true);
      } else {
        setLoading(true);
      }
      try {
        const res = await api.assessSelfHostedUpgrade(profileId, nodeTag, refreshAudit);
        if (seq !== reqSeqRef.current) return;
        setAssessment(res);
        if (refreshAudit) {
          onAuditRefreshedRef.current?.();
          onNotifyRef.current(tr("已刷新只读升级与回滚评估计划（未执行任何远端变更）。"));
        }
      } catch (e) {
        if (seq !== reqSeqRef.current) return;
        setError(formatError(e));
      } finally {
        if (seq === reqSeqRef.current) {
          refreshingRef.current = false;
          setLoading(false);
          setRefreshingAudit(false);
        }
      }
    },
    [hasBinding, nodeTag, profileId],
  );

  // Clear stale assessment immediately when binding or SSH target changes / is removed.
  useEffect(() => {
    if (!hasBinding) {
      reqSeqRef.current += 1;
      setAssessment(null);
      setError("");
      return;
    }
    if (!activeTab) return;
    // Strictly offline/cached read on tab open — NEVER spawns SSH automatically.
    void loadAssessment(false);
  }, [activeTab, hasBinding, bindingId, sshKey, loadAssessment]);

  const busyNow = disabled || loading || refreshingAudit;
  const cmp = assessment ? comparisonMeta(assessment.version_comparison) : null;
  const ready = assessment ? readinessMeta(assessment.readiness) : null;

  return (
    <section className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/70 p-3.5 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2 font-semibold">
          <ArrowUpCircle className="h-4 w-4 text-[var(--ds-accent)]" />
          <span>{tr("远端内核升级与回滚评估（只读计划）")}</span>
          <StatusPill tone="neutral" className="font-normal">
            {tr("仅只读评估 · 不执行远端升级")}
          </StatusPill>
        </div>

        <button
          type="button"
          disabled={busyNow || !hasSsh || !protocolSupported}
          onClick={() => void loadAssessment(true)}
          className="hig-bezel inline-flex h-7 items-center gap-1.5 rounded-lg px-2.5 text-[11.5px] font-medium disabled:opacity-40"
        >
          <RefreshCw
            className={`h-3 w-3 text-[var(--ds-accent)] ${refreshingAudit ? "animate-spin" : ""}`}
          />
          {refreshingAudit ? tr("只读体检评估中…") : tr("刷新只读体检并评估")}
        </button>
      </div>

      <InlineBanner tone="info">
        <div className="font-medium">{tr("远程内核升级与回滚自动执行尚未开放")}</div>
        <p className="mt-0.5 text-[11px] leading-relaxed text-[var(--ds-text-secondary)]">
          {assessment?.execution_disabled_reason ??
            tr(
              "按前期约定，远程内核升级与回滚执行须在真机验收后实施；此处仅提供只读版本对比、阻断/风险评估、影响范围与人工备份/回滚/验证清单，绝不执行远端写入、下载或替换。",
            )}
        </p>
      </InlineBanner>

      {!hasBinding && (
        <InlineBanner tone="warning">
          {tr("请先在「安全与加固」页签中将该节点标记为自建并绑定 SSH 主机。")}
        </InlineBanner>
      )}

      {error && <InlineBanner tone="error">{error}</InlineBanner>}

      {loading && !assessment && (
        <div role="status" className="py-6 text-center text-xs text-[var(--ds-text-secondary)]">
          {tr("正在生成只读升级与回滚评估计划…")}
        </div>
      )}

      {assessment && cmp && ready && (
        <div className="space-y-3 text-[11.5px]">
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <div className="rounded-lg bg-[var(--ds-control-bg)] p-2.5 space-y-1">
              <div className="flex items-center justify-between gap-2 font-medium">
                <span>{tr("远端已装版本 vs 项目锁定基线")}</span>
                <StatusPill tone={cmp.tone}>{cmp.label}</StatusPill>
              </div>
              <div className="mono text-xs text-[var(--ds-text-primary)]">
                {tr("远端已装")}
                {": "}
                {assessment.installed_version_parsed ??
                  assessment.installed_version_raw ??
                  tr("未知")}
                {" → "}
                {tr("锁定基线")}
                {": "}v{assessment.project_locked_version}
              </div>
              <div className="mono text-[10.5px] text-[var(--ds-text-secondary)]">
                {tr("二进制路径")}
                {": "}
                {assessment.binary_path ?? tr("未检测")}
              </div>
              <div className="text-[10.5px] leading-relaxed text-[var(--ds-text-secondary)]">
                {assessment.baseline_is_not_latest_note}
              </div>
            </div>

            <div className="rounded-lg bg-[var(--ds-control-bg)] p-2.5 space-y-1">
              <div className="flex items-center justify-between gap-2 font-medium">
                <span>{tr("评估结论与影响范围")}</span>
                <StatusPill tone={ready.tone}>{ready.label}</StatusPill>
              </div>
              <div className="text-[11px] text-[var(--ds-text-primary)]">
                {assessment.impact_scope.summary}
              </div>
              <div className="text-[10.5px] text-[var(--ds-text-secondary)] tabular-nums">
                {assessment.source_audited_at
                  ? tr(
                      "依据体检：{0}{1}",
                      formatRelativeTime(assessment.source_audited_at),
                      assessment.audit_stale ? tr("（较旧，建议刷新）") : "",
                    )
                  : tr("尚未采集远端只读体检快照，请点击右上角「刷新只读体检并评估」。")}
              </div>
              {assessment.impact_scope.co_hosted_inbounds.length > 0 && (
                <div className="flex flex-wrap gap-1 pt-0.5">
                  {assessment.impact_scope.co_hosted_inbounds.map((ib, idx) => (
                    <span
                      key={`${ib.inbound_type}-${ib.listen_port}-${idx}`}
                      className="mono rounded bg-[var(--ds-surface)] px-1.5 py-0.5 text-[10px] text-[var(--ds-text-secondary)]"
                    >
                      {ib.inbound_type} {ib.protocol_family.toUpperCase()}:{ib.listen_port}
                    </span>
                  ))}
                </div>
              )}
            </div>
          </div>

          <BulletCard
            icon={<ShieldAlert className="h-3.5 w-3.5 shrink-0" />}
            title={tr("阻断条件（{0}）", assessment.blockers.length)}
            items={assessment.blockers}
            tone="danger"
          />

          <BulletCard
            icon={<AlertTriangle className="h-3.5 w-3.5 shrink-0" />}
            title={tr("风险与维护注意事项（{0}）", assessment.risks.length)}
            items={assessment.risks}
            tone="warning"
          />

          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            <BulletCard
              icon={<ShieldCheck className="h-3.5 w-3.5 text-[var(--ds-accent)]" />}
              title={tr("升级前备份准备")}
              items={assessment.backup_preparation}
            />
            <BulletCard
              icon={<RotateCcw className="h-3.5 w-3.5 text-[var(--ds-amber)]" />}
              title={tr("回滚准备与恢复预案")}
              items={assessment.rollback_preparation}
            />
          </div>

          <BulletCard
            icon={<ClipboardCheck className="h-3.5 w-3.5 text-[var(--ds-green)]" />}
            title={tr("人工变更后验证步骤")}
            items={assessment.verification_steps}
            ordered
          />

          <BulletCard
            icon={<HelpCircle className="h-3.5 w-3.5 shrink-0 text-[var(--ds-text-secondary)]" />}
            title={tr("明确未验证项（只读评估边界）")}
            items={assessment.unverified_items}
          />
        </div>
      )}
    </section>
  );
};
