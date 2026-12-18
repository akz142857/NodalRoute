import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowUpCircle,
  CheckCircle2,
  ClipboardCheck,
  HelpCircle,
  Info,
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

export interface UpgradePanelProps {
  profileId: string;
  nodeTag: string;
  status: SelfHostedNodeStatus | null;
  activeTab: boolean;
  disabled: boolean;
  onAuditRefreshed?: () => void;
  onNotify: (msg: string) => void;
}

function comparisonMeta(cmp: RemoteVersionComparison): { label: string; badgeClass: string } {
  switch (cmp) {
    case "behind_baseline":
      return {
        label: tr("低于锁定基线"),
        badgeClass: "border-[var(--ds-amber)]/40 bg-[var(--ds-amber)]/14 text-[var(--ds-amber)]",
      };
    case "matches_baseline":
      return {
        label: tr("已与锁定基线一致"),
        badgeClass: "border-[var(--ds-green)]/35 bg-[var(--ds-green)]/12 text-[var(--ds-green)]",
      };
    case "ahead_of_baseline":
      return {
        label: tr("高于锁定基线（勿默认降级）"),
        badgeClass: "border-[var(--ds-red)]/35 bg-[var(--ds-red)]/12 text-[var(--ds-red)]",
      };
    case "prerelease_or_custom":
      return {
        label: tr("预发布 / 自定义版本"),
        badgeClass: "border-[var(--ds-indigo)]/40 bg-[var(--ds-indigo)]/12 text-[var(--ds-indigo)]",
      };
    default:
      return {
        label: tr("版本未知"),
        badgeClass:
          "border-[var(--ds-separator)] bg-[var(--ds-control-bg)] text-[var(--ds-text-secondary)]",
      };
  }
}

function readinessMeta(readiness: UpgradePlanReadiness): { label: string; badgeClass: string } {
  switch (readiness) {
    case "ready_for_manual_plan":
      return {
        label: tr("满足人工升级评估前提"),
        badgeClass: "border-[var(--ds-accent)]/40 bg-[var(--ds-accent)]/12 text-[var(--ds-accent)]",
      };
    case "no_upgrade_needed":
      return {
        label: tr("无需升级至锁定基线"),
        badgeClass: "border-[var(--ds-green)]/35 bg-[var(--ds-green)]/12 text-[var(--ds-green)]",
      };
    case "downgrade_warning":
      return {
        label: tr("阻断：存在降级风险"),
        badgeClass: "border-[var(--ds-red)]/35 bg-[var(--ds-red)]/12 text-[var(--ds-red)]",
      };
    case "blocked":
      return {
        label: tr("存在阻断条件"),
        badgeClass: "border-[var(--ds-red)]/35 bg-[var(--ds-red)]/12 text-[var(--ds-red)]",
      };
    default:
      return {
        label: tr("需先执行只读体检"),
        badgeClass: "border-[var(--ds-amber)]/40 bg-[var(--ds-amber)]/14 text-[var(--ds-amber)]",
      };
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
  const hasBinding = Boolean(status?.binding);
  const hasSsh = Boolean(status?.binding?.ssh);
  const protocolSupported = Boolean(status?.protocol_supported_for_audit);

  const [loading, setLoading] = useState(false);
  const [refreshingAudit, setRefreshingAudit] = useState(false);
  const [assessment, setAssessment] = useState<RemoteUpgradeAssessment | null>(null);
  const [error, setError] = useState("");
  const reqSeqRef = useRef(0);

  const loadAssessment = useCallback(
    async (refreshAudit: boolean) => {
      if (!hasBinding) {
        setAssessment(null);
        return;
      }
      const seq = ++reqSeqRef.current;
      setError("");
      if (refreshAudit) setRefreshingAudit(true);
      else setLoading(true);
      try {
        const res = await api.assessSelfHostedUpgrade(profileId, nodeTag, refreshAudit);
        if (seq !== reqSeqRef.current) return;
        setAssessment(res);
        if (refreshAudit) {
          onAuditRefreshed?.();
          onNotify(tr("已刷新只读升级与回滚评估计划（未执行任何远端变更）。"));
        }
      } catch (e) {
        if (seq !== reqSeqRef.current) return;
        setError(formatError(e));
      } finally {
        if (seq === reqSeqRef.current) {
          setLoading(false);
          setRefreshingAudit(false);
        }
      }
    },
    [hasBinding, nodeTag, onAuditRefreshed, onNotify, profileId],
  );

  useEffect(() => {
    if (!activeTab || !hasBinding) return;
    // Strictly offline/cached read on tab open — NEVER spawns SSH automatically.
    void loadAssessment(false);
  }, [activeTab, hasBinding, bindingId, loadAssessment]);

  const busyNow = disabled || loading || refreshingAudit;

  return (
    <section className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/70 p-3.5 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2 font-semibold">
          <ArrowUpCircle className="h-4 w-4 text-[var(--ds-accent)]" />
          <span>{tr("远端内核升级与回滚评估（只读计划）")}</span>
          <span className="rounded-full bg-[var(--ds-control-bg)] px-2 py-0.5 text-[10.5px] font-normal text-[var(--ds-text-secondary)]">
            {tr("仅只读评估 · 不执行远端升级")}
          </span>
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

      {/* Explicit non-execution boundary notice */}
      <div className="flex items-start gap-2 rounded-lg border border-[var(--ds-accent)]/30 bg-[var(--ds-accent)]/8 px-3 py-2 text-[11.5px] text-[var(--ds-text-primary)]">
        <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[var(--ds-accent)]" />
        <div className="space-y-0.5">
          <div className="font-medium">{tr("远程内核升级与回滚自动执行尚未开放")}</div>
          <p className="text-[11px] leading-relaxed text-[var(--ds-text-secondary)]">
            {assessment?.execution_disabled_reason ??
              tr(
                "按前期约定，远程内核升级与回滚执行须在真机验收后实施；此处仅提供只读版本对比、阻断/风险评估、影响范围与人工备份/回滚/验证清单，绝不执行远端写入、下载或替换。",
              )}
          </p>
        </div>
      </div>

      {!hasBinding && (
        <div className="rounded-lg border border-[var(--ds-amber)]/35 bg-[var(--ds-amber)]/10 px-3 py-2 text-[11.5px] text-[var(--ds-amber)]">
          {tr("请先在「安全与加固」页签中将该节点标记为自建并绑定 SSH 主机。")}
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="flex items-start gap-2 rounded-lg border border-[var(--ds-red)]/35 bg-[var(--ds-red)]/10 px-3 py-2 text-[11.5px] text-[var(--ds-red)]"
        >
          <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" />
          <span className="whitespace-pre-wrap break-words">{error}</span>
        </div>
      )}

      {loading && !assessment && (
        <div className="py-6 text-center text-xs text-[var(--ds-text-secondary)]">
          {tr("正在生成只读升级与回滚评估计划…")}
        </div>
      )}

      {assessment && (
        <div className="space-y-3 text-[11.5px]">
          {/* Version & Readiness Overview */}
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <div className="rounded-lg bg-[var(--ds-control-bg)] p-2.5 space-y-1">
              <div className="flex items-center justify-between gap-2 font-medium">
                <span>{tr("远端已装版本 vs 项目锁定基线")}</span>
                <span
                  className={`rounded-full border px-2 py-0.5 text-[10px] font-medium ${comparisonMeta(assessment.version_comparison).badgeClass}`}
                >
                  {comparisonMeta(assessment.version_comparison).label}
                </span>
              </div>
              <div className="mono text-xs text-[var(--ds-text-primary)]">
                {tr("远端已装")}：{assessment.installed_version_parsed ?? assessment.installed_version_raw ?? tr("未知")}
                {" → "}
                {tr("锁定基线")}：v{assessment.project_locked_version}
              </div>
              <div className="mono text-[10.5px] text-[var(--ds-text-secondary)]">
                {tr("二进制路径")}：{assessment.binary_path ?? tr("未检测")}
              </div>
              <div className="text-[10.5px] leading-relaxed text-[var(--ds-text-secondary)]">
                {assessment.baseline_is_not_latest_note}
              </div>
            </div>

            <div className="rounded-lg bg-[var(--ds-control-bg)] p-2.5 space-y-1">
              <div className="flex items-center justify-between gap-2 font-medium">
                <span>{tr("评估结论与影响范围")}</span>
                <span
                  className={`rounded-full border px-2 py-0.5 text-[10px] font-medium ${readinessMeta(assessment.readiness).badgeClass}`}
                >
                  {readinessMeta(assessment.readiness).label}
                </span>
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

          {/* Blockers */}
          {assessment.blockers.length > 0 && (
            <div className="rounded-lg border border-[var(--ds-red)]/35 bg-[var(--ds-red)]/8 p-3 space-y-1.5">
              <div className="flex items-center gap-1.5 font-semibold text-[var(--ds-red)]">
                <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
                <span>{tr("阻断条件（{0}）", assessment.blockers.length)}</span>
              </div>
              <ul className="list-disc pl-5 space-y-1 text-[11px] text-[var(--ds-text-primary)]">
                {assessment.blockers.map((item, idx) => (
                  <li key={idx}>{item}</li>
                ))}
              </ul>
            </div>
          )}

          {/* Risks */}
          {assessment.risks.length > 0 && (
            <div className="rounded-lg border border-[var(--ds-amber)]/35 bg-[var(--ds-amber)]/10 p-3 space-y-1.5">
              <div className="flex items-center gap-1.5 font-semibold text-[var(--ds-amber)]">
                <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                <span>{tr("风险与维护注意事项（{0}）", assessment.risks.length)}</span>
              </div>
              <ul className="list-disc pl-5 space-y-1 text-[11px] text-[var(--ds-text-primary)]">
                {assessment.risks.map((item, idx) => (
                  <li key={idx}>{item}</li>
                ))}
              </ul>
            </div>
          )}

          {/* Backup & Rollback Preparation */}
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            <div className="rounded-lg border border-[var(--ds-separator)] bg-[var(--ds-control-bg)]/55 p-3 space-y-1.5">
              <div className="flex items-center gap-1.5 font-semibold text-[var(--ds-text-primary)]">
                <ShieldCheck className="h-3.5 w-3.5 text-[var(--ds-accent)]" />
                <span>{tr("升级前备份准备")}</span>
              </div>
              <ul className="list-disc pl-4 space-y-1 text-[11px] text-[var(--ds-text-secondary)]">
                {assessment.backup_preparation.map((step, idx) => (
                  <li key={idx}>{step}</li>
                ))}
              </ul>
            </div>

            <div className="rounded-lg border border-[var(--ds-separator)] bg-[var(--ds-control-bg)]/55 p-3 space-y-1.5">
              <div className="flex items-center gap-1.5 font-semibold text-[var(--ds-text-primary)]">
                <RotateCcw className="h-3.5 w-3.5 text-[var(--ds-amber)]" />
                <span>{tr("回滚准备与恢复预案")}</span>
              </div>
              <ul className="list-disc pl-4 space-y-1 text-[11px] text-[var(--ds-text-secondary)]">
                {assessment.rollback_preparation.map((step, idx) => (
                  <li key={idx}>{step}</li>
                ))}
              </ul>
            </div>
          </div>

          {/* Verification Steps */}
          <div className="rounded-lg border border-[var(--ds-separator)] bg-[var(--ds-control-bg)]/55 p-3 space-y-1.5">
            <div className="flex items-center gap-1.5 font-semibold text-[var(--ds-text-primary)]">
              <ClipboardCheck className="h-3.5 w-3.5 text-[var(--ds-green)]" />
              <span>{tr("人工变更后验证步骤")}</span>
            </div>
            <ol className="list-decimal pl-5 space-y-1 text-[11px] text-[var(--ds-text-secondary)]">
              {assessment.verification_steps.map((step, idx) => (
                <li key={idx}>{step}</li>
              ))}
            </ol>
          </div>

          {/* Explicit Unverified Items */}
          <div className="rounded-lg border border-[var(--ds-separator)] bg-[var(--ds-surface)]/80 p-3 space-y-1.5">
            <div className="flex items-center gap-1.5 font-semibold text-[var(--ds-text-secondary)]">
              <HelpCircle className="h-3.5 w-3.5 shrink-0" />
              <span>{tr("明确未验证项（只读评估边界）")}</span>
            </div>
            <ul className="list-disc pl-5 space-y-1 text-[11px] text-[var(--ds-text-secondary)]">
              {assessment.unverified_items.map((item, idx) => (
                <li key={idx}>{item}</li>
              ))}
            </ul>
          </div>

          <div className="flex items-center gap-1.5 text-[10.5px] text-[var(--ds-text-secondary)]">
            <CheckCircle2 className="h-3.5 w-3.5 text-[var(--ds-green)] shrink-0" />
            <span>
              {tr("本评估严格只读：不写入远端文件、不联网下载安装包、不执行二进制替换或重启。")}
            </span>
          </div>
        </div>
      )}
    </section>
  );
};
