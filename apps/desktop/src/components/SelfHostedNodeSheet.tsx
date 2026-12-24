import React, { useEffect, useId, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Fingerprint,
  Info,
  KeyRound,
  Lock,
  RefreshCw,
  RotateCcw,
  Server,
  Settings2,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { api, formatError, formatRelativeTime } from "../api";
import { coreText, tr, useLanguage } from "../interface";
import {
  auditIsFresh,
  backupTime,
  rollbackFollowUp,
  rollbackSeconds,
  formatShortFingerprint,
  summarizeAuditFindings,
  validateSshForm,
} from "../selfHosted";
import type {
  AuditSeverity,
  CertPinVerification,
  HardeningApplyResult,
  HardeningPreview,
  HardeningRollbackResult,
  SelfHostedAuditReport,
  SelfHostedNodeStatus,
} from "../types";
import { PatrolSummary } from "./SelfHostedPatrol";
import { ConfirmSheet } from "./ConfirmSheet";
import { isWindows } from "../platform";
import { maskIp, maskNodeName, scrubIpAddresses } from "../ipPrivacy";
import { AppleSheet } from "./AppleSheet";
import { SelfHostedLlmDiagnosisPanel, SelfHostedMonitorPanel } from "./SelfHostedP1Panels";
import { SelfHostedUpgradePanel } from "./SelfHostedUpgradePanel";

export type SelfHostedSheetTab = "security" | "monitor" | "diagnose" | "upgrade";

interface Props {
  profileId: string;
  profileName?: string;
  nodeTag: string;
  hideIp?: boolean;
  kernelReady: boolean;
  pageVisible?: boolean;
  initialTab?: SelfHostedSheetTab;
  onClose: () => void;
  onChanged: () => void;
  onNotify: (msg: string) => void;
}

function severityStyle(sev: AuditSeverity): string {
  switch (sev) {
    case "pass":
      return "border-[var(--ds-green)]/30 bg-[var(--ds-green)]/8 text-[var(--ds-green)]";
    case "warn":
      return "border-[var(--ds-amber)]/35 bg-[var(--ds-amber)]/10 text-[var(--ds-amber)]";
    case "critical":
      return "border-[var(--ds-red)]/35 bg-[var(--ds-red)]/10 text-[var(--ds-red)]";
    default:
      return "border-[var(--ds-separator)] bg-[var(--ds-control-bg)] text-[var(--ds-text-secondary)]";
  }
}

export const SelfHostedNodeSheet: React.FC<Props> = ({
  profileId,
  profileName,
  nodeTag,
  hideIp = false,
  kernelReady,
  pageVisible = true,
  initialTab = "security",
  onClose,
  onChanged,
  onNotify,
}) => {
  useLanguage();
  const tabBaseId = useId();
  const statusReqRef = useRef(0);
  const tabRefs = useRef<Partial<Record<SelfHostedSheetTab, HTMLButtonElement | null>>>({});

  const [editing, setEditing] = useState(false);
  const [activeTab, setActiveTab] = useState<SelfHostedSheetTab>(initialTab);
  const [loading, setLoading] = useState(true);
  const [status, setStatus] = useState<SelfHostedNodeStatus | null>(null);
  const [error, setError] = useState<string>("");

  const [directManagement, setDirectManagement] = useState(false);
  const [sshUser, setSshUser] = useState("root");
  const [sshHost, setSshHost] = useState("");
  const [sshPort, setSshPort] = useState("22");
  const [refreshingUpgrade, setRefreshingUpgrade] = useState(false);
  const [savingBinding, setSavingBinding] = useState(false);
  const [confirm, setConfirm] = useState<"discard" | "back" | "unbind" | "revoke" | "restore" | null>(null);
  const [now, setNow] = useState(Date.now);
  const [checkAt, setCheckAt] = useState<number | null>(null);
  const alertRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (error) alertRef.current?.scrollIntoView({ block: "nearest" });
  }, [error]);

  const [auditing, setAuditing] = useState(false);
  const [audit, setAudit] = useState<SelfHostedAuditReport | null>(null);

  const [verifyingPin, setVerifyingPin] = useState(false);
  const [pinVerification, setPinVerification] = useState<CertPinVerification | null>(null);
  const [pinConfirmed, setPinConfirmed] = useState(false);
  const [applyingPin, setApplyingPin] = useState(false);
  const [revokingPin, setRevokingPin] = useState(false);

  const [rollbackWindow, setRollbackWindow] = useState("90");
  const [previewingHardening, setPreviewingHardening] = useState(false);
  const [hardeningPreview, setHardeningPreview] = useState<HardeningPreview | null>(null);
  const [hardeningConfirmed, setHardeningConfirmed] = useState(false);
  const [step, setStep] = useState("");
  const lastAutoCheck = useRef<number | null>(null);
  const [applyingHardening, setApplyingHardening] = useState(false);
  const [hardeningResult, setHardeningResult] = useState<HardeningApplyResult | null>(null);
  const [rollingBack, setRollingBack] = useState(false);
  const [rollbackResult, setRollbackResult] = useState<HardeningRollbackResult | null>(null);

  const busy =
    loading ||
    savingBinding ||
    refreshingUpgrade ||
    auditing ||
    verifyingPin ||
    applyingPin ||
    revokingPin ||
    previewingHardening ||
    applyingHardening ||
    rollingBack;

  const loadStatus = async () => {
    const reqId = ++statusReqRef.current;
    setLoading(true);
    setError("");
    try {
      const res = await api.getSelfHostedNodeStatus(profileId, nodeTag);
      if (reqId !== statusReqRef.current) return;
      setStatus(res);
      setAudit(res.cached_audit ?? null);
      setDirectManagement(!!res.binding?.ssh?.direct_management);
      setSshUser(res.binding?.ssh?.user ?? "root");
      setSshHost(res.binding?.ssh?.host ?? res.endpoint?.server ?? "");
      setSshPort(String(res.binding?.ssh?.port ?? 22));
    } catch (e) {
      if (reqId !== statusReqRef.current) return;
      setError(formatError(e));
    } finally {
      if (reqId === statusReqRef.current) setLoading(false);
    }
  };

  useEffect(() => {
    return () => {
      statusReqRef.current += 1;
    };
  }, []);

  useEffect(() => {
    setActiveTab(initialTab);
  }, [initialTab, profileId, nodeTag]);

  useEffect(() => {
    void loadStatus();
  }, [profileId, nodeTag]);

  const findingCounts = useMemo(() => (audit ? summarizeAuditFindings(audit.findings) : null), [audit]);

  const binding = status?.binding;
  const ssh = binding?.ssh;
  const hasSsh = Boolean(ssh);
  const setup = !hasSsh || editing;
  const dirty =
    !!status &&
    (directManagement !== !!ssh?.direct_management ||
      sshUser !== (ssh?.user ?? "root") ||
      sshHost !== (ssh?.host ?? status.endpoint?.server ?? "") ||
      sshPort !== String(ssh?.port ?? 22));
  const maskedNodeTag = maskNodeName(nodeTag, hideIp);
  const maskedSshHost = ssh ? maskNodeName(ssh.host, hideIp) : "";
  const target = ssh
    ? `${ssh.user}@${maskedSshHost} · ${ssh.port}${ssh.direct_management ? " · " + tr("SSH 直连") : ""}`
    : maskedNodeTag;
  const maintenanceTarget = ssh ? `${ssh.user}@${maskedSshHost} · ${ssh.port}` : maskedNodeTag;
  const resetForm = () => {
    setDirectManagement(!!ssh?.direct_management);
    setSshUser(ssh?.user ?? "root");
    setSshHost(ssh?.host ?? status?.endpoint?.server ?? "");
    setSshPort(String(ssh?.port ?? 22));
    setError("");
  };
  const requestClose = () => {
    if (!busy) dirty ? setConfirm("discard") : onClose();
  };
  const fresh = auditIsFresh(audit?.audited_at, now);
  const planCurrent =
    fresh &&
    hardeningPreview?.audit_id === audit?.audit_id &&
    Date.parse(hardeningPreview?.expires_at ?? "") > now &&
    rollbackSeconds(rollbackWindow) === hardeningPreview?.rollback_window_secs;
  const latestBackupId =
    fresh ? audit?.isolation.restorable_backup_id ?? null : null;

  useEffect(() => {
    if (!pageVisible || (!audit && !checkAt && !pinVerification)) return;
    let timer: number | undefined;
    const sync = () => {
      if (timer !== undefined) {
        window.clearInterval(timer);
        timer = undefined;
      }
      if (!document.hidden) {
        setNow(Date.now());
        timer = window.setInterval(() => setNow(Date.now()), checkAt ? 1000 : 5000);
      }
    };
    sync();
    document.addEventListener("visibilitychange", sync);
    return () => {
      if (timer !== undefined) window.clearInterval(timer);
      document.removeEventListener("visibilitychange", sync);
    };
  }, [pageVisible, audit, checkAt, pinVerification]);

  useEffect(() => {
    if (dirty) {
      setHardeningPreview(null);
      setHardeningConfirmed(false);
      setPinVerification(null);
      setPinConfirmed(false);
    }
  }, [dirty]);

  const handleSaveBinding = async () => {
    setError("");
    const check = validateSshForm(sshUser, sshHost, sshPort);
    if (!check.ok || !check.normalized) {
      const msg =
        check.errorKey === "ssh_user_invalid"
          ? tr("SSH 用户名格式无效，仅支持字母、数字、点、下划线和连字符。")
          : check.errorKey === "ssh_port_invalid"
            ? tr("SSH 端口必须在 1–65535 之间。")
            : tr("SSH 主机地址无效，请输入合法的域名或 IP 地址。");
      setError(msg);
      return;
    }
    if (!status?.endpoint || !status.protocol_supported_for_audit) return;
    setSavingBinding(true);
    try {
      const next = await api.connectSelfHostedNode(
        profileId,
        nodeTag,
        {
          ...check.normalized,
          direct_management: directManagement,
        },
        status.endpoint,
      );
      setStatus(next);
      setSshUser(check.normalized.user);
      setSshHost(check.normalized.host);
      setSshPort(String(check.normalized.port));
      setAudit(next.cached_audit ?? null);
      setEditing(false);
      setActiveTab("security");
      setPinVerification(null);
      setPinConfirmed(false);
      setHardeningPreview(null);
      setHardeningConfirmed(false);
      setHardeningResult(null);
      setRollbackResult(null);
      setCheckAt(null);
      onChanged();
      onNotify(tr("SSH 已验证，已保存并完成只读体检。"));
    } catch (e) {
      setError(formatError(e));
    } finally {
      setSavingBinding(false);
    }
  };

  const handleUnbind = async () => {
    setError("");
    setSavingBinding(true);
    try {
      await api.unbindSelfHostedNode(profileId, nodeTag);
      onChanged();
      onNotify(tr("已解除自建节点绑定并清理本地可信指纹。"));
      onClose();
    } catch (e) {
      setError(formatError(e));
    } finally {
      setSavingBinding(false);
    }
  };

  const handleAudit = async () => {
    setError("");
    setAuditing(true);
    setPinVerification(null);
    setPinConfirmed(false);
    setRollbackResult(null);
    setAudit(null);
    setHardeningPreview(null);
    setHardeningConfirmed(false);
    try {
      const report = await api.auditSelfHostedNode(profileId, nodeTag);
      setAudit(report);
      const followUp = rollbackFollowUp(checkAt, Date.now(), hardeningResult?.backup_id, report.isolation);
      if (followUp === "unverified") {
        setCheckAt(null);
        setError(tr("尚未确认回滚。请核对当前服务与最新备份，再决定是否手动恢复。"));
      } else if (followUp === "confirmed") {
        setCheckAt(null);
        setHardeningResult(null);
      }
      onChanged();
      onNotify(tr("只读安全体检已完成。"));
    } catch (e) {
      setError(formatError(e));
    } finally {
      setAuditing(false);
    }
  };

  // Follow up once, only while the user is viewing the pending operation.
  useEffect(() => {
    if (
      !checkAt ||
      now < checkAt ||
      lastAutoCheck.current === checkAt ||
      busy ||
      setup ||
      activeTab !== "upgrade" ||
      !pageVisible ||
      document.hidden ||
      confirm
    )
      return;
    lastAutoCheck.current = checkAt;
    void handleAudit();
  }, [checkAt, now, busy, setup, activeTab, pageVisible, confirm]);

  const handleVerifyCertPin = async () => {
    setError("");
    setVerifyingPin(true);
    setPinVerification(null);
    setPinConfirmed(false);
    try {
      const res = await api.verifySelfHostedCertPin(profileId, nodeTag);
      setPinVerification(res);
      onNotify(tr("SSH 叶证书与实际节点握手一致，可显式确认后应用。"));
    } catch (e) {
      setError(formatError(e));
    } finally {
      setVerifyingPin(false);
    }
  };

  const handleApplyCertPin = async () => {
    if (!pinVerification || !pinConfirmed) return;
    setError("");
    setApplyingPin(true);
    try {
      const res = await api.applySelfHostedCertPin(pinVerification.verification_token, true, true);
      setPinVerification(null);
      setPinConfirmed(false);
      await loadStatus();
      onChanged();
      onNotify(
        res.reload_note
          ? coreText(res.reload_note)
          : res.reloaded
            ? tr("已绑定可信叶证书指纹并重载运行内核。")
            : tr("已绑定可信叶证书指纹，下次编译与启动时自动生效。"),
      );
    } catch (e) {
      setError(formatError(e));
    } finally {
      setApplyingPin(false);
    }
  };

  const handleRevokeCertPin = async () => {
    setError("");
    setRevokingPin(true);
    try {
      const res = await api.revokeSelfHostedCertPin(profileId, nodeTag, true);
      setStatus(res.status);
      setPinVerification(null);
      setPinConfirmed(false);
      onChanged();
      onNotify(res.reload_note ? coreText(res.reload_note) : tr("已撤销本地可信证书指纹绑定。"));
    } catch (e) {
      setError(formatError(e));
    } finally {
      setRevokingPin(false);
    }
  };

  const handlePreviewHardening = async () => {
    setError("");
    setPreviewingHardening(true);
    setHardeningPreview(null);
    setHardeningConfirmed(false);
    setHardeningResult(null);
    try {
      const sec = rollbackSeconds(rollbackWindow);
      if (!sec) return;
      const preview = await api.previewSelfHostedHardening(profileId, nodeTag, sec);
      if (preview.audit_id !== audit?.audit_id || preview.binding_id !== binding?.id) {
        await loadStatus();
        setError(tr("体检结果已更新，请重新预览。"));
        return;
      }
      setHardeningPreview(preview);
    } catch (e) {
      setError(formatError(e));
    } finally {
      setPreviewingHardening(false);
    }
  };

  const handleApplyHardening = async () => {
    if (!kernelReady || !planCurrent || dirty || !hardeningPreview || !hardeningPreview.eligible || !hardeningConfirmed)
      return;
    setError("");
    setStep("");
    setHardeningPreview(null);
    setApplyingHardening(true);
    setAudit(null);
    setHardeningResult(null);
    setRollbackResult(null);
    try {
      const res = await api.applySelfHostedHardening(hardeningPreview.plan_id, true, setStep);
      setHardeningResult(res);
      setCheckAt(res.status === "pending_server_auto_rollback" ? Date.now() + (isWindows ? res.rollback_window_secs * 1000 : 0) : null);
      setAudit(res.post_audit);
      await loadStatus();
      onChanged();
      onNotify(coreText(res.summary));
    } catch (e) {
      setError(formatError(e));
    } finally {
      setHardeningConfirmed(false);
      setApplyingHardening(false);
    }
  };

  const handleManualRollback = async () => {
    setError("");
    if (dirty || !latestBackupId || !audit || !auditIsFresh(audit.audited_at, Date.now())) {
      setError(tr("请重新体检以核实服务器备份。"));
      return;
    }
    setHardeningPreview(null);
    setHardeningConfirmed(false);
    // Show the inline recovery status before invalidating the preview and its backup ID.
    setConfirm(null);
    setAudit(null);
    setRollingBack(true);
    setRollbackResult(null);
    try {
      const res = await api.rollbackSelfHostedHardening(profileId, nodeTag, latestBackupId, audit.audit_id);
      setCheckAt(null);
      setHardeningResult(null);
      setRollbackResult(res);
      setAudit(res.post_audit);
      await loadStatus();
      onChanged();
      onNotify(coreText(res.summary));
    } catch (e) {
      setError(formatError(e));
    } finally {
      setRollingBack(false);
    }
  };

  const endpoint = status?.endpoint;

  const tabs: { id: SelfHostedSheetTab; label: string; title: string }[] = [
    { id: "security", label: tr("概览"), title: tr("概览") },
    { id: "monitor", label: tr("实时监控"), title: tr("服务器监控") },
    { id: "diagnose", label: tr("连接诊断"), title: tr("大模型联合诊断") },
    { id: "upgrade", label: tr("维护"), title: tr("维护") },
  ];

  const handleTabKeyDown = (e: React.KeyboardEvent, idx: number) => {
    if (e.nativeEvent.isComposing || e.keyCode === 229) return;
    let nextIdx: number | null = null;
    if (e.key === "ArrowRight") nextIdx = (idx + 1) % tabs.length;
    else if (e.key === "ArrowLeft") nextIdx = (idx - 1 + tabs.length) % tabs.length;
    else if (e.key === "Home") nextIdx = 0;
    else if (e.key === "End") nextIdx = tabs.length - 1;
    if (nextIdx !== null) {
      e.preventDefault();
      const nextId = tabs[nextIdx].id;
      setActiveTab(nextId);
      tabRefs.current[nextId]?.focus();
    }
  };

  const subtitleParts = [
    profileName ? `${profileName} / ${maskedNodeTag}` : maskedNodeTag,
    endpoint ? `${endpoint.protocol}://${maskIp(endpoint.server, hideIp)}:${endpoint.server_port}` : null,
  ].filter(Boolean);

  // Segmented control (HIG): equal-width segments, short labels, one line.
  const segmented = (
    <div
      role="tablist"
      aria-label={tr("自建节点功能切换")}
      className="grid grid-cols-4 gap-0.5 rounded-lg bg-[var(--ds-control-bg)] p-0.5"
    >
      {tabs.map((tab, idx) => {
        const selected = activeTab === tab.id;
        return (
          <button
            key={tab.id}
            ref={(el) => {
              tabRefs.current[tab.id] = el;
            }}
            id={`${tabBaseId}-tab-${tab.id}`}
            type="button"
            role="tab"
            title={tab.title}
            aria-selected={selected}
            aria-controls={`${tabBaseId}-panel-${tab.id}`}
            tabIndex={selected ? 0 : -1}
            data-initial-focus={selected ? "" : undefined}
            disabled={loading || busy || dirty}
            onKeyDown={(e) => handleTabKeyDown(e, idx)}
            onClick={() => setActiveTab(tab.id)}
            className={`truncate rounded-md px-3 py-1 text-xs font-medium transition-colors disabled:opacity-40 ${
              selected
                ? "bg-[var(--ds-surface-elevated)] text-[var(--ds-text-primary)] shadow-2xs"
                : "text-[var(--ds-text-secondary)] hover:text-[var(--ds-text-primary)]"
            }`}
          >
            {tab.label}
          </button>
        );
      })}
    </div>
  );

  return (
    <AppleSheet
      open
      title={editing ? tr("服务器设置") : tr("自建服务器")}
      headerActions={
        hasSsh &&
        !editing && (
          <button
            type="button"
            disabled={busy}
            onClick={() => {
              setEditing(true);
              setError("");
              setHardeningPreview(null);
              setHardeningConfirmed(false);
              setPinVerification(null);
              setPinConfirmed(false);
            }}
            className="inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs text-[var(--ds-accent)] hover:bg-[var(--ds-control-bg)]"
          >
            <Settings2 className="h-4 w-4" />
            {tr("设置")}
          </button>
        )
      }
      subtitle={subtitleParts.join(" · ")}
      maxWidthClass={setup ? "w-[min(560px,calc(100vw-2rem))]" : "w-[min(780px,calc(100vw-2rem))]"}
      heightClass={setup ? undefined : "h-[min(720px,calc(100vh-2.5rem))]"}
      toolbar={!setup && segmented}
      scrollKey={setup ? "setup" : activeTab}
      dismissOnBackdrop={!busy}
      onClose={requestClose}
    >
      {loading && !status ? (
        <div role="status" className="py-10 text-center text-xs text-[var(--ds-text-secondary)]">
          {tr("正在加载节点端点与本地绑定信息…")}
        </div>
      ) : (
        <div className="space-y-4 text-[12.5px]">
          {error && (
            <div
              ref={alertRef}
              role="alert"
              className="flex items-start gap-2 rounded-xl border border-[var(--ds-red)]/35 bg-[var(--ds-red)]/10 px-3.5 py-2.5 text-xs text-[var(--ds-red)]"
            >
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
              <span className="whitespace-pre-wrap break-words">{scrubIpAddresses(error, hideIp)}</span>
            </div>
          )}

          {!status ? (
            <button className="hig-bezel rounded-lg px-3 py-1" onClick={() => void loadStatus()}>
              {tr("重试")}
            </button>
          ) : setup ? (
            <div className="space-y-4">
              <section className="space-y-4">
                <div className="flex items-start gap-3 rounded-xl bg-[var(--ds-control-bg)] p-4">
                  <span className="rounded-xl bg-[var(--ds-accent)]/10 p-2.5 text-[var(--ds-accent)]">
                    <Server className="h-5 w-5" />
                  </span>
                  <div className="space-y-1">
                    <h2 className="text-sm font-semibold">
                      {editing ? tr("管理连接") : tr("连接服务器并检查安全状态")}
                    </h2>
                    <p className="text-xs leading-relaxed text-[var(--ds-text-secondary)]">
                      {tr("使用本机 SSH 密钥验证登录。只读取服务器状态，检查成功后保存到本机。")}
                    </p>
                  </div>
                </div>
                {!status.protocol_supported_for_audit && (
                  <p className="text-[var(--ds-amber)]">{tr("当前安全体检仅支持 Shadowsocks 2022 和 Hysteria2。")}</p>
                )}
                <form
                  className="space-y-3"
                  onSubmit={(e) => {
                    e.preventDefault();
                    if (!busy) void handleSaveBinding();
                  }}
                >
                  <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-12">
                    <label className="sm:col-span-3 space-y-1">
                      <span className="block text-[11px] font-medium text-[var(--ds-text-secondary)]">
                        {tr("SSH 用户名")}
                      </span>
                      <input
                        value={sshUser}
                        onChange={(e) => setSshUser(e.target.value)}
                        disabled={busy}
                        autoComplete="off"
                        autoCorrect="off"
                        autoCapitalize="none"
                        spellCheck={false}
                        placeholder="root"
                        className="hig-input h-8 w-full rounded-lg px-2.5 text-xs mono"
                      />
                    </label>
                    <label className="sm:col-span-6 space-y-1">
                      <span className="block text-[11px] font-medium text-[var(--ds-text-secondary)]">
                        {tr("SSH 主机")}
                      </span>
                      <input
                        value={sshHost}
                        onChange={(e) => {
                          setSshHost(e.target.value);
                          setDirectManagement(false);
                        }}
                        disabled={busy}
                        autoComplete="off"
                        autoCorrect="off"
                        autoCapitalize="none"
                        spellCheck={false}
                        placeholder="203.0.113.10"
                        className="hig-input h-8 w-full rounded-lg px-2.5 text-xs mono"
                      />
                    </label>
                    <label className="sm:col-span-3 space-y-1">
                      <span className="block text-[11px] font-medium text-[var(--ds-text-secondary)]">
                        {tr("SSH 端口")}
                      </span>
                      <input
                        value={sshPort}
                        onChange={(e) => setSshPort(e.target.value)}
                        disabled={busy}
                        autoComplete="off"
                        spellCheck={false}
                        inputMode="numeric"
                        placeholder="22"
                        className="hig-input h-8 w-full rounded-lg px-2.5 text-xs mono"
                      />
                    </label>
                  </div>

                  <p className="text-xs leading-relaxed text-[var(--ds-text-secondary)]">
                    {tr("这里填写管理端口，通常为 22。节点端口 {0} 用于代理流量。", endpoint?.server_port ?? "—")}
                  </p>
                  {!isWindows && sshHost === endpoint?.server && /^\d+(?:\.\d+){3}$/.test(sshHost) && (
                    <label className="flex cursor-pointer items-start gap-2 rounded-lg bg-[var(--ds-control-bg)] p-3 text-xs">
                      <input
                        type="checkbox"
                        className="mt-0.5 accent-[var(--ds-accent)]"
                        disabled={busy}
                        checked={directManagement}
                        onChange={(e) => setDirectManagement(e.target.checked)}
                      />
                      <span>
                        <span className="font-medium">{tr("仅 SSH 直连此节点")}</span>
                        <span className="mt-1 block leading-relaxed text-[var(--ds-text-secondary)]">
                          {tr(
                            "使用此节点代理时若 SSH 连接中断，可通过本机主网卡管理。服务器会看到当前网络的公网地址，其他流量不变。",
                          )}
                        </span>
                      </span>
                    </label>
                  )}
                  <details className="text-xs text-[var(--ds-text-secondary)]">
                    <summary className="cursor-pointer text-[var(--ds-accent)]">{tr("SSH 如何连接")}</summary>
                    <p className="mt-2 leading-relaxed">
                      {tr(
                        "请确认云主机的登录用户、SSH 端口和密钥。先在终端核对主机指纹，确保本机默认密钥或 ssh-agent 能免密登录。指纹发生变化时请向服务器提供方核实。",
                      )}
                    </p>
                    {endpoint?.sni && (
                      <p className="mt-2 break-all">
                        SNI · {endpoint.sni} {status.has_salamander && "· Salamander"}
                      </p>
                    )}
                  </details>
                  <div className="flex flex-wrap items-center gap-2 border-t border-[var(--ds-separator)] pt-4">
                    <button
                      type="submit"
                      disabled={busy || !status.protocol_supported_for_audit}
                      className="order-last ml-auto inline-flex items-center gap-1.5 rounded-lg bg-[var(--ds-accent)] px-3.5 py-1.5 text-xs font-medium text-[var(--ds-on-accent)] transition hover:opacity-90 disabled:opacity-45"
                    >
                      <KeyRound className="h-3.5 w-3.5" />
                      {savingBinding ? tr("正在验证并体检…") : editing ? tr("验证并保存") : tr("连接并进行安全体检")}
                    </button>
                    {editing && (
                      <button
                        type="button"
                        disabled={busy}
                        className="hig-bezel rounded-lg px-3 py-1.5"
                        onClick={() => {
                          if (dirty) setConfirm("back");
                          else {
                            setEditing(false);
                            resetForm();
                          }
                        }}
                      >
                        {tr("返回")}
                      </button>
                    )}
                    {dirty ? (
                      <button
                        type="button"
                        disabled={busy}
                        className="hig-bezel rounded-lg px-3 py-1.5"
                        onClick={resetForm}
                      >
                        {tr("放弃修改")}
                      </button>
                    ) : (
                      binding && (
                        <button
                          type="button"
                          disabled={busy}
                          className="inline-flex items-center gap-1 text-xs text-[var(--ds-red)]"
                          onClick={() => setConfirm("unbind")}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                          {tr("解绑自建节点")}
                        </button>
                      )
                    )}
                  </div>
                  {dirty && binding && (
                    <p className="text-xs text-[var(--ds-amber)]">
                      {tr("修改尚未保存。更换 SSH 会停用定期巡检并清空旧巡检记录。")}
                    </p>
                  )}
                </form>
              </section>
            </div>
          ) : (
            <>
              <div
                role="tabpanel"
                id={`${tabBaseId}-panel-monitor`}
                aria-labelledby={`${tabBaseId}-tab-monitor`}
                hidden={activeTab !== "monitor"}
                className={activeTab === "monitor" ? "" : "hidden"}
              >
                <SelfHostedMonitorPanel
                  hideIp={hideIp}
                  profileId={profileId}
                  nodeTag={nodeTag}
                  status={status}
                  activeTab={activeTab === "monitor"}
                  pageVisible={pageVisible}
                  disabled={busy || dirty}
                  onNotify={onNotify}
                />
              </div>

              <div
                role="tabpanel"
                id={`${tabBaseId}-panel-diagnose`}
                aria-labelledby={`${tabBaseId}-tab-diagnose`}
                hidden={activeTab !== "diagnose"}
                className={activeTab === "diagnose" ? "" : "hidden"}
              >
                <SelfHostedLlmDiagnosisPanel
                  hideIp={hideIp}
                  profileId={profileId}
                  nodeTag={nodeTag}
                  status={status}
                  disabled={busy || dirty}
                  onNotify={onNotify}
                />
              </div>

              <div
                role="tabpanel"
                id={`${tabBaseId}-panel-upgrade`}
                aria-labelledby={`${tabBaseId}-tab-upgrade`}
                hidden={activeTab !== "upgrade"}
                className={activeTab === "upgrade" ? "" : "hidden"}
              >
                <div className="space-y-4">
                  {/* Maintenance */}
                  <section className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/70 p-3.5 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2 font-semibold">
                        <Lock className="h-4 w-4 text-[var(--ds-accent)]" />
                        <span>{tr("安全加固与恢复")}</span>
                      </div>

                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          disabled={busy || !fresh || !rollbackSeconds(rollbackWindow) || !!checkAt}
                          onClick={handlePreviewHardening}
                          className="hig-bezel inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium disabled:opacity-40"
                        >
                          <ShieldCheck className="h-3.5 w-3.5 text-[var(--ds-accent)]" />
                          {previewingHardening ? tr("生成预览中…") : tr("预览加固方案")}
                        </button>
                      </div>
                    </div>

                    <p className="break-all text-xs text-[var(--ds-text-secondary)]">
                      {maintenanceTarget} · {tr("先预览，再确认。加固会重启服务，若复测失败将尝试恢复原配置。")}
                    </p>
                    <details className="text-xs text-[var(--ds-text-secondary)]">
                      <summary className="cursor-pointer">
                        {tr("自动回滚窗口")} · {rollbackWindow} {tr("秒")}
                      </summary>
                      <label className="mt-2 flex items-center gap-2">
                        {tr("自动回滚窗口")}
                        <input
                          value={rollbackWindow}
                          inputMode="numeric"
                          disabled={busy}
                          className="hig-input h-7 w-16 rounded-md px-2"
                          onChange={(e) => {
                            setRollbackWindow(e.target.value);
                            setHardeningPreview(null);
                            setHardeningConfirmed(false);
                          }}
                        />
                        {tr("秒")} (60–180)
                      </label>
                    </details>
                    {(!fresh || (checkAt && now >= checkAt)) && (
                      <button
                        className="hig-bezel rounded-lg px-3 py-1.5 text-xs"
                        disabled={busy}
                        onClick={handleAudit}
                      >
                        {auditing ? tr("只读体检中…") : tr("重新体检")}
                      </button>
                    )}
                    {!rollbackSeconds(rollbackWindow) && <p role="alert">{tr("请输入 60 到 180 之间的整数秒数。")}</p>}
                    {audit && !fresh && <p className="text-[var(--ds-amber)]">{tr("体检已过期，请重新体检。")}</p>}
                    {!audit && (
                      <p className="text-[11.5px] text-[var(--ds-text-secondary)]">
                        {tr("加固与恢复需要 5 分钟内的体检结果。")}
                      </p>
                    )}

                    {!kernelReady && audit && (
                      <div className="flex items-start gap-2 rounded-lg border border-[var(--ds-amber)]/35 bg-[var(--ds-amber)]/10 px-3 py-2 text-[11.5px] text-[var(--ds-amber)]">
                        <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                        <span>
                          {tr(
                            "当前内核未运行：执行一键加固前请先启动当前配置，以确保加固后能对该选定节点执行实际转发复测。",
                          )}
                        </span>
                      </div>
                    )}

                    {!isWindows && (hardeningPreview?.eligible || latestBackupId) && (
                      <p className="text-xs leading-relaxed text-[var(--ds-text-secondary)]">
                        {tr("如已开启断线与防漂移保护，请先在概览解除。维护时需一次 macOS 授权，将临时启用全机断线保护，通过另一台服务器上网和连接 SSH。原节点验证通过后自动切回。")}
                      </p>
                    )}
                    {hardeningPreview?.eligible && !planCurrent && (
                      <p className="text-[var(--ds-amber)]">{tr("方案已失效，请重新预览。")}</p>
                    )}
                    {hardeningPreview && (
                      <div className="space-y-3 rounded-lg border border-[var(--ds-separator)] bg-[var(--ds-control-bg)]/70 p-3 text-[11.5px]">
                        {!hardeningPreview.eligible ? (
                          <div className="space-y-1.5">
                            <div className="flex items-center gap-1.5 font-semibold text-[var(--ds-red)]">
                              <ShieldAlert className="h-4 w-4 shrink-0" />
                              <span>{tr("检测到疑义或前置条件未满足，已拒绝执行一键加固")}</span>
                            </div>
                            <ul className="list-disc pl-5 space-y-1 text-[11.5px]">
                              {hardeningPreview.blockers.map((b, i) => (
                                <li key={i}>{coreText(b)}</li>
                              ))}
                            </ul>
                          </div>
                        ) : (
                          <>
                            <div className="font-semibold text-[var(--ds-text-primary)]">
                              {tr("变更预览（服务端独立自动回滚窗口：{0} 秒）", hardeningPreview.rollback_window_secs)}
                            </div>

                            {hardeningPreview.restart_impact_notice && (
                              <div className="flex items-start gap-2 rounded-lg border border-[var(--ds-amber)]/40 bg-[var(--ds-amber)]/12 px-2.5 py-2 text-[11px] text-[var(--ds-amber)]">
                                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                                <span>{coreText(hardeningPreview.restart_impact_notice)}</span>
                              </div>
                            )}

                            <div className="space-y-1.5">
                              {hardeningPreview.actions.map((act, idx) => (
                                <div
                                  key={idx}
                                  className="rounded-lg border border-[var(--ds-separator)] bg-[var(--ds-surface)]/80 px-2.5 py-2"
                                >
                                  <div className="mono text-[11px] font-medium text-[var(--ds-accent)]">
                                    {act.target_path}
                                  </div>
                                  <div className="mt-0.5 text-[11.5px]">{coreText(act.summary)}</div>
                                  {(act.before || act.after) && (
                                    <div className="mt-1 mono text-[10.5px] text-[var(--ds-text-secondary)]">
                                      {act.before ? `${coreText(act.before)} → ` : ""}
                                      {coreText(act.after ?? "")}
                                    </div>
                                  )}
                                </div>
                              ))}
                            </div>

                            <div>
                              <div className="mb-1 text-[11px] font-medium text-[var(--ds-text-secondary)]">
                                {tr("将写入的 systemd drop-in 预览（{0}）", hardeningPreview.dropin_path)}
                              </div>
                              <pre className="mono max-h-44 overflow-auto rounded-lg border border-[var(--ds-separator)] bg-[var(--ds-surface)] p-2.5 text-[10.5px] leading-relaxed">
                                {hardeningPreview.dropin_content}
                              </pre>
                            </div>

                            <div className="rounded-lg border border-[var(--ds-separator)] bg-[var(--ds-surface)]/60 p-2.5 space-y-1">
                              <div className="text-[11px] font-medium text-[var(--ds-text-secondary)]">
                                {tr("明确排除范围（绝不修改）")}
                              </div>
                              <ul className="list-disc pl-4 space-y-0.5 text-[11px] text-[var(--ds-text-secondary)]">
                                {hardeningPreview.explicit_exclusions.map((ex, i) => (
                                  <li key={i}>{coreText(ex)}</li>
                                ))}
                              </ul>
                            </div>

                            <label className="flex items-start gap-2 pt-1">
                              <input
                                type="checkbox"
                                checked={hardeningConfirmed}
                                onChange={(e) => setHardeningConfirmed(e.target.checked)}
                                className="mt-0.5 accent-[var(--ds-accent)]"
                              />
                              <span className="text-[11.5px]">
                                {tr(
                                  "我已审阅上述最小范围变更与备份回滚方案，确认在目标服务器执行 sing-box.service 加固并自动复测。",
                                )}
                              </span>
                            </label>

                            <button
                              type="button"
                              disabled={busy || !kernelReady || !planCurrent || !hardeningConfirmed}
                              onClick={handleApplyHardening}
                              className="rounded-lg bg-[var(--ds-accent)] px-4 py-1.5 text-xs font-medium text-[var(--ds-on-accent)] disabled:opacity-40"
                            >
                              {applyingHardening ? tr("执行加固与复测中…") : tr("确认加固并复测")}
                            </button>
                          </>
                        )}
                      </div>
                    )}

                    {(applyingHardening || rollingBack) && (
                      <div role="status" className="flex items-center gap-2 py-2 text-xs text-[var(--ds-accent)]">
                        <RefreshCw className="h-4 w-4 animate-spin motion-reduce:animate-none" />
                        {rollingBack
                          ? isWindows ? tr("恢复中…") : tr("正在保护网络并恢复服务器备份…")
                          : step === "protect" ? tr("正在验证备用线路并启用全机断线保护…")
                          : step === "waiting" ? tr("正在使用备用线路，等待服务器自动回滚…")
                          : step === "verify_recovery" ? tr("正在核对本次备份、配置和原节点转发…")
                          : step === "restore_route" ? tr("正在自动恢复原线路和断线保护设置…")
                          : step === "apply"
                            ? tr("正在备份、设置回滚保护并应用配置…")
                            : step === "ssh"
                              ? tr("正在通过 SSH 复核服务配置…")
                              : step === "forward"
                                ? tr("正在复测节点转发…")
                                : step === "disarm"
                                  ? tr("复测通过，正在取消自动回滚…")
                                  : step === "rollback"
                                    ? tr("复测失败，正在恢复原配置…")
                                    : tr("正在核对目标和加固方案…")}
                      </div>
                    )}
                    {hardeningResult && (
                      <div
                        className={`rounded-lg border p-3 text-[11.5px] space-y-1 ${
                          hardeningResult.status === "applied_verified"
                            ? "border-[var(--ds-green)]/35 bg-[var(--ds-green)]/10"
                            : hardeningResult.status === "pending_server_auto_rollback"
                              ? "border-[var(--ds-amber)]/40 bg-[var(--ds-amber)]/12"
                              : "border-[var(--ds-red)]/35 bg-[var(--ds-red)]/10"
                        }`}
                      >
                        <div className="font-semibold">{scrubIpAddresses(coreText(hardeningResult.summary), hideIp)}</div>
                        <div className="mono text-[11px] text-[var(--ds-text-secondary)]">
                          SSH={hardeningResult.ssh_verified ? "OK" : "FAIL"} · {tr("节点转发复测")}=
                          {hardeningResult.forwarding_verified
                            ? `${hardeningResult.forwarding_delay_ms ?? 0} ms`
                            : "FAIL"}{" "}
                          · {tr("备份")}={hardeningResult.backup_id ?? "-"}
                        </div>
                        {hardeningResult.detail && (
                          <div className="text-[11px] text-[var(--ds-text-secondary)] break-words">
                            {scrubIpAddresses(coreText(hardeningResult.detail), hideIp)}
                          </div>
                        )}
                      </div>
                    )}

                    {checkAt && (
                      <div role="status" className="text-xs text-[var(--ds-amber)]">
                        {now < checkAt
                          ? tr("等待服务器自动回滚，约 {0} 秒后可复核。", Math.ceil((checkAt - now) / 1000))
                          : tr("回滚结果待核实，请重新体检。")}
                      </div>
                    )}
                    {fresh && !audit?.isolation.latest_backup_id && (
                      <p className="text-xs text-[var(--ds-text-secondary)]">{tr("本次体检没有发现可确认的备份。")}</p>
                    )}
                    {audit?.isolation.latest_backup_id && audit.isolation.latest_backup_restored == null && (
                      <p>{tr("无法核实备份状态，暂不能恢复。")}</p>
                    )}
                    {audit?.isolation.latest_backup_restored &&
                      !(rollbackResult?.restored && rollbackResult.ssh_verified && rollbackResult.forwarding_verified &&
                        rollbackResult.backup_id === audit.isolation.latest_backup_id) && (
                      <p>{tr("服务器已记录最近一次回滚完成，请核对服务状态。")}</p>
                    )}
                    {latestBackupId && !checkAt && (
                      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[var(--ds-separator)] bg-[var(--ds-control-bg)]/50 px-3 py-2 text-[11.5px]">
                        <div className="min-w-0">
                          <div className="font-medium">
                            {tr("服务端备份与手动恢复")} · {maintenanceTarget}
                          </div>
                          <div className="mono text-[11px] text-[var(--ds-text-secondary)]">
                            {backupTime(latestBackupId)} · {latestBackupId}
                          </div>
                        </div>
                        <button
                          type="button"
                          disabled={busy || !hasSsh}
                          onClick={() => {
                            setHardeningPreview(null);
                            setHardeningConfirmed(false);
                            setConfirm("restore");
                          }}
                          className="hig-bezel inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium text-[var(--ds-amber)] disabled:opacity-40"
                        >
                          <RotateCcw className="h-3.5 w-3.5" />
                          {rollingBack ? tr("恢复中…") : tr("手动恢复此备份")}
                        </button>
                      </div>
                    )}

                    {rollbackResult && (
                      <div
                        className={`rounded-lg border px-3 py-2 text-[11.5px] ${rollbackResult.restored && rollbackResult.ssh_verified && rollbackResult.forwarding_verified !== false ? severityStyle("pass") : severityStyle("warn")}`}
                      >
                        <div className="font-medium">{scrubIpAddresses(coreText(rollbackResult.summary), hideIp)}</div>
                        <div className="mono text-[11px] text-[var(--ds-text-secondary)]">
                          backup_id={rollbackResult.backup_id} · SSH={rollbackResult.ssh_verified ? "OK" : "FAIL"}
                          {rollbackResult.forwarding_verified !== null &&
                            ` · ${tr("转发")}=${rollbackResult.forwarding_verified ? `${rollbackResult.forwarding_delay_ms ?? 0} ms` : "FAIL"}`}
                        </div>
                      </div>
                    )}
                  </section>
                  <SelfHostedUpgradePanel
                    hideIp={hideIp}
                    profileId={profileId}
                    nodeTag={nodeTag}
                    status={status}
                    activeTab={activeTab === "upgrade"}
                    disabled={busy || dirty || !!checkAt}
                    onRefreshing={setRefreshingUpgrade}
                    onAuditRefreshed={() => {
                      setHardeningPreview(null);
                      setHardeningConfirmed(false);
                      void loadStatus();
                      onChanged();
                    }}
                    onNotify={onNotify}
                  />
                </div>
              </div>

              <div
                role="tabpanel"
                id={`${tabBaseId}-panel-security`}
                aria-labelledby={`${tabBaseId}-tab-security`}
                hidden={activeTab !== "security"}
                className={activeTab === "security" ? "space-y-4" : "hidden"}
              >
                <fieldset disabled={dirty} className="min-w-0 space-y-4">
                  {checkAt && (
                    <button className="text-sm text-[var(--ds-amber)]" onClick={() => setActiveTab("upgrade")}>
                      {tr("回滚等待核实，查看维护进度")}
                    </button>
                  )}
                  <section className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/70 p-4">
                    <div className="flex min-w-0 items-center gap-3">
                      <div className="rounded-xl bg-[var(--ds-control-bg)] p-2.5">
                        {!fresh ? (
                          <Server className="h-5 w-5 text-[var(--ds-accent)]" />
                        ) : findingCounts?.critical || findingCounts?.warn ? (
                          <ShieldAlert className="h-5 w-5 text-[var(--ds-amber)]" />
                        ) : (
                          <ShieldCheck className="h-5 w-5 text-[var(--ds-green)]" />
                        )}
                      </div>
                      <div className="min-w-0">
                        <h2 className="text-sm font-semibold">
                          {auditing
                            ? tr("只读体检中…")
                            : !audit
                              ? tr("SSH 已保存，待检查")
                              : !fresh
                                ? tr("体检已过期，请重新体检。")
                                : findingCounts?.critical
                                  ? tr("发现需要处理的风险")
                                  : findingCounts?.warn
                                    ? tr("有可改善的安全设置")
                                    : tr("已完成安全检查")}
                        </h2>
                        <div className="mt-1 truncate text-xs text-[var(--ds-text-secondary)]">
                          {target} {audit && `· ${formatRelativeTime(audit.audited_at)}`}
                        </div>
                      </div>
                    </div>
                    <button
                      disabled={busy}
                      onClick={handleAudit}
                      className="hig-bezel inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs disabled:opacity-50"
                    >
                      <RefreshCw className={`h-3.5 w-3.5 ${auditing ? "animate-spin" : ""}`} />
                      {audit ? tr("重新体检") : tr("执行只读体检")}
                    </button>
                  </section>
                  {binding && <PatrolSummary id={binding.id} disabled={busy} hideIp={hideIp} />}
                  {audit && (
                    <>
                      <div className="grid grid-cols-3 gap-3">
                        {[
                          [
                            tr("代理服务"),
                            audit.deployment.unit_active_state === "active"
                              ? tr("运行中")
                              : audit.deployment.unit_active_state || "—",
                          ],
                          [tr("内核版本"), audit.version.sing_box_version?.replace(/^sing-box version /, "") || "—"],
                          [
                            tr("防火墙"),
                            audit.firewall.active === true
                              ? tr("已启用")
                              : audit.firewall.active === false
                                ? tr("未启用")
                                : tr("未知"),
                          ],
                        ].map(([name, value]) => (
                          <div
                            key={name}
                            className="min-w-0 rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/70 p-3"
                          >
                            <div className="text-[11.5px] text-[var(--ds-text-secondary)]">{name}</div>
                            <div className="mt-1 truncate text-sm font-medium" title={value}>
                              {value}
                            </div>
                          </div>
                        ))}
                      </div>
                      <section className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/70 p-3.5 space-y-3">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2 font-semibold">
                            <Shield className="h-4 w-4 text-[var(--ds-accent)]" />
                            <span>{tr("安全检查")}</span>
                            {findingCounts && (
                              <span className="text-[11px] font-normal text-[var(--ds-text-secondary)]">
                                {tr("风险 {0}", findingCounts.critical)} · {tr("警告 {0}", findingCounts.warn)} ·{" "}
                                {tr("通过 {0}", findingCounts.pass)}
                              </span>
                            )}
                          </div>
                          <button
                            disabled={busy}
                            className="text-xs text-[var(--ds-accent)]"
                            onClick={() => setActiveTab("upgrade")}
                          >
                            {tr("查看加固方案")}
                          </button>
                        </div>
                        <div className="space-y-3">
                          <details className="group">
                            <summary className="mb-2 cursor-pointer text-xs text-[var(--ds-text-secondary)]">
                              {tr("技术详情")}
                            </summary>
                            {/* Compact Whitelist Summary Grid */}
                            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 text-[11.5px]">
                              <div className="rounded-lg bg-[var(--ds-control-bg)] p-2.5 space-y-0.5">
                                <div className="font-medium">{tr("部署与版本")}</div>
                                <div className="text-[var(--ds-text-secondary)]">
                                  {audit.deployment.os_pretty || audit.deployment.os_id || "-"} ·{" "}
                                  {audit.deployment.unit_active_state}
                                </div>
                                <div className="mono text-[11px] text-[var(--ds-text-secondary)]">
                                  {audit.version.sing_box_version ?? tr("未知版本")}
                                </div>
                              </div>

                              <div className="rounded-lg bg-[var(--ds-control-bg)] p-2.5 space-y-0.5">
                                <div className="font-medium">{tr("进程隔离与防火墙（只读）")}</div>
                                <div className="text-[var(--ds-text-secondary)]">
                                  {tr("运行用户")}={audit.isolation.service_user ?? "root"} · NoNewPrivileges=
                                  {String(audit.isolation.no_new_privileges ?? false)} · ProtectSystem=
                                  {audit.isolation.protect_system ?? "no"}
                                </div>
                                <div className="text-[var(--ds-text-secondary)]">
                                  {tr("防火墙")}={audit.firewall.backend} (
                                  {audit.firewall.active === true
                                    ? tr("已启用")
                                    : audit.firewall.active === false
                                      ? tr("未启用")
                                      : tr("未知")}
                                  )
                                </div>
                              </div>

                              <div className="rounded-lg bg-[var(--ds-control-bg)] p-2.5 space-y-0.5">
                                <div className="font-medium">{tr("监听与认证摘要")}</div>
                                <div className="text-[var(--ds-text-secondary)]">
                                  {audit.listeners.matched_inbound
                                    ? `${audit.listeners.matched_inbound.inbound_type} :${audit.listeners.matched_inbound.listen_port} (${audit.listeners.matched_inbound.protocol_family})`
                                    : tr("未匹配到服务端入站")}
                                </div>
                                <div className="text-[var(--ds-text-secondary)]">
                                  {audit.auth.protocol === "shadowsocks"
                                    ? `SS cipher=${audit.auth.ss_method ?? "-"} · 2022=${String(audit.auth.ss_2022_enabled ?? false)}`
                                    : `HY2 users=${audit.auth.user_count ?? 0} · Salamander=${String(audit.auth.salamander_enabled ?? false)}`}
                                </div>
                              </div>

                              <div className="rounded-lg bg-[var(--ds-control-bg)] p-2.5 space-y-0.5">
                                <div className="font-medium">{tr("TLS 与文件权限")}</div>
                                <div className="text-[var(--ds-text-secondary)]">
                                  {audit.tls.applicable
                                    ? audit.tls.leaf_sha256
                                      ? `SHA256: ${formatShortFingerprint(audit.tls.leaf_sha256)}`
                                      : tr("未检测到叶证书指纹")
                                    : tr("Shadowsocks 不套用 TLS")}
                                </div>
                                <div className="mono text-[11px] text-[var(--ds-text-secondary)]">
                                  {audit.permissions
                                    .filter((p) => p.exists)
                                    .map((p) => `${p.role}:${p.mode_octal ?? "?"}`)
                                    .join(" · ") || "-"}
                                </div>
                              </div>
                            </div>
                          </details>
                          {/* Findings List */}
                          <div className="space-y-1.5">
                            {(["critical", "warn", "info", "pass"] as const).map((severity) => {
                              const rows = audit.findings.filter((f) => f.severity === severity);
                              if (!rows.length) return null;
                              return (
                                <details
                                  key={severity}
                                  open={severity === "critical" || severity === "warn"}
                                  className="space-y-1.5"
                                >
                                  <summary className="cursor-pointer py-1 text-xs font-medium">
                                    {severity === "critical"
                                      ? tr("需要处理")
                                      : severity === "warn"
                                        ? tr("建议改善")
                                        : severity === "info"
                                          ? tr("提示")
                                          : tr("检查通过")}{" "}
                                    · {rows.length}
                                  </summary>
                                  {rows.map((f) => (
                                    <div
                                      key={f.id}
                                      className={`rounded-lg border px-3 py-2 text-[11.5px] ${severityStyle(f.severity)}`}
                                    >
                                      <div className="flex items-center justify-between gap-2 font-medium">
                                        <span>{coreText(f.title)}</span>
                                        <span className="mono text-[10px] uppercase opacity-80">{f.category}</span>
                                      </div>
                                      <div className="mt-0.5 text-[11px] text-[var(--ds-text-primary)]/85">
                                        {coreText(f.detail)}
                                      </div>
                                      {f.remediation && (
                                        <div className="mt-1 text-[11px] text-[var(--ds-text-secondary)]">
                                          {coreText(f.remediation)}
                                        </div>
                                      )}
                                    </div>
                                  ))}
                                </details>
                              );
                            })}
                          </div>
                        </div>
                      </section>
                    </>
                  )}
                  {status.tls_pin_supported && (
                    <section className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/70 p-3.5 space-y-3">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2 font-semibold">
                          <Fingerprint className="h-4 w-4 text-[var(--ds-accent)]" />
                          <span>{tr("服务器证书保护")}</span>
                        </div>
                        <button
                          type="button"
                          disabled={busy || !hasSsh}
                          onClick={handleVerifyCertPin}
                          className="hig-bezel inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium disabled:opacity-40"
                        >
                          <Fingerprint className="h-3.5 w-3.5 text-[var(--ds-accent)]" />
                          {verifyingPin
                            ? tr("SSH 与握手核验中…")
                            : binding?.trusted_cert_pin
                              ? tr("重新核验")
                              : tr("核验并绑定")}
                        </button>
                      </div>
                      <p className="text-xs leading-relaxed text-[var(--ds-text-secondary)]">
                        {status.outbound_insecure && !binding?.trusted_cert_pin && (
                          <span className="text-[var(--ds-amber)]">{tr("节点未验证证书。")} </span>
                        )}
                        {tr("通过 SSH 核对实际连接的证书，确认后绑定。证书变化时会拦截连接。")}
                      </p>
                      {binding?.trusted_cert_pin && (
                        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[var(--ds-green)]/30 bg-[var(--ds-green)]/8 px-3 py-2 text-[11.5px]">
                          <div className="min-w-0 space-y-0.5">
                            <div className="flex items-center gap-1.5 font-medium text-[var(--ds-green)]">
                              <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
                              <span>
                                {binding.trusted_cert_pin.pin_only
                                  ? tr("已绑定本地可信指纹（自签 SPKI 固定模式）")
                                  : tr("已绑定本地可信指纹（严格叶证书 + SNI 模式）")}
                              </span>
                            </div>
                            <div className="mono break-all text-[11px] text-[var(--ds-text-secondary)]">
                              SHA256: {binding.trusted_cert_pin.leaf_sha256}
                            </div>
                          </div>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => setConfirm("revoke")}
                            className="hig-bezel shrink-0 rounded-lg px-2.5 py-1 text-[11px] text-[var(--ds-red)] disabled:opacity-40"
                          >
                            {revokingPin ? tr("撤销中…") : tr("撤销指纹绑定")}
                          </button>
                        </div>
                      )}

                      {pinVerification && (
                        <div className="space-y-2.5 rounded-lg border border-[var(--ds-accent)]/35 bg-[var(--ds-accent)]/6 p-3 text-[11.5px]">
                          <div className="flex items-center gap-1.5 font-medium text-[var(--ds-green)]">
                            <CheckCircle2 className="h-4 w-4 shrink-0" />
                            <span>{tr("SSH 叶证书与实际节点握手验证一致")}</span>
                          </div>
                          <div className="mono break-all rounded-md bg-[var(--ds-control-bg)] px-2.5 py-1.5 text-[11px]">
                            SHA256: {pinVerification.ssh_leaf_sha256}
                          </div>
                          <div className="text-[11px] text-[var(--ds-text-secondary)]">
                            CN={pinVerification.subject_cn ?? "-"} ·{" "}
                            {pinVerification.name_matched
                              ? tr("证书名称与 SNI 匹配（leaf 模式）")
                              : tr(
                                  "自签证书名称与 SNI 不同，将使用叶证预检 + SPKI 固定（leaf-spki 模式，移除 insecure）",
                                )}
                          </div>
                          {pinVerification.drift_detected && (
                            <div className="flex items-start gap-1.5 rounded-lg border border-[var(--ds-amber)]/40 bg-[var(--ds-amber)]/12 px-2.5 py-2 text-[11px] text-[var(--ds-amber)]">
                              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                              <span>
                                {tr(
                                  "检测到远端证书指纹与本地已绑定指纹不同（指纹漂移）。NodalRoute 不会自动替换，请确认此次证书轮换为你本人操作后再显式应用。",
                                )}
                              </span>
                            </div>
                          )}
                          {Date.parse(pinVerification.expires_at) <= now && <p>{tr("核验已过期，请重新核验。")}</p>}
                          <label className="flex items-start gap-2 pt-1">
                            <input
                              type="checkbox"
                              checked={pinConfirmed}
                              onChange={(e) => setPinConfirmed(e.target.checked)}
                              className="mt-0.5 accent-[var(--ds-accent)]"
                            />
                            <span className="text-[11.5px]">
                              {tr(
                                "我已核对上述 SHA-256 指纹，确认将其绑定到当前本地配置的此 Hysteria2 节点并移除 insecure。",
                              )}
                            </span>
                          </label>
                          <button
                            type="button"
                            disabled={busy || !pinConfirmed || Date.parse(pinVerification.expires_at) <= now}
                            onClick={handleApplyCertPin}
                            className="rounded-lg bg-[var(--ds-accent)] px-3.5 py-1.5 text-xs font-medium text-[var(--ds-on-accent)] disabled:opacity-40"
                          >
                            {applyingPin ? tr("应用中…") : tr("应用可信证书指纹")}
                          </button>
                        </div>
                      )}
                    </section>
                  )}
                </fieldset>
              </div>
            </>
          )}
        </div>
      )}
      {confirm && (
        <ConfirmSheet
          title={
            confirm === "discard" || confirm === "back"
              ? tr("放弃未保存的修改？")
              : confirm === "unbind"
                ? tr("解绑自建节点")
                : confirm === "restore"
                  ? tr("恢复服务器备份？")
                  : tr("撤销指纹绑定")
          }
          message={
            confirm === "discard" || confirm === "back"
              ? tr("关闭后将丢弃当前输入的 SSH 信息。")
              : confirm === "unbind"
                ? tr("将移除 {0} 的 SSH 配置、证书指纹和巡检记录，不修改服务器。", target)
                : confirm === "restore"
                  ? tr(
                      "将恢复 {0} 的 sing-box 服务配置并重启服务，同机节点可能短暂断开。备份 {1}",
                      maintenanceTarget,
                      latestBackupId ?? "—",
                    )
                  : tr("将移除 {0} 的本地证书指纹保护，可能重新加载当前连接。", nodeTag)
          }
          action={
            confirm === "discard" || confirm === "back"
              ? tr("放弃修改")
              : confirm === "unbind"
                ? tr("确认解绑")
                : confirm === "restore"
                  ? tr("确认恢复")
                  : tr("确认撤销")
          }
          onCancel={() => setConfirm(null)}
          onConfirm={async () => {
            if (confirm === "discard") onClose();
            else if (confirm === "back") {
              resetForm();
              setEditing(false);
            } else if (confirm === "unbind") await handleUnbind();
            else if (confirm === "restore") await handleManualRollback();
            else await handleRevokeCertPin();
          }}
        />
      )}
    </AppleSheet>
  );
};
