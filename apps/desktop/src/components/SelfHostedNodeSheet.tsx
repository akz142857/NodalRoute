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
  Shield,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { api, formatError, formatRelativeTime } from "../api";
import { tr, useLanguage } from "../interface";
import {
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
import { AppleSheet } from "./AppleSheet";
import { SelfHostedLlmDiagnosisPanel, SelfHostedMonitorPanel } from "./SelfHostedP1Panels";
import { SelfHostedUpgradePanel } from "./SelfHostedUpgradePanel";

export type SelfHostedSheetTab = "security" | "monitor" | "diagnose" | "upgrade";

interface Props {
  profileId: string;
  profileName?: string;
  nodeTag: string;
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

  const [activeTab, setActiveTab] = useState<SelfHostedSheetTab>(initialTab);
  const [loading, setLoading] = useState(true);
  const [status, setStatus] = useState<SelfHostedNodeStatus | null>(null);
  const [error, setError] = useState<string>("");

  const [sshUser, setSshUser] = useState("root");
  const [sshHost, setSshHost] = useState("");
  const [sshPort, setSshPort] = useState("22");
  const [savingBinding, setSavingBinding] = useState(false);
  const [confirmUnbind, setConfirmUnbind] = useState(false);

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
  const [applyingHardening, setApplyingHardening] = useState(false);
  const [hardeningResult, setHardeningResult] = useState<HardeningApplyResult | null>(null);
  const [rollingBack, setRollingBack] = useState(false);
  const [rollbackResult, setRollbackResult] = useState<HardeningRollbackResult | null>(null);

  const busy =
    savingBinding ||
    auditing ||
    verifyingPin ||
    applyingPin ||
    revokingPin ||
    previewingHardening ||
    applyingHardening ||
    rollingBack;

  const loadStatus = async (silent = false) => {
    const reqId = ++statusReqRef.current;
    if (!silent) setLoading(true);
    setError("");
    try {
      const res = await api.getSelfHostedNodeStatus(profileId, nodeTag);
      if (reqId !== statusReqRef.current) return;
      setStatus(res);
      setSshUser(res.binding?.ssh?.user ?? "root");
      setSshHost(res.binding?.ssh?.host ?? res.endpoint?.server ?? "");
      setSshPort(String(res.binding?.ssh?.port ?? 22));
    } catch (e) {
      if (reqId !== statusReqRef.current) return;
      setError(formatError(e));
    } finally {
      if (reqId === statusReqRef.current && !silent) setLoading(false);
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
    void loadStatus(false);
  }, [profileId, nodeTag]);

  const findingCounts = useMemo(
    () => (audit ? summarizeAuditFindings(audit.findings) : null),
    [audit],
  );

  const latestBackupId =
    hardeningResult?.backup_id ??
    status?.binding?.last_backup_id ??
    audit?.isolation.latest_backup_id ??
    null;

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
    setSavingBinding(true);
    try {
      const next = await api.markSelfHostedNode(profileId, nodeTag, check.normalized);
      setStatus(next);
      setAudit(null);
      setPinVerification(null);
      setPinConfirmed(false);
      setHardeningPreview(null);
      setHardeningConfirmed(false);
      setHardeningResult(null);
      setRollbackResult(null);
      setConfirmUnbind(false);
      onChanged();
      onNotify(tr("已保存自建节点标记与 SSH 绑定。"));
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
    setHardeningPreview(null);
    setHardeningConfirmed(false);
    try {
      const report = await api.auditSelfHostedNode(profileId, nodeTag);
      setAudit(report);
      onChanged();
      onNotify(tr("只读安全体检已完成。"));
    } catch (e) {
      setError(formatError(e));
    } finally {
      setAuditing(false);
    }
  };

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
      const res = await api.applySelfHostedCertPin(
        pinVerification.verification_token,
        true,
        true,
      );
      setPinVerification(null);
      setPinConfirmed(false);
      await loadStatus(true);
      onChanged();
      onNotify(
        res.reload_note
          ? res.reload_note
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
      const next = await api.revokeSelfHostedCertPin(profileId, nodeTag, true);
      setStatus(next);
      setPinVerification(null);
      setPinConfirmed(false);
      onChanged();
      onNotify(tr("已撤销本地可信证书指纹绑定。"));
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
      const sec = Number(rollbackWindow);
      const preview = await api.previewSelfHostedHardening(
        profileId,
        nodeTag,
        Number.isFinite(sec) ? Math.round(sec) : 90,
      );
      setHardeningPreview(preview);
    } catch (e) {
      setError(formatError(e));
    } finally {
      setPreviewingHardening(false);
    }
  };

  const handleApplyHardening = async () => {
    if (!hardeningPreview || !hardeningPreview.eligible || !hardeningConfirmed) return;
    setError("");
    setApplyingHardening(true);
    setHardeningResult(null);
    setRollbackResult(null);
    try {
      const res = await api.applySelfHostedHardening(hardeningPreview.plan_id, true);
      setHardeningResult(res);
      setHardeningPreview(null);
      setHardeningConfirmed(false);
      if (res.post_audit) setAudit(res.post_audit);
      await loadStatus(true);
      onChanged();
      onNotify(res.summary);
    } catch (e) {
      setError(formatError(e));
    } finally {
      setApplyingHardening(false);
    }
  };

  const handleManualRollback = async () => {
    setError("");
    setRollingBack(true);
    setRollbackResult(null);
    try {
      const res = await api.rollbackSelfHostedHardening(profileId, nodeTag, latestBackupId);
      setRollbackResult(res);
      if (res.post_audit) setAudit(res.post_audit);
      await loadStatus(true);
      onChanged();
      onNotify(res.summary);
    } catch (e) {
      setError(formatError(e));
    } finally {
      setRollingBack(false);
    }
  };

  const endpoint = status?.endpoint;
  const binding = status?.binding;
  const hasSsh = Boolean(binding?.ssh);

  const tabs: { id: SelfHostedSheetTab; label: string; title: string }[] = [
    { id: "security", label: tr("安全"), title: tr("安全与加固") },
    { id: "monitor", label: tr("监控"), title: tr("服务器监控") },
    { id: "diagnose", label: tr("诊断"), title: tr("大模型联合诊断") },
    { id: "upgrade", label: tr("升级"), title: tr("升级评估") },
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
    profileName ? `${profileName} / ${nodeTag}` : nodeTag,
    endpoint ? `${endpoint.protocol}://${endpoint.server}:${endpoint.server_port}` : null,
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
            disabled={loading && !status}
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
      title={tr("自建节点安全管理")}
      subtitle={subtitleParts.join(" · ")}
      maxWidthClass="w-[min(780px,calc(100vw-2rem))]"
      heightClass="h-[min(720px,calc(100vh-2.5rem))]"
      toolbar={segmented}
      scrollKey={activeTab}
      dismissOnBackdrop={!busy}
      onClose={() => {
        if (!busy) onClose();
      }}
      footer={
        <button
          type="button"
          disabled={busy}
          onClick={onClose}
          className="rounded-lg bg-[var(--ds-accent)] px-4 py-1.5 text-xs font-medium text-[var(--ds-on-accent)] disabled:opacity-40"
        >
          {tr("完成")}
        </button>
      }
    >
      {loading && !status ? (
        <div role="status" className="py-10 text-center text-xs text-[var(--ds-text-secondary)]">
          {tr("正在加载节点端点与本地绑定信息…")}
        </div>
      ) : (
        <div className="space-y-4 text-[12.5px]">
          {error && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-xl border border-[var(--ds-red)]/35 bg-[var(--ds-red)]/10 px-3.5 py-2.5 text-xs text-[var(--ds-red)]"
            >
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
              <span className="whitespace-pre-wrap break-words">{error}</span>
            </div>
          )}

          <div
            role="tabpanel"
            id={`${tabBaseId}-panel-monitor`}
            aria-labelledby={`${tabBaseId}-tab-monitor`}
            hidden={activeTab !== "monitor"}
            className={activeTab === "monitor" ? "" : "hidden"}
          >
            <SelfHostedMonitorPanel
              profileId={profileId}
              nodeTag={nodeTag}
              status={status}
              activeTab={activeTab === "monitor"}
              pageVisible={pageVisible}
              disabled={busy}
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
              profileId={profileId}
              nodeTag={nodeTag}
              status={status}
              disabled={busy}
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
            <SelfHostedUpgradePanel
              profileId={profileId}
              nodeTag={nodeTag}
              status={status}
              activeTab={activeTab === "upgrade"}
              disabled={busy}
              onAuditRefreshed={onChanged}
              onNotify={onNotify}
            />
          </div>

          <div
            role="tabpanel"
            id={`${tabBaseId}-panel-security`}
            aria-labelledby={`${tabBaseId}-tab-security`}
            hidden={activeTab !== "security"}
            className={activeTab === "security" ? "space-y-4" : "hidden"}
          >
          {/* Section 1: Endpoint & SSH Binding */}
          <section className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/70 p-3.5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-semibold">
                <Server className="h-4 w-4 text-[var(--ds-accent)]" />
                <span>{tr("自建节点标记与 SSH 绑定")}</span>
              </div>
              {binding ? (
                <span className="inline-flex items-center gap-1 rounded-full bg-[var(--ds-accent)]/14 px-2 py-0.5 text-[11px] font-medium text-[var(--ds-accent)]">
                  <ShieldCheck className="h-3 w-3" />
                  {tr("已标记自建")}
                </span>
              ) : (
                <span className="rounded-full bg-[var(--ds-control-bg)] px-2 py-0.5 text-[11px] text-[var(--ds-text-secondary)]">
                  {tr("未标记")}
                </span>
              )}
            </div>

            {endpoint && (
              <div className="flex flex-wrap items-center gap-2 text-[11.5px] text-[var(--ds-text-secondary)]">
                <span className="mono rounded-md bg-[var(--ds-control-bg)] px-2 py-0.5">
                  {endpoint.protocol.toUpperCase()} · {endpoint.server}:{endpoint.server_port}
                </span>
                {endpoint.sni && (
                  <span className="mono rounded-md bg-[var(--ds-control-bg)] px-2 py-0.5">
                    SNI: {endpoint.sni}
                  </span>
                )}
                {status?.has_salamander && (
                  <span className="mono rounded-md bg-[var(--ds-control-bg)] px-2 py-0.5">
                    Salamander
                  </span>
                )}
                {status?.outbound_insecure && (
                  <span className="rounded-md bg-[var(--ds-amber)]/15 px-2 py-0.5 text-[var(--ds-amber)]">
                    insecure=true
                  </span>
                )}
              </div>
            )}

            <details className="group text-[11.5px] text-[var(--ds-text-secondary)]">
              <summary className="cursor-default select-none text-[var(--ds-accent)] marker:text-[var(--ds-text-secondary)]">
                {tr("SSH 如何连接")}
              </summary>
              <p className="mt-1.5 leading-relaxed">
                {tr("按当前本地配置与真实端点持久化，不随订阅同步，订阅刷新绝不触发 SSH。SSH 仅在主窗口显式调用，使用系统 OpenSSH（BatchMode=yes、StrictHostKeyChecking=yes）复用本机已有密钥/Agent，禁止端口转发与意外代理。")}
              </p>
            </details>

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
                    onChange={(e) => setSshHost(e.target.value)}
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

              <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                <button
                  type="submit"
                  disabled={busy}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-[var(--ds-accent)] px-3.5 py-1.5 text-xs font-medium text-[var(--ds-on-accent)] transition hover:opacity-90 disabled:opacity-45"
                >
                  <KeyRound className="h-3.5 w-3.5" />
                  {savingBinding
                    ? tr("保存中…")
                    : binding
                      ? tr("更新 SSH 绑定")
                      : tr("标记为自建并保存 SSH")}
                </button>

                {binding && (
                  <div className="flex items-center gap-2">
                    {!confirmUnbind ? (
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => setConfirmUnbind(true)}
                        className="hig-bezel inline-flex items-center gap-1 rounded-lg px-2.5 py-1.5 text-xs text-[var(--ds-red)] disabled:opacity-40"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                        {tr("解绑自建节点")}
                      </button>
                    ) : (
                      <>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => setConfirmUnbind(false)}
                          className="hig-bezel rounded-lg px-2.5 py-1.5 text-xs"
                        >
                          {tr("取消")}
                        </button>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={handleUnbind}
                          className="rounded-lg bg-[var(--ds-red)] px-3 py-1.5 text-xs font-medium text-[var(--ds-on-accent)] disabled:opacity-45"
                        >
                          {tr("确认解绑")}
                        </button>
                      </>
                    )}
                  </div>
                )}
              </div>
            </form>
          </section>

          {/* Section 2: Read-Only Security Audit */}
          <section className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/70 p-3.5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-semibold">
                <Shield className="h-4 w-4 text-[var(--ds-accent)]" />
                <span>{tr("只读安全体检")}</span>
                <span className="rounded-full bg-[var(--ds-control-bg)] px-2 py-0.5 text-[10.5px] font-normal text-[var(--ds-text-secondary)]">
                  {tr("默认只读 · 不传密码/私钥")}
                </span>
              </div>

              <button
                type="button"
                disabled={busy || !hasSsh || !status?.protocol_supported_for_audit}
                onClick={handleAudit}
                className="hig-bezel inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium disabled:opacity-40"
              >
                <RefreshCw className={`h-3.5 w-3.5 text-[var(--ds-accent)] ${auditing ? "animate-spin" : ""}`} />
                {auditing ? tr("只读体检中…") : audit ? tr("重新体检") : tr("执行只读体检")}
              </button>
            </div>

            {!status?.protocol_supported_for_audit && (
              <p className="text-[11.5px] text-[var(--ds-amber)]">
                {tr("当前安全体检支持 Debian systemd 单文件 /etc/sing-box/config.json 下的 Shadowsocks 2022（TCP）与 Hysteria2（UDP + Salamander）。")}
              </p>
            )}

            {audit && (
              <div className="space-y-3">
                <div className="flex flex-wrap items-center gap-2 text-[11px] text-[var(--ds-text-secondary)]">
                  <span>{tr("体检时间：{0}", formatRelativeTime(audit.audited_at))}</span>
                  {findingCounts && (
                    <>
                      <span>·</span>
                      <span className="text-[var(--ds-green)]">{tr("通过 {0}", findingCounts.pass)}</span>
                      <span className="text-[var(--ds-amber)]">{tr("警告 {0}", findingCounts.warn)}</span>
                      <span className="text-[var(--ds-red)]">{tr("风险 {0}", findingCounts.critical)}</span>
                    </>
                  )}
                </div>

                {/* Compact Whitelist Summary Grid */}
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 text-[11.5px]">
                  <div className="rounded-lg bg-[var(--ds-control-bg)] p-2.5 space-y-0.5">
                    <div className="font-medium">{tr("部署与版本")}</div>
                    <div className="text-[var(--ds-text-secondary)]">
                      {audit.deployment.os_pretty || audit.deployment.os_id || "-"} · {audit.deployment.unit_active_state}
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
                      {tr("防火墙")}={audit.firewall.backend} ({audit.firewall.active === true ? tr("已启用") : audit.firewall.active === false ? tr("未启用") : tr("未知")})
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

                {/* Findings List */}
                <div className="space-y-1.5">
                  {audit.findings.map((f) => (
                    <div
                      key={f.id}
                      className={`rounded-lg border px-3 py-2 text-[11.5px] ${severityStyle(f.severity)}`}
                    >
                      <div className="flex items-center justify-between gap-2 font-medium">
                        <span>{f.title}</span>
                        <span className="mono text-[10px] uppercase opacity-80">{f.category}</span>
                      </div>
                      <div className="mt-0.5 text-[11px] text-[var(--ds-text-primary)]/85">
                        {f.detail}
                      </div>
                      {f.remediation && (
                        <div className="mt-1 text-[11px] text-[var(--ds-text-secondary)]">
                          {f.remediation}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </section>

          {/* Section 3: Trusted Leaf Cert Fingerprint Auto-Binding (Hysteria2 only) */}
          <section className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/70 p-3.5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-semibold">
                <Fingerprint className="h-4 w-4 text-[var(--ds-accent)]" />
                <span>{tr("可信证书指纹自动绑定")}</span>
              </div>
              {status?.tls_pin_supported ? (
                <button
                  type="button"
                  disabled={busy || !hasSsh}
                  onClick={handleVerifyCertPin}
                  className="hig-bezel inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium disabled:opacity-40"
                >
                  <Fingerprint className="h-3.5 w-3.5 text-[var(--ds-accent)]" />
                  {verifyingPin ? tr("SSH 与握手核验中…") : tr("核验叶证书指纹")}
                </button>
              ) : (
                <span className="rounded-full bg-[var(--ds-control-bg)] px-2 py-0.5 text-[10.5px] text-[var(--ds-text-secondary)]">
                  {tr("仅适用于 Hysteria2")}
                </span>
              )}
            </div>

            {!status?.tls_pin_supported ? (
              <p className="text-[11.5px] text-[var(--ds-text-secondary)]">
                {tr("Shadowsocks 节点不套用 TLS，不需要也不允许绑定证书指纹。")}
              </p>
            ) : (
              <>
                <p className="text-[11.5px] leading-relaxed text-[var(--ds-text-secondary)]">
                  {tr("经已验证的 SSH 读取服务端 Hysteria2 叶证书 SHA-256，并与当前选中节点执行真实 QUIC/Salamander 握手比对；仅在两者一致并经你显式确认后才绑定。指纹漂移时不会自动替换，将复用现有隔离机制拦截。")}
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
                      onClick={handleRevokeCertPin}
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
                        : tr("自签证书名称与 SNI 不同，将使用叶证预检 + SPKI 固定（leaf-spki 模式，移除 insecure）")}
                    </div>
                    {pinVerification.drift_detected && (
                      <div className="flex items-start gap-1.5 rounded-lg border border-[var(--ds-amber)]/40 bg-[var(--ds-amber)]/12 px-2.5 py-2 text-[11px] text-[var(--ds-amber)]">
                        <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                        <span>
                          {tr("检测到远端证书指纹与本地已绑定指纹不同（指纹漂移）。NodalRoute 不会自动替换，请确认此次证书轮换为你本人操作后再显式应用。")}
                        </span>
                      </div>
                    )}
                    <label className="flex items-start gap-2 pt-1">
                      <input
                        type="checkbox"
                        checked={pinConfirmed}
                        onChange={(e) => setPinConfirmed(e.target.checked)}
                        className="mt-0.5 accent-[var(--ds-accent)]"
                      />
                      <span className="text-[11.5px]">
                        {tr("我已核对上述 SHA-256 指纹，确认将其绑定到当前本地配置的此 Hysteria2 节点并移除 insecure。")}
                      </span>
                    </label>
                    <button
                      type="button"
                      disabled={busy || !pinConfirmed}
                      onClick={handleApplyCertPin}
                      className="rounded-lg bg-[var(--ds-accent)] px-3.5 py-1.5 text-xs font-medium text-[var(--ds-on-accent)] disabled:opacity-40"
                    >
                      {applyingPin ? tr("应用中…") : tr("应用可信证书指纹")}
                    </button>
                  </div>
                )}
              </>
            )}
          </section>

          {/* Section 4: Reversible One-Click Hardening & Rollback */}
          <section className="rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-surface)]/70 p-3.5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-semibold">
                <Lock className="h-4 w-4 text-[var(--ds-accent)]" />
                <span>{tr("一键最小范围加固与定时回滚")}</span>
              </div>

              <div className="flex items-center gap-2">
                <label className="inline-flex items-center gap-1.5 text-[11px] text-[var(--ds-text-secondary)]">
                  <span>{tr("自动回滚窗口")}</span>
                  <input
                    value={rollbackWindow}
                    onChange={(e) => setRollbackWindow(e.target.value)}
                    disabled={busy}
                    inputMode="numeric"
                    className="hig-input h-7 w-14 rounded-md px-2 text-center text-xs mono"
                  />
                  <span>{tr("秒")}</span>
                </label>
                <button
                  type="button"
                  disabled={busy || !audit}
                  onClick={handlePreviewHardening}
                  className="hig-bezel inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium disabled:opacity-40"
                >
                  <ShieldCheck className="h-3.5 w-3.5 text-[var(--ds-accent)]" />
                  {previewingHardening ? tr("生成预览中…") : tr("预览加固方案")}
                </button>
              </div>
            </div>

            {!audit && (
              <p className="text-[11.5px] text-[var(--ds-text-secondary)]">
                {tr("加固操作强制绑定 5 分钟内的新鲜只读体检结果。请先点击上方「执行只读体检」。")}
              </p>
            )}

            {!kernelReady && audit && (
              <div className="flex items-start gap-2 rounded-lg border border-[var(--ds-amber)]/35 bg-[var(--ds-amber)]/10 px-3 py-2 text-[11.5px] text-[var(--ds-amber)]">
                <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span>
                  {tr("当前内核未运行：执行一键加固前请先启动当前配置，以确保加固后能对该选定节点执行实际转发复测。")}
                </span>
              </div>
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
                        <li key={i}>{b}</li>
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
                        <span>{hardeningPreview.restart_impact_notice}</span>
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
                          <div className="mt-0.5 text-[11.5px]">{act.summary}</div>
                          {(act.before || act.after) && (
                            <div className="mt-1 mono text-[10.5px] text-[var(--ds-text-secondary)]">
                              {act.before ? `${act.before} → ` : ""}
                              {act.after ?? ""}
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
                          <li key={i}>{ex}</li>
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
                        {tr("我已审阅上述最小范围变更与备份回滚方案，确认在目标服务器执行 sing-box.service 加固并自动复测。")}
                      </span>
                    </label>

                    <button
                      type="button"
                      disabled={busy || !hardeningConfirmed}
                      onClick={handleApplyHardening}
                      className="rounded-lg bg-[var(--ds-accent)] px-4 py-1.5 text-xs font-medium text-[var(--ds-on-accent)] disabled:opacity-40"
                    >
                      {applyingHardening ? tr("执行加固与复测中…") : tr("确认并执行一键加固")}
                    </button>
                  </>
                )}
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
                <div className="font-semibold">{hardeningResult.summary}</div>
                <div className="mono text-[11px] text-[var(--ds-text-secondary)]">
                  SSH={hardeningResult.ssh_verified ? "OK" : "FAIL"} ·{" "}
                  {tr("节点转发复测")}=
                  {hardeningResult.forwarding_verified
                    ? `${hardeningResult.forwarding_delay_ms ?? 0} ms`
                    : "FAIL"}{" "}
                  · {tr("备份")}={hardeningResult.backup_id ?? "-"}
                </div>
                {hardeningResult.detail && (
                  <div className="text-[11px] text-[var(--ds-text-secondary)] break-words">
                    {hardeningResult.detail}
                  </div>
                )}
              </div>
            )}

            {latestBackupId && (
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[var(--ds-separator)] bg-[var(--ds-control-bg)]/50 px-3 py-2 text-[11.5px]">
                <div className="min-w-0">
                  <div className="font-medium">{tr("服务端备份与手动恢复")}</div>
                  <div className="mono text-[11px] text-[var(--ds-text-secondary)]">
                    backup_id: {latestBackupId}
                  </div>
                </div>
                <button
                  type="button"
                  disabled={busy || !hasSsh}
                  onClick={handleManualRollback}
                  className="hig-bezel inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium text-[var(--ds-amber)] disabled:opacity-40"
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  {rollingBack ? tr("恢复中…") : tr("手动恢复此备份")}
                </button>
              </div>
            )}

            {rollbackResult && (
              <div className="rounded-lg border border-[var(--ds-green)]/30 bg-[var(--ds-green)]/8 px-3 py-2 text-[11.5px]">
                <div className="font-medium">{rollbackResult.summary}</div>
                <div className="mono text-[11px] text-[var(--ds-text-secondary)]">
                  backup_id={rollbackResult.backup_id} · SSH={rollbackResult.ssh_verified ? "OK" : "FAIL"}
                  {rollbackResult.forwarding_verified !== null &&
                    ` · ${tr("转发")}=${rollbackResult.forwarding_verified ? `${rollbackResult.forwarding_delay_ms ?? 0} ms` : "FAIL"}`}
                </div>
              </div>
            )}
          </section>
          </div>
        </div>
      )}
    </AppleSheet>
  );
};
