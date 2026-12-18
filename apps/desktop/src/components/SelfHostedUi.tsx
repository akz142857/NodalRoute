import React from "react";
import { AlertTriangle, CheckCircle2, Info, ShieldAlert } from "lucide-react";
import { tr } from "../interface";

export type BadgeTone = "ok" | "warn" | "danger" | "accent" | "indigo" | "neutral";

const PILL_STYLES: Record<BadgeTone, string> = {
  ok: "border-[var(--ds-green)]/35 bg-[var(--ds-green)]/12 text-[var(--ds-green)]",
  warn: "border-[var(--ds-amber)]/40 bg-[var(--ds-amber)]/14 text-[var(--ds-amber)]",
  danger: "border-[var(--ds-red)]/35 bg-[var(--ds-red)]/12 text-[var(--ds-red)]",
  accent: "border-[var(--ds-accent)]/40 bg-[var(--ds-accent)]/12 text-[var(--ds-accent)]",
  indigo: "border-[var(--ds-indigo)]/40 bg-[var(--ds-indigo)]/12 text-[var(--ds-indigo)]",
  neutral: "border-[var(--ds-separator)] bg-[var(--ds-control-bg)] text-[var(--ds-text-secondary)]",
};

export const StatusPill: React.FC<{
  tone: BadgeTone;
  children: React.ReactNode;
  className?: string;
  title?: string;
}> = ({ tone, children, className = "", title }) => (
  <span
    title={title}
    className={`rounded-full border px-2 py-0.5 text-[10px] font-medium ${PILL_STYLES[tone]} ${className}`}
  >
    {children}
  </span>
);

export type BannerTone = "error" | "warning" | "info" | "success";

const BANNER_STYLES: Record<BannerTone, string> = {
  error: "border-[var(--ds-red)]/35 bg-[var(--ds-red)]/10 text-[var(--ds-red)]",
  warning: "border-[var(--ds-amber)]/35 bg-[var(--ds-amber)]/10 text-[var(--ds-amber)]",
  info: "border-[var(--ds-accent)]/30 bg-[var(--ds-accent)]/8 text-[var(--ds-text-primary)]",
  success: "border-[var(--ds-green)]/35 bg-[var(--ds-green)]/10 text-[var(--ds-green)]",
};

export const InlineBanner: React.FC<{
  tone: BannerTone;
  children: React.ReactNode;
  role?: "alert" | "status";
  className?: string;
}> = ({ tone, children, role, className = "" }) => {
  const Icon =
    tone === "error"
      ? ShieldAlert
      : tone === "warning"
        ? AlertTriangle
        : tone === "success"
          ? CheckCircle2
          : Info;
  return (
    <div
      role={role ?? (tone === "error" ? "alert" : undefined)}
      className={`flex items-start gap-2 rounded-lg border px-3 py-2 text-[11.5px] ${BANNER_STYLES[tone]} ${className}`}
    >
      <Icon className="mt-0.5 h-3.5 w-3.5 shrink-0" />
      <div className="min-w-0 flex-1 whitespace-pre-wrap break-words">{children}</div>
    </div>
  );
};

export const BulletCard: React.FC<{
  icon: React.ReactNode;
  title: string;
  items: string[];
  ordered?: boolean;
  tone?: "default" | "danger" | "warning";
}> = ({ icon, title, items, ordered = false, tone = "default" }) => {
  if (items.length === 0) return null;
  const boxClass =
    tone === "danger"
      ? "border-[var(--ds-red)]/35 bg-[var(--ds-red)]/8"
      : tone === "warning"
        ? "border-[var(--ds-amber)]/35 bg-[var(--ds-amber)]/10"
        : "border-[var(--ds-separator)] bg-[var(--ds-control-bg)]/55";
  const titleClass =
    tone === "danger"
      ? "text-[var(--ds-red)]"
      : tone === "warning"
        ? "text-[var(--ds-amber)]"
        : "text-[var(--ds-text-primary)]";
  const textClass =
    tone === "default" ? "text-[var(--ds-text-secondary)]" : "text-[var(--ds-text-primary)]";
  const ListTag = ordered ? "ol" : "ul";
  return (
    <div className={`rounded-lg border p-3 space-y-1.5 ${boxClass}`}>
      <div className={`flex items-center gap-1.5 font-semibold ${titleClass}`}>
        {icon}
        <span>{title}</span>
      </div>
      <ListTag
        className={`${ordered ? "list-decimal" : "list-disc"} pl-5 space-y-1 text-[11px] ${textClass}`}
      >
        {items.map((item, idx) => (
          <li key={idx}>{item}</li>
        ))}
      </ListTag>
    </div>
  );
};

export const SshPrereqNotice: React.FC<{
  hasSsh: boolean;
  protocolSupported: boolean;
  unsupportedMessage: string;
}> = ({ hasSsh, protocolSupported, unsupportedMessage }) => {
  if (!hasSsh) {
    return (
      <InlineBanner tone="warning">
        {tr("请先在「安全与加固」页签中绑定该自建节点的 SSH 用户名、主机和端口。")}
      </InlineBanner>
    );
  }
  if (!protocolSupported) {
    return <InlineBanner tone="warning">{unsupportedMessage}</InlineBanner>;
  }
  return null;
};
