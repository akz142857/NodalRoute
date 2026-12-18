import type { AuditFinding, SelfHostedNodeRecord, SshTargetConfig } from "./types";

export interface SshValidationResult {
  ok: boolean;
  errorKey?:
    | "ssh_user_invalid"
    | "ssh_host_invalid"
    | "ssh_port_invalid";
  normalized?: SshTargetConfig;
}

const SSH_USER_RE = /^[A-Za-z0-9._][A-Za-z0-9._-]{0,63}$/;
const SSH_HOST_RE = /^[A-Za-z0-9.:_-]{1,253}$/;

export function normalizeServerHost(raw: string): string {
  const trimmed = raw.trim();
  const unbracketed =
    trimmed.startsWith("[") && trimmed.endsWith("]")
      ? trimmed.slice(1, -1)
      : trimmed;
  return unbracketed.replace(/\.+$/, "").toLowerCase();
}

export function validateSshForm(
  userRaw: string,
  hostRaw: string,
  portRaw: string | number,
): SshValidationResult {
  const user = userRaw.trim();
  if (!SSH_USER_RE.test(user) || user.startsWith("-")) {
    return { ok: false, errorKey: "ssh_user_invalid" };
  }
  const host = normalizeServerHost(hostRaw);
  if (
    !host ||
    host.startsWith("-") ||
    !SSH_HOST_RE.test(host) ||
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host === "127.0.0.1" ||
    host === "::1" ||
    host === "0.0.0.0" ||
    host === "::"
  ) {
    return { ok: false, errorKey: "ssh_host_invalid" };
  }
  const portNum = typeof portRaw === "number" ? portRaw : Number(String(portRaw).trim());
  if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
    return { ok: false, errorKey: "ssh_port_invalid" };
  }
  return { ok: true, normalized: { user, host, port: portNum } };
}

export function formatShortFingerprint(hex: string | null | undefined): string {
  if (!hex) return "";
  const clean = hex.replace(/[^a-fA-F0-9]/g, "").toLowerCase();
  if (clean.length < 16) return clean;
  return `${clean.slice(0, 12)}…${clean.slice(-12)}`;
}

export interface AuditFindingCounts {
  pass: number;
  info: number;
  warn: number;
  critical: number;
}

export function summarizeAuditFindings(findings: AuditFinding[]): AuditFindingCounts {
  const counts: AuditFindingCounts = { pass: 0, info: 0, warn: 0, critical: 0 };
  for (const item of findings) {
    if (item.severity === "pass") counts.pass += 1;
    else if (item.severity === "info") counts.info += 1;
    else if (item.severity === "warn") counts.warn += 1;
    else if (item.severity === "critical") counts.critical += 1;
  }
  return counts;
}

export function indexSelfHostedByTag(
  records: SelfHostedNodeRecord[],
): Map<string, SelfHostedNodeRecord> {
  const map = new Map<string, SelfHostedNodeRecord>();
  for (const rec of records) {
    if (rec.last_node_tag) {
      map.set(rec.last_node_tag, rec);
    }
  }
  return map;
}
