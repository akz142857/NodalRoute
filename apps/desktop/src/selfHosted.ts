import type {
  AuditFinding,
  DiagnosisVerdict,
  IsolationSummary,
  LlmJointServiceDiagnosis,
  PatrolHealthStatus,
  ProbeEndpointOutcome,
  SelfHostedFleetNodeItem,
  SelfHostedNodeRecord,
  SelfHostedPatrolAlertEvent,
  SshTargetConfig,
} from "./types";

export const PROJECT_LOCKED_SINGBOX_VERSION = "1.14.9";
export const PATROL_INTERVAL_OPTIONS_MINS = [15, 30, 60, 180, 360, 720, 1440] as const;

export interface SshValidationResult {
  ok: boolean;
  errorKey?:
    | "ssh_user_invalid"
    | "ssh_host_invalid"
    | "ssh_port_invalid";
  normalized?: SshTargetConfig;
}

const SSH_USER_RE = /^[A-Za-z0-9._][A-Za-z0-9._-]{0,63}$/;
const SSH_HOST_RE = /^[A-Za-z0-9.:-]{1,253}$/;
const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

function isDisallowedIpv4(ip: string): boolean {
  const m = IPV4_RE.exec(ip);
  if (!m) return false;
  const octets = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (octets.some((n) => n > 255)) return true;
  const [a, b] = octets;
  return (
    a === 0 ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a >= 224 && a <= 239) ||
    (a === 255 && b === 255 && octets[2] === 255 && octets[3] === 255)
  );
}

function isDisallowedHost(host: string): boolean {
  if (
    !host ||
    host.startsWith("-") ||
    host.includes("..") ||
    !SSH_HOST_RE.test(host) ||
    host === "localhost" ||
    host.endsWith(".localhost")
  ) {
    return true;
  }
  if (IPV4_RE.test(host)) {
    return isDisallowedIpv4(host);
  }
  if (host.includes(":")) {
    // Reject loopback, unspecified, link-local, multicast, and IPv4-mapped loopback/link-local/0.0.0.0/8.
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(host);
    if (mapped) return isDisallowedIpv4(mapped[1]);
    return (
      host === "::1" ||
      host === "::" ||
      host.startsWith("fe80:") ||
      host.startsWith("fe8") ||
      host.startsWith("fe9") ||
      host.startsWith("fea") ||
      host.startsWith("feb") ||
      host.startsWith("ff")
    );
  }
  const labels = host.split(".");
  return labels.some(
    (label) =>
      !label ||
      label.length > 63 ||
      label.startsWith("-") ||
      label.endsWith("-"),
  );
}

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
  if (isDisallowedHost(host)) {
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

export function formatOptionalBytes(bytes: number | null | undefined): string {
  if (bytes == null || !Number.isFinite(bytes) || bytes < 0) return "—";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatByteRate(bps: number | null | undefined): string {
  if (bps == null || !Number.isFinite(bps) || bps < 0) return "—";
  if (bps < 1024) return `${Math.round(bps)} B/s`;
  if (bps < 1024 * 1024) return `${(bps / 1024).toFixed(1)} KB/s`;
  if (bps < 1024 * 1024 * 1024) return `${(bps / (1024 * 1024)).toFixed(1)} MB/s`;
  return `${(bps / (1024 * 1024 * 1024)).toFixed(2)} GB/s`;
}

export function formatPercent(pct: number | null | undefined): string {
  if (pct == null || !Number.isFinite(pct) || pct < 0) return "—";
  return `${pct.toFixed(1)}%`;
}

export function formatDurationCompact(secs: number | null | undefined): string {
  if (secs == null || !Number.isFinite(secs) || secs < 0) return "—";
  const whole = Math.floor(secs);
  const days = Math.floor(whole / 86400);
  const hours = Math.floor((whole % 86400) / 3600);
  const mins = Math.floor((whole % 3600) / 60);
  const remSecs = whole % 60;
  if (days > 0) return `${days}d ${hours}h`;
  if (hours > 0) return `${hours}h ${mins}m`;
  if (mins > 0) return `${mins}m ${remSecs}s`;
  return `${remSecs}s`;
}

export interface MonitorLifecycleState {
  active: boolean;
  tabIsMonitor: boolean;
  sectionExpanded: boolean;
  pageVisible: boolean;
  documentVisible: boolean;
  hasSsh: boolean;
  protocolSupported: boolean;
}

export function shouldKeepMonitoring(ctx: MonitorLifecycleState): boolean {
  return (
    ctx.active &&
    ctx.tabIsMonitor &&
    ctx.sectionExpanded &&
    ctx.pageVisible &&
    ctx.documentVisible &&
    ctx.hasSsh &&
    ctx.protocolSupported
  );
}

export interface PendingMonitorRequest {
  resetBaseline: boolean;
  continueLoop: boolean;
}

export type MonitorRequestAction =
  | { kind: "blocked" }
  | { kind: "queued"; pending: PendingMonitorRequest }
  | { kind: "start"; seq: number; resetBaseline: boolean; continueLoop: boolean };

export type MonitorFinishAction =
  | { kind: "run_pending"; pending: PendingMonitorRequest }
  | { kind: "schedule_next" }
  | { kind: "idle" };

/**
 * Pure single-flight trigger planner for read-only monitor polling.
 * When Stop is clicked while a previous SSH request is still in flight and Start is clicked
 * immediately afterwards, the new run is queued instead of silently dropped, so polling resumes
 * as soon as the superseded request finishes without ever overlapping SSH calls.
 */
export function planMonitorTrigger(params: {
  canRun: boolean;
  inFlight: boolean;
  currentSeq: number;
  resetBaseline: boolean;
  continueLoop: boolean;
  existingPending: PendingMonitorRequest | null;
}): MonitorRequestAction {
  if (!params.canRun) {
    return { kind: "blocked" };
  }
  if (params.inFlight) {
    return {
      kind: "queued",
      pending: {
        resetBaseline:
          Boolean(params.existingPending?.resetBaseline) || params.resetBaseline,
        continueLoop:
          Boolean(params.existingPending?.continueLoop) || params.continueLoop,
      },
    };
  }
  return {
    kind: "start",
    seq: params.currentSeq + 1,
    resetBaseline: params.resetBaseline,
    continueLoop: params.continueLoop,
  };
}

/**
 * Pure post-request planner ensuring collapsed/hidden/left panels NEVER schedule a timer tick,
 * while a queued restart runs immediately after an older superseded request finishes.
 */
export function planMonitorFinish(params: {
  mySeq: number;
  currentSeq: number;
  sameTarget: boolean;
  canKeepPolling: boolean;
  canRunOnce: boolean;
  continueLoop: boolean;
  pending: PendingMonitorRequest | null;
}): MonitorFinishAction {
  if (params.pending) {
    const allowed = params.pending.continueLoop
      ? params.canKeepPolling
      : params.canRunOnce;
    if (allowed) {
      return { kind: "run_pending", pending: params.pending };
    }
    return { kind: "idle" };
  }
  if (
    params.sameTarget &&
    params.currentSeq === params.mySeq &&
    params.continueLoop &&
    params.canKeepPolling
  ) {
    return { kind: "schedule_next" };
  }
  return { kind: "idle" };
}

export type ProbeOutcomeLabelKey =
  | "可达"
  | "未经授权（需认证，非宕机）"
  | "请求错误（非宕机，未证实可用）"
  | "路径不存在（非宕机，未证实可用）"
  | "方法不允许（非宕机，未证实可用）"
  | "限流 429（非宕机）"
  | "WAF 挑战（非宕机）"
  | "地区限制"
  | "禁止访问（凭据/权限或策略不确定，非宕机）"
  | "上游 5xx"
  | "DNS 异常"
  | "TLS 异常"
  | "连接失败"
  | "超时"
  | "未测试";

/**
 * Maps every semantic `ProbeEndpointOutcome` to an exact i18n catalog key,
 * keeping 401, plain 403, 400, 404, 405, 429, WAF challenge, and geo-block distinct.
 */
export function probeOutcomeReasonKey(
  outcome: ProbeEndpointOutcome,
): ProbeOutcomeLabelKey {
  switch (outcome) {
    case "ok":
      return "可达";
    case "auth_required":
      return "未经授权（需认证，非宕机）";
    case "bad_request":
      return "请求错误（非宕机，未证实可用）";
    case "not_found":
      return "路径不存在（非宕机，未证实可用）";
    case "method_not_allowed":
      return "方法不允许（非宕机，未证实可用）";
    case "rate_limited":
      return "限流 429（非宕机）";
    case "waf_challenge":
      return "WAF 挑战（非宕机）";
    case "geo_blocked":
      return "地区限制";
    case "access_restricted":
      return "禁止访问（凭据/权限或策略不确定，非宕机）";
    case "server_error_5xx":
      return "上游 5xx";
    case "dns_error":
      return "DNS 异常";
    case "tls_error":
      return "TLS 异常";
    case "connect_error":
      return "连接失败";
    case "timeout":
      return "超时";
    default:
      return "未测试";
  }
}

export function summarizeDiagnosisVerdicts(
  services: Pick<LlmJointServiceDiagnosis, "verdict">[],
): Record<DiagnosisVerdict, number> {
  const counts: Record<DiagnosisVerdict, number> = {
    healthy: 0,
    official_incident: 0,
    server_egress: 0,
    node_link: 0,
    local_issue: 0,
    uncertain: 0,
  };
  for (const svc of services) {
    counts[svc.verdict] += 1;
  }
  return counts;
}

export interface SelfHostedServerGroup {
  key: string;
  hasSsh: boolean;
  sshLabel: string | null;
  sshHost: string | null;
  sshPort: number | null;
  sshUser: string | null;
  items: SelfHostedFleetNodeItem[];
  profileNames: string[];
  versions: string[];
  worstHealth: PatrolHealthStatus;
  inProgressCount: number;
  patrolEnabledCount: number;
  anomalyCount: number;
}

const HEALTH_SEVERITY_RANK: Record<PatrolHealthStatus, number> = {
  never_checked: 0,
  healthy: 1,
  warning: 2,
  critical: 3,
  offline: 4,
};

export function worstPatrolHealth(statuses: PatrolHealthStatus[]): PatrolHealthStatus {
  let worst: PatrolHealthStatus = "never_checked";
  for (const s of statuses) {
    if (HEALTH_SEVERITY_RANK[s] > HEALTH_SEVERITY_RANK[worst]) {
      worst = s;
    }
  }
  return worst;
}

/**
 * Groups bound self-hosted nodes strictly by canonical SSH endpoint (`user@host:port`)
 * when SSH is bound, or into a separate unbound group (`unbound:<proxy-server>`) when SSH
 * is not configured — never conflating SSH endpoints, profiles, or proxy nodes.
 */
export function groupFleetNodesByServer(
  items: SelfHostedFleetNodeItem[],
): SelfHostedServerGroup[] {
  const map = new Map<string, SelfHostedFleetNodeItem[]>();
  for (const item of items) {
    const ssh = item.binding.ssh;
    const key = ssh
      ? `ssh:${ssh.user}@${normalizeServerHost(ssh.host)}:${ssh.port}`
      : `unbound:${normalizeServerHost(item.binding.endpoint.server)}`;
    const bucket = map.get(key);
    if (bucket) bucket.push(item);
    else map.set(key, [item]);
  }

  const groups: SelfHostedServerGroup[] = [];
  for (const [key, list] of map.entries()) {
    const sorted = [...list].sort((a, b) => {
      if (a.is_active_profile !== b.is_active_profile) {
        return a.is_active_profile ? -1 : 1;
      }
      const pCmp = a.profile_name.localeCompare(b.profile_name, undefined, {
        numeric: true,
        sensitivity: "base",
      });
      if (pCmp !== 0) return pCmp;
      const aTag = a.current_node_tag ?? a.binding.last_node_tag;
      const bTag = b.current_node_tag ?? b.binding.last_node_tag;
      return aTag.localeCompare(bTag, undefined, { numeric: true, sensitivity: "base" });
    });
    const ssh = sorted[0]?.binding.ssh ?? null;
    const profileNames = Array.from(new Set(sorted.map((i) => i.profile_name)));
    const versions = Array.from(
      new Set(
        sorted
          .map((i) => i.installed_version)
          .filter((v): v is string => Boolean(v)),
      ),
    );
    groups.push({
      key,
      hasSsh: ssh !== null,
      sshLabel: ssh ? `${ssh.user}@${ssh.host}:${ssh.port}` : null,
      sshHost: ssh?.host ?? null,
      sshPort: ssh?.port ?? null,
      sshUser: ssh?.user ?? null,
      items: sorted,
      profileNames,
      versions,
      worstHealth: worstPatrolHealth(sorted.map((i) => i.patrol_state.health)),
      inProgressCount: sorted.filter((i) => i.patrol_state.in_progress).length,
      patrolEnabledCount: sorted.filter((i) => i.patrol_policy.enabled).length,
      anomalyCount: sorted.filter((i) => i.patrol_state.active_anomalies.length > 0).length,
    });
  }

  return groups.sort((a, b) => {
    if (a.hasSsh !== b.hasSsh) return a.hasSsh ? -1 : 1;
    const rankDiff =
      HEALTH_SEVERITY_RANK[b.worstHealth] - HEALTH_SEVERITY_RANK[a.worstHealth];
    if (rankDiff !== 0) return rankDiff;
    return (a.sshLabel ?? a.key).localeCompare(b.sshLabel ?? b.key, undefined, {
      numeric: true,
      sensitivity: "base",
    });
  });
}

export interface FleetOverviewSummary {
  totalNodes: number;
  serverCount: number;
  sshBoundCount: number;
  patrolEnabledCount: number;
  inProgressCount: number;
  criticalOrOfflineCount: number;
  warningCount: number;
  attentionCount: number;
  behindBaselineCount: number;
  attention: boolean;
}

/**
 * Single source of truth for whether a fleet node appears in the "Attention / Warnings"
 * filter tab and its badge counter — prevents badge/list count divergence.
 */
export function needsFleetAttention(item: SelfHostedFleetNodeItem): boolean {
  return (
    item.patrol_state.active_anomalies.length > 0 ||
    item.patrol_state.health === "critical" ||
    item.patrol_state.health === "offline" ||
    item.patrol_state.health === "warning" ||
    Boolean(item.patrol_policy.disabled_reason) ||
    !item.endpoint_present_in_profile
  );
}

export function summarizeFleetOverview(
  items: SelfHostedFleetNodeItem[],
): FleetOverviewSummary {
  const sshServers = new Set<string>();
  let sshBoundCount = 0;
  let patrolEnabledCount = 0;
  let inProgressCount = 0;
  let criticalOrOfflineCount = 0;
  let warningCount = 0;
  let attentionCount = 0;
  let behindBaselineCount = 0;

  for (const item of items) {
    const ssh = item.binding.ssh;
    if (ssh) {
      sshBoundCount += 1;
      sshServers.add(`${ssh.user}@${normalizeServerHost(ssh.host)}:${ssh.port}`);
    }
    if (item.patrol_policy.enabled) patrolEnabledCount += 1;
    if (item.patrol_state.in_progress) inProgressCount += 1;
    if (
      item.patrol_state.health === "critical" ||
      item.patrol_state.health === "offline"
    ) {
      criticalOrOfflineCount += 1;
    } else if (item.patrol_state.health === "warning") {
      warningCount += 1;
    }
    if (needsFleetAttention(item)) {
      attentionCount += 1;
    }
    if (item.version_comparison === "behind_baseline") {
      behindBaselineCount += 1;
    }
  }

  return {
    totalNodes: items.length,
    serverCount: sshServers.size,
    sshBoundCount,
    patrolEnabledCount,
    inProgressCount,
    criticalOrOfflineCount,
    warningCount,
    attentionCount,
    behindBaselineCount,
    attention: criticalOrOfflineCount > 0,
  };
}

/**
 * Formats a future ISO timestamp as a compact remaining duration (`<1m`, `12m`, `2h 15m`, etc.)
 * or `"due"` when at/past due. Pure and testable with explicit `nowMs`.
 */
export function formatNextCheckCountdown(
  iso: string | null | undefined,
  nowMs = Date.now(),
): { kind: "none" | "due" | "future"; text: string } {
  if (!iso) return { kind: "none", text: "—" };
  const target = Date.parse(iso);
  if (Number.isNaN(target)) return { kind: "none", text: "—" };
  const diffSecs = Math.floor((target - nowMs) / 1000);
  if (diffSecs <= 0) return { kind: "due", text: "0s" };
  if (diffSecs < 60) return { kind: "future", text: "<1m" };
  const totalMins = Math.ceil(diffSecs / 60);
  if (totalMins < 60) return { kind: "future", text: `${totalMins}m` };
  const hrs = Math.floor(totalMins / 60);
  const remMins = totalMins % 60;
  if (remMins === 0) return { kind: "future", text: `${hrs}h` };
  return { kind: "future", text: `${hrs}h ${remMins}m` };
}

/**
 * Bounded client-side dedup helper preventing duplicate toast delivery if an event
 * is ever re-emitted or re-hydrated during reconnect.
 */
export function acceptPatrolAlertEventId(
  seen: Set<string>,
  eventId: string,
  maxSize = 64,
): boolean {
  if (!eventId || seen.has(eventId)) return false;
  seen.add(eventId);
  while (seen.size > maxSize) {
    const oldest = seen.values().next().value;
    if (oldest !== undefined) seen.delete(oldest);
    else break;
  }
  return true;
}

/**
 * Formats sanitized patrol alert detail for toasts & notifications without exposing raw SSH host/IP labels.
 */
export function formatPatrolAlertToastDetail(
  evt: Pick<SelfHostedPatrolAlertEvent, "detail" | "profile_name">,
): string {
  return [evt.detail, evt.profile_name].filter(Boolean).join("\n");
}

export function auditIsFresh(when: string | undefined, now: number): boolean {
  const age = now - Date.parse(when ?? "");
  return age >= -30_000 && age <= 300_000;
}

export function rollbackFollowUp(
  checkAt: number | null,
  now: number,
  expectedId: string | null | undefined,
  isolation: Pick<IsolationSummary, "latest_backup_id" | "latest_backup_restored">,
) {
  if (expectedId && isolation.latest_backup_id === expectedId && isolation.latest_backup_restored === true)
    return "confirmed";
  return checkAt !== null && now >= checkAt ? "unverified" : "pending";
}

export function rollbackSeconds(input: string): number | null {
  const value = Number(input);
  return /^\d+$/.test(input) && value >= 60 && value <= 180 ? value : null;
}

export function backupTime(id: string): string {
  const m = /^nr_(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)_/.exec(id);
  return m ? `${m[1]}-${m[2]}-${m[3]} ${m[4]}:${m[5]}:${m[6]} UTC` : "";
}
