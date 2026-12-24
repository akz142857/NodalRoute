import test from "node:test";
import assert from "node:assert/strict";
import {
  PATROL_INTERVAL_OPTIONS_MINS,
  PROJECT_LOCKED_SINGBOX_VERSION,
  acceptPatrolAlertEventId,
  formatByteRate,
  formatDurationCompact,
  formatNextCheckCountdown,
  formatOptionalBytes,
  formatPatrolAlertToastDetail,
  formatPercent,
  formatShortFingerprint,
  groupFleetNodesByServer,
  indexSelfHostedByTag,
  needsFleetAttention,
  normalizeServerHost,
  planMonitorFinish,
  planMonitorTrigger,
  probeOutcomeReasonKey,
  shouldKeepMonitoring,
  summarizeAuditFindings,
  summarizeDiagnosisVerdicts,
  summarizeFleetOverview,
  validateSshForm,
  worstPatrolHealth,
} from "../src/selfHosted.ts";
import { readFileSync } from "node:fs";
import { english } from "../src/en.ts";
import { coreEnglish, translateCore } from "../src/enCore.ts";

test("validateSshForm accepts valid targets and blocks injection or loopback hosts", () => {
  const ok = validateSshForm(" admin_01 ", " [2001:db8::10] ", "2222");
  assert.equal(ok.ok, true);
  assert.deepEqual(ok.normalized, { user: "admin_01", host: "2001:db8::10", port: 2222 });

  assert.equal(validateSshForm("-oProxyCommand=id", "198.51.100.1", 22).errorKey, "ssh_user_invalid");
  assert.equal(validateSshForm("root;id", "198.51.100.1", 22).errorKey, "ssh_user_invalid");
  assert.equal(validateSshForm("root", "-oProxyJump=evil", 22).errorKey, "ssh_host_invalid");
  assert.equal(validateSshForm("root", "127.0.0.1", 22).errorKey, "ssh_host_invalid");
  assert.equal(validateSshForm("root", "localhost", 22).errorKey, "ssh_host_invalid");
  assert.equal(validateSshForm("root", "198.51.100.1", 0).errorKey, "ssh_port_invalid");
  assert.equal(validateSshForm("root", "198.51.100.1", 70000).errorKey, "ssh_port_invalid");
});

test("helpers normalize hosts, shorten fingerprints, index bindings and count severities", () => {
  assert.equal(normalizeServerHost(" Node.Example.COM. "), "node.example.com");
  const fp = "a".repeat(64);
  assert.equal(formatShortFingerprint(fp), `${"a".repeat(12)}…${"a".repeat(12)}`);

  const counts = summarizeAuditFindings([
    { id: "1", category: "deployment", severity: "pass", title: "", detail: "", remediation: null },
    { id: "2", category: "isolation", severity: "warn", title: "", detail: "", remediation: null },
    { id: "3", category: "listeners", severity: "critical", title: "", detail: "", remediation: null },
    { id: "4", category: "tls", severity: "info", title: "", detail: "", remediation: null },
  ]);
  assert.deepEqual(counts, { pass: 1, info: 1, warn: 1, critical: 1 });

  const idx = indexSelfHostedByTag([
    {
      id: "sh-1",
      profile_id: "p1",
      last_node_tag: "Self-HY2",
      endpoint: { protocol: "hysteria2", server: "198.51.100.20", server_port: 443, sni: null },
      ssh: { user: "root", host: "198.51.100.20", port: 22 },
      trusted_cert_pin: null,
      last_backup_id: null,
      marked_at: "2026-12-18T00:00:00Z",
      updated_at: "2026-12-18T00:00:00Z",
    },
  ]);
  assert.equal(idx.get("Self-HY2")?.id, "sh-1");
});

test("P1 monitor formatting helpers handle unknown, boundary, and valid values", () => {
  assert.equal(formatOptionalBytes(null), "—");
  assert.equal(formatOptionalBytes(-1), "—");
  assert.equal(formatOptionalBytes(Number.NaN), "—");
  assert.equal(formatOptionalBytes(512), "512 B");
  assert.equal(formatOptionalBytes(2048), "2.0 KB");
  assert.equal(formatOptionalBytes(5 * 1024 * 1024), "5.0 MB");

  assert.equal(formatByteRate(null), "—");
  assert.equal(formatByteRate(-10), "—");
  assert.equal(formatByteRate(500), "500 B/s");
  assert.equal(formatByteRate(2560), "2.5 KB/s");
  assert.equal(formatByteRate(2 * 1024 * 1024), "2.0 MB/s");

  assert.equal(formatPercent(null), "—");
  assert.equal(formatPercent(-5), "—");
  assert.equal(formatPercent(12.34), "12.3%");

  assert.equal(formatDurationCompact(null), "—");
  assert.equal(formatDurationCompact(45), "45s");
  assert.equal(formatDurationCompact(125), "2m 5s");
  assert.equal(formatDurationCompact(3720), "1h 2m");
  assert.equal(formatDurationCompact(90000), "1d 1h");
});

test("P1 monitor lifecycle guard stops on collapse, hide, leave, switch, or unbind", () => {
  const base = {
    active: true,
    tabIsMonitor: true,
    sectionExpanded: true,
    pageVisible: true,
    documentVisible: true,
    hasSsh: true,
    protocolSupported: true,
  };
  assert.equal(shouldKeepMonitoring(base), true);
  assert.equal(shouldKeepMonitoring({ ...base, active: false }), false);
  assert.equal(shouldKeepMonitoring({ ...base, tabIsMonitor: false }), false);
  assert.equal(shouldKeepMonitoring({ ...base, sectionExpanded: false }), false);
  assert.equal(shouldKeepMonitoring({ ...base, pageVisible: false }), false);
  assert.equal(shouldKeepMonitoring({ ...base, documentVisible: false }), false);
  assert.equal(shouldKeepMonitoring({ ...base, hasSsh: false }), false);
  assert.equal(shouldKeepMonitoring({ ...base, protocolSupported: false }), false);

  const counts = summarizeDiagnosisVerdicts([
    { verdict: "healthy" },
    { verdict: "official_incident" },
    { verdict: "server_egress" },
    { verdict: "node_link" },
    { verdict: "local_issue" },
    { verdict: "uncertain" },
  ]);
  assert.deepEqual(counts, {
    healthy: 1,
    official_incident: 1,
    server_egress: 1,
    node_link: 1,
    local_issue: 1,
    uncertain: 1,
  });
});

test("P1 monitor poll planner resumes after Stop-while-in-flight then immediate Start and blocks hidden/collapsed timers", () => {
  // 1) Initial Start when idle -> starts seq 1.
  const t1 = planMonitorTrigger({
    canRun: true,
    inFlight: false,
    currentSeq: 0,
    resetBaseline: true,
    continueLoop: true,
    existingPending: null,
  });
  assert.deepEqual(t1, { kind: "start", seq: 1, resetBaseline: true, continueLoop: true });

  // 2) User clicks Stop (seq -> 2) then immediately clicks Start while request #1 is still in flight:
  //    MUST queue instead of silently returning so polling does not stall.
  const t2 = planMonitorTrigger({
    canRun: true,
    inFlight: true,
    currentSeq: 2,
    resetBaseline: true,
    continueLoop: true,
    existingPending: null,
  });
  assert.deepEqual(t2, {
    kind: "queued",
    pending: { resetBaseline: true, continueLoop: true },
  });

  // 3) Request #1 finishes late (mySeq=1 !== currentSeq=2), with queued Start pending and panel visible:
  //    MUST immediately trigger queued run (not idle!).
  const f1 = planMonitorFinish({
    mySeq: 1,
    currentSeq: 2,
    sameTarget: true,
    canKeepPolling: true,
    canRunOnce: true,
    continueLoop: true,
    pending: t2.pending,
  });
  assert.deepEqual(f1, {
    kind: "run_pending",
    pending: { resetBaseline: true, continueLoop: true },
  });

  // 4) Collapsed / left page / hidden window -> MUST block new triggers and NEVER schedule next timer!
  const blocked = planMonitorTrigger({
    canRun: false,
    inFlight: false,
    currentSeq: 3,
    resetBaseline: false,
    continueLoop: true,
    existingPending: null,
  });
  assert.deepEqual(blocked, { kind: "blocked" });

  const fHidden = planMonitorFinish({
    mySeq: 3,
    currentSeq: 3,
    sameTarget: true,
    canKeepPolling: false,
    canRunOnce: false,
    continueLoop: true,
    pending: null,
  });
  assert.deepEqual(fHidden, { kind: "idle" });

  // 5) Pending queued restart also cancelled when collapsed/left before previous request finishes.
  const fPendingHidden = planMonitorFinish({
    mySeq: 1,
    currentSeq: 2,
    sameTarget: true,
    canKeepPolling: false,
    canRunOnce: false,
    continueLoop: true,
    pending: { resetBaseline: true, continueLoop: true },
  });
  assert.deepEqual(fPendingHidden, { kind: "idle" });

  // 6) Target switched mid-flight -> NEVER schedule next timer for old target.
  const fTargetChanged = planMonitorFinish({
    mySeq: 3,
    currentSeq: 3,
    sameTarget: false,
    canKeepPolling: true,
    canRunOnce: true,
    continueLoop: true,
    pending: null,
  });
  assert.deepEqual(fTargetChanged, { kind: "idle" });

  // 7) Normal visible completion with matching seq & target -> schedule next periodic tick.
  const fNext = planMonitorFinish({
    mySeq: 3,
    currentSeq: 3,
    sameTarget: true,
    canKeepPolling: true,
    canRunOnce: true,
    continueLoop: true,
    pending: null,
  });
  assert.deepEqual(fNext, { kind: "schedule_next" });
});

test("P2 fleet grouping strictly distinguishes SSH endpoints, profiles, and nodes", () => {
  assert.equal(PROJECT_LOCKED_SINGBOX_VERSION, "1.14.9");
  assert.deepEqual(PATROL_INTERVAL_OPTIONS_MINS, [15, 30, 60, 180, 360, 720, 1440]);

  const makeItem = (overrides) => ({
    binding: {
      id: overrides.id,
      profile_id: overrides.profile_id,
      last_node_tag: overrides.tag,
      endpoint: overrides.endpoint,
      ssh: overrides.ssh,
      trusted_cert_pin: null,
      last_backup_id: null,
      marked_at: "2026-12-18T00:00:00Z",
      updated_at: "2026-12-18T00:00:00Z",
    },
    profile_name: overrides.profile_name,
    profile_exists: true,
    is_active_profile: overrides.is_active_profile,
    current_node_tag: overrides.tag,
    endpoint_present_in_profile: true,
    protocol_supported_for_audit: true,
    patrol_policy: {
      enabled: Boolean(overrides.patrol_enabled),
      interval_mins: 60,
      disabled_reason: null,
      bound_node_tag: overrides.tag,
      bound_endpoint: overrides.endpoint,
      bound_ssh: overrides.ssh,
      updated_at: null,
      revision: 1,
    },
    patrol_state: {
      in_progress: Boolean(overrides.in_progress),
      health: overrides.health ?? "never_checked",
      last_checked_at: null,
      next_check_at: null,
      sing_box_version: overrides.version ?? null,
      binary_path: null,
      unit_active_state: null,
      inbound_port_listening: null,
      cert_days_until_expiry: null,
      cert_fingerprint_drifted: false,
      critical_count: 0,
      warn_count: 0,
      active_anomalies: overrides.anomalies ?? [],
      last_error: null,
      last_trigger: null,
      alert_state: {
        in_alert_state: false,
        active_signature: null,
        active_keys: [],
        active_max_severity: null,
        last_notified_signature: null,
        last_notified_at: null,
      },
      history: [],
    },
    installed_version: overrides.version ?? null,
    version_comparison: overrides.version_comparison ?? "unknown",
  });

  const items = [
    // Two nodes on SAME SSH endpoint across two different profiles
    makeItem({
      id: "sh-1",
      profile_id: "p1",
      profile_name: "Work",
      is_active_profile: true,
      tag: "SG-HY2",
      endpoint: { protocol: "hysteria2", server: "198.51.100.10", server_port: 24443, sni: null },
      ssh: { user: "root", host: "198.51.100.10", port: 22 },
      health: "healthy",
      version: "1.14.9",
      version_comparison: "matches_baseline",
      patrol_enabled: true,
    }),
    makeItem({
      id: "sh-2",
      profile_id: "p2",
      profile_name: "Personal",
      is_active_profile: false,
      tag: "SG-SS",
      endpoint: { protocol: "shadowsocks", server: "198.51.100.10", server_port: 8080, sni: null },
      ssh: { user: "root", host: "198.51.100.10", port: 22 },
      health: "warning",
      version: "1.14.9",
      version_comparison: "matches_baseline",
    }),
    // Same host IP but DIFFERENT SSH port -> MUST be a separate server group!
    makeItem({
      id: "sh-3",
      profile_id: "p1",
      profile_name: "Work",
      is_active_profile: true,
      tag: "SG-AltPort",
      endpoint: { protocol: "hysteria2", server: "198.51.100.10", server_port: 443, sni: null },
      ssh: { user: "root", host: "198.51.100.10", port: 2222 },
      health: "offline",
      version: "1.13.14",
      version_comparison: "behind_baseline",
      anomalies: [{ key: "ssh_unreachable", kind: "ssh_unreachable", severity: "critical", title: "", detail: "" }],
    }),
    // Unbound SSH node with same proxy IP -> MUST NOT merge with SSH-bound groups!
    makeItem({
      id: "sh-4",
      profile_id: "p1",
      profile_name: "Work",
      is_active_profile: true,
      tag: "SG-NoSSH",
      endpoint: { protocol: "shadowsocks", server: "198.51.100.10", server_port: 9000, sni: null },
      ssh: null,
      health: "never_checked",
    }),
  ];

  const groups = groupFleetNodesByServer(items);
  assert.equal(groups.length, 3);
  // Offline SSH server sorts first, then healthy/warning SSH server, then unbound group last
  assert.equal(groups[0].sshLabel, "root@198.51.100.10:2222");
  assert.equal(groups[0].worstHealth, "offline");
  assert.equal(groups[1].sshLabel, "root@198.51.100.10:22");
  assert.equal(groups[1].items.length, 2);
  assert.equal(groups[1].profileNames.length, 2);
  assert.equal(groups[1].worstHealth, "warning");
  assert.equal(groups[2].hasSsh, false);
  assert.equal(groups[2].items.length, 1);

  const summary = summarizeFleetOverview(items);
  assert.equal(summary.totalNodes, 4);
  assert.equal(summary.serverCount, 2);
  assert.equal(summary.sshBoundCount, 3);
  assert.equal(summary.patrolEnabledCount, 1);
  assert.equal(summary.criticalOrOfflineCount, 1);
  assert.equal(summary.warningCount, 1);
  assert.equal(summary.behindBaselineCount, 1);
  assert.equal(summary.attention, true);
});

test("P2 countdown formatter, worst health ranker, and client alert dedup handle boundaries", () => {
  assert.equal(worstPatrolHealth(["healthy", "never_checked"]), "healthy");
  assert.equal(worstPatrolHealth(["healthy", "warning", "critical"]), "critical");
  assert.equal(worstPatrolHealth(["critical", "offline"]), "offline");

  const now = Date.parse("2026-12-18T10:00:00Z");
  assert.deepEqual(formatNextCheckCountdown(null, now), { kind: "none", text: "—" });
  assert.deepEqual(formatNextCheckCountdown("2026-12-18T09:59:00Z", now), { kind: "due", text: "0s" });
  assert.deepEqual(formatNextCheckCountdown("2026-12-18T10:00:30Z", now), { kind: "future", text: "<1m" });
  assert.deepEqual(formatNextCheckCountdown("2026-12-18T10:15:00Z", now), { kind: "future", text: "15m" });
  assert.deepEqual(formatNextCheckCountdown("2026-12-18T12:30:00Z", now), { kind: "future", text: "2h 30m" });

  const seen = new Set();
  assert.equal(acceptPatrolAlertEventId(seen, "evt-1", 2), true);
  assert.equal(acceptPatrolAlertEventId(seen, "evt-1", 2), false);
  assert.equal(acceptPatrolAlertEventId(seen, "evt-2", 2), true);
  assert.equal(acceptPatrolAlertEventId(seen, "evt-3", 2), true);
  assert.equal(seen.size, 2);
  assert.equal(seen.has("evt-1"), false);
});

test("P1 probeOutcomeReasonKey distinguishes 401, plain 403, 400, 404, 405, 429, WAF, and geo-block with valid en.ts keys", () => {
  const outcomes = [
    "ok",
    "auth_required",
    "bad_request",
    "not_found",
    "method_not_allowed",
    "rate_limited",
    "waf_challenge",
    "geo_blocked",
    "access_restricted",
    "server_error_5xx",
    "dns_error",
    "tls_error",
    "connect_error",
    "timeout",
    "untested",
  ];
  const labels = new Set();
  for (const outcome of outcomes) {
    const key = probeOutcomeReasonKey(outcome);
    assert.ok(Object.hasOwn(english, key), `en.ts missing translation key for ${outcome}: ${key}`);
    labels.add(key);
  }
  assert.equal(labels.size, outcomes.length, "every probe outcome must have a distinct reason label");
  assert.notEqual(probeOutcomeReasonKey("bad_request"), probeOutcomeReasonKey("auth_required"));
  assert.notEqual(probeOutcomeReasonKey("not_found"), probeOutcomeReasonKey("auth_required"));
  assert.notEqual(probeOutcomeReasonKey("method_not_allowed"), probeOutcomeReasonKey("auth_required"));
  assert.notEqual(probeOutcomeReasonKey("access_restricted"), probeOutcomeReasonKey("auth_required"));
  assert.notEqual(probeOutcomeReasonKey("access_restricted"), probeOutcomeReasonKey("waf_challenge"));
  assert.notEqual(probeOutcomeReasonKey("access_restricted"), probeOutcomeReasonKey("geo_blocked"));
});

test("P2 patrol alert toast formatting omits raw SSH address and fleet counts security_warning anomalies", () => {
  const toastDetail = formatPatrolAlertToastDetail({
    detail: "sing-box.service 尚可补充 8 项 systemd 隔离指令",
    profile_name: "Work",
  });
  assert.equal(toastDetail, "sing-box.service 尚可补充 8 项 systemd 隔离指令\nWork");

  const warnItem = {
    binding: {
      id: "sh-w1",
      profile_id: "p1",
      last_node_tag: "Self-HY2",
      endpoint: { protocol: "hysteria2", server: "198.51.100.20", server_port: 24443, sni: null },
      ssh: { user: "admin", host: "198.51.100.20", port: 2222 },
      trusted_cert_pin: null,
      last_backup_id: null,
      marked_at: "2026-12-18T00:00:00Z",
      updated_at: "2026-12-18T00:00:00Z",
    },
    profile_name: "Work",
    profile_exists: true,
    is_active_profile: true,
    current_node_tag: "Self-HY2",
    endpoint_present_in_profile: true,
    protocol_supported_for_audit: true,
    patrol_policy: {
      enabled: false,
      interval_mins: 60,
      disabled_reason: null,
      bound_node_tag: "Self-HY2",
      bound_endpoint: null,
      bound_ssh: null,
      updated_at: null,
      revision: 1,
    },
    patrol_state: {
      in_progress: false,
      health: "warning",
      last_checked_at: "2026-12-18T10:00:00Z",
      next_check_at: null,
      sing_box_version: "sing-box version 1.13.14",
      binary_path: "/usr/bin/sing-box",
      unit_active_state: "active",
      inbound_port_listening: true,
      cert_days_until_expiry: 180,
      cert_fingerprint_drifted: false,
      critical_count: 0,
      warn_count: 1,
      active_anomalies: [
        {
          key: "security_warning:isolation_partial",
          kind: "security_warning",
          severity: "warn",
          title: "sing-box.service 尚可补充 8 项 systemd 隔离指令",
          detail: "运行用户=sing-box · 待补充：ProtectKernelTunables=yes",
        },
      ],
      last_error: null,
      last_trigger: "manual",
      alert_state: {
        in_alert_state: true,
        active_signature: "security_warning:isolation_partial",
        active_keys: ["security_warning:isolation_partial"],
        active_max_severity: "warn",
        last_notified_signature: "security_warning:isolation_partial",
        last_notified_at: "2026-12-18T10:00:00Z",
      },
      history: [],
    },
    installed_version: "1.13.14",
    version_comparison: "behind_baseline",
  };
  const groups = groupFleetNodesByServer([warnItem]);
  assert.equal(groups.length, 1);
  assert.equal(groups[0].worstHealth, "warning");
  assert.equal(groups[0].anomalyCount, 1);
});

test("S3 & S8 frontend SSH canonical validation and fleet attention count parity", () => {
  for (const badHost of [
    "::ffff:127.0.0.1",
    "::ffff:169.254.169.254",
    "127.0.0.2",
    "169.254.1.2",
    "0.1.2.3",
    "fe80::1",
    "foo..bar.com",
    "bad_host.example.com",
  ]) {
    assert.equal(
      validateSshForm("admin", badHost, 22).ok,
      false,
      `expected ${badHost} to be rejected`,
    );
  }
  assert.equal(validateSshForm("admin", "2001:db8::1", 22).ok, true);

  const mkNode = (id, overrides = {}) => ({
    binding: {
      id,
      profile_id: "p1",
      last_node_tag: id,
      endpoint: { protocol: "shadowsocks", server: "198.51.100.20", server_port: 8080, sni: null },
      ssh: { user: "admin", host: "198.51.100.20", port: 2222 },
      trusted_cert_pin: null,
      last_backup_id: null,
      marked_at: "2026-12-18T10:00:00Z",
      updated_at: "2026-12-18T10:00:00Z",
    },
    profile_name: "Prod",
    profile_exists: true,
    is_active_profile: true,
    current_node_tag: id,
    endpoint_present_in_profile: true,
    protocol_supported_for_audit: true,
    patrol_policy: {
      enabled: false,
      interval_mins: 60,
      disabled_reason: null,
      bound_node_tag: null,
      bound_endpoint: null,
      bound_ssh: null,
      updated_at: null,
      revision: 0,
    },
    patrol_state: {
      in_progress: false,
      health: "never_checked",
      last_checked_at: null,
      next_check_at: null,
      sing_box_version: null,
      binary_path: null,
      unit_active_state: null,
      inbound_port_listening: null,
      cert_days_until_expiry: null,
      cert_fingerprint_drifted: false,
      critical_count: 0,
      warn_count: 0,
      active_anomalies: [],
      last_error: null,
      last_trigger: null,
      alert_state: {
        in_alert_state: false,
        active_signature: null,
        active_keys: [],
        active_max_severity: null,
        last_notified_signature: null,
        last_notified_at: null,
      },
      history: [],
    },
    installed_version: null,
    version_comparison: "unknown",
    ...overrides,
  });

  const healthy = mkNode("n1", {
    patrol_state: { ...mkNode("n1").patrol_state, health: "healthy" },
  });
  const autoDisabled = mkNode("n2", {
    patrol_policy: { ...mkNode("n2").patrol_policy, disabled_reason: "ssh_rebound" },
  });
  const missingEp = mkNode("n3", {
    endpoint_present_in_profile: false,
  });

  const items = [healthy, autoDisabled, missingEp];
  const summary = summarizeFleetOverview(items);
  assert.equal(summary.serverCount, 1);
  assert.equal(summary.attentionCount, items.filter(needsFleetAttention).length);
  assert.equal(summary.attentionCount, 2);
  assert.equal(summary.criticalOrOfflineCount + summary.warningCount, 0);
});

import { auditIsFresh, rollbackFollowUp, rollbackSeconds, backupTime } from "../src/selfHosted.ts";

test("maintenance requires recent observed state and an exact rollback duration", () => {
  const time = "2026-12-19T11:20:00Z";
  const now = Date.parse(time);
  assert.equal(auditIsFresh(time, now + 300000), true);
  assert.equal(auditIsFresh(time, now + 300001), false);
  assert.equal(auditIsFresh(time, now - 31000), false);
  assert.equal(auditIsFresh(undefined, now), false);
  for (const invalid of ["", "-1", "59", "181", "90.1", "1e2", "90s"])
    assert.equal(rollbackSeconds(invalid), null);
  for (const value of [60,90,180]) assert.equal(rollbackSeconds(String(value)), value);
  assert.equal(backupTime("nr_20261219000102_abc"), "2026-12-19 00:01:02 UTC");
});

test("rollback follow-up releases the wait without confirming a different backup", () => {
  const prior = { latest_backup_id: "prior", latest_backup_restored: true };
  assert.equal(rollbackFollowUp(100, 99, "current", prior), "pending");
  assert.equal(rollbackFollowUp(100, 100, "current", prior), "unverified");
  assert.equal(rollbackFollowUp(100, 101, null, { latest_backup_id: null, latest_backup_restored: true }), "unverified");
  for (const restored of [false, null, undefined, true]) {
    const current = { latest_backup_id: "current", latest_backup_restored: restored };
    assert.equal(rollbackFollowUp(100, 101, "current", current), restored ? "confirmed" : "unverified");
  }
});

test("every self-hosted message the core can compose has an English version", () => {
  const dir = new URL("../../../crates/orchestrator/src/self_hosted/", import.meta.url);
  const source = ["audit", "diagnose", "guardian", "maintenance", "mod", "monitor", "patrol", "ssh", "upgrade_plan"]
    .map((name) => readFileSync(new URL(`${name}.rs`, dir), "utf8").split(/#\[cfg\(test\)\]\s*mod \w+ \{/)[0])
    .join("\n")
    .replace(/^\s*\/\/.*$/gm, "");
  const fragments = ["已保存", "已撤销", "、", "；", " · 同机共 {} 个入站"];
  const messages = [...source.matchAll(/"((?:[^"\\]|\\.)*)"/g)]
    .map((m) => m[1])
    .filter((text) => /[\u4e00-\u9fff]/.test(text) && !fragments.includes(text) && !text.includes("{change}"));
  assert.ok(messages.length > 380);
  for (const change of ["已保存", "已撤销"])
    messages.push(`指纹${change}，但自动重载运行内核失败（{}）；重启内核后将生效。`, `指纹${change}；当前由 TUN 接管流量，请重新开启 TUN 使更改生效。`);
  const missing = messages.filter((message) => {
    const sample = message.replace(/\{[^{}]*\}/g, "value-1");
    const text = translateCore(sample);
    return !text || /[\u4e00-\u9fff]/.test(text) || text.split("value-1").length !== sample.split("value-1").length;
  });
  assert.deepEqual(missing, []);
  assert.ok(Object.values(coreEnglish).every((text) => !/[\u4e00-\u9fff]/.test(text)));
});

test("lists, labels and nested values inside a message are translated too", () => {
  assert.equal(
    translateCore("服务器侧直连 api.example.com（HTTP 401 未经授权（需认证））、www.example.com（可达） 均正常响应（2xx/3xx 或 401 需认证），未见服务器出口阻断。"),
    "The server gets normal responses from api.example.com (HTTP 401 unauthorized (sign-in required)), www.example.com (reachable) (2xx/3xx, or 401 needing sign-in). Its exit does not look blocked.",
  );
  assert.equal(
    translateCore("目标入站端口未监听或未匹配（入站端口 443（hysteria2）当前未监听）；服务器资源负载过高（内存 95.0% · 1m 负载 8.00 · CPU 97.0%）"),
    "The inbound port is not listening or not configured (Inbound port 443 (hysteria2) is not listening); The server is overloaded (Memory 95.0% · 1m load 8.00 · CPU 97.0%)",
  );
  assert.equal(translateCore("hysteria2 :443 (udp) · 同机共 2 个入站"), "hysteria2 :443 (udp) · 2 inbounds on this server");
  assert.equal(translateCore("我的节点（备用）"), null);
});

test("joined maintenance messages translate whole and keep inserted names", () => {
  assert.equal(
    translateCore("变更后复测未通过，已通过 SSH 立即回滚至备份状态并恢复 sing-box.service。已恢复原出口 东京 01。 和维护前的断线保护设置。"),
    "The retest after the change failed. The backup was restored over SSH and sing-box.service is back. The original exit 东京 01。 and the earlier kill switch setting are restored.",
  );
  assert.match(translateCore("备用线路预检失败，未写服务器。防火墙启用后，备用节点不可达。"), /not changed\. The backup node is unreachable/);
  assert.equal(translateCore("请重新体检以核实服务器备份。未知文案"), null);
});
