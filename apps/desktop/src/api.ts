import type { TrafficWindow } from "./telemetryStore";
import type { GuardOptions, GuardPreview, GuardStatus } from "./protection";
import type { ChainChange, ChainOutcome, ChainPreview } from "./chain";
import { statusLabel, coreText, tr } from "./interface";
import { Channel, invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  AiReadinessReport,
  AiServiceDetailReport,
  AppRouteAction,
  AppSettings,
  AppUpdateStatus,
  AutoGuardConfig,
  CloudflareDiagnosticsReport,
  CompilationOutput,
  ConnectionsSnapshot,
  ConnectivityMatrixReport,
  DnsCompareReport,
  DoctorReport,
  EvalHistorySnapshot,
  EvalStateSnapshot,
  ExitSummaryReport,
  ExitPolicy,
  ExitService,
  ExitStatus,
  FirewallStatus,
  IntelApiKeysStatus,
  IpIntelReport,
  KernelUpdateInfo,
  KernelVersionRecord,
  LanRadarReport,
  LinkStep,
  PathTarget,
  TargetPath,
  LeakDiagnosticsReport,
  PrivacyRoutes,
  BrowserReport,
  LocalNetworkSnapshot,
  LogEntry,
  NetworkCommandResult,
  NetworkInitPreset,
  NetworkServiceProxy,
  NetworkToolchainReport,
  OverrideLayer,
  ProfileMeta,
  PortInspection,
  ProxiesSnapshot,
  ProvenanceOrigin,
  RdapLookupReport,
  RoutingMode,
  RuleLabInput,
  RuleLabLiveProbe,
  RuleLabTrace,
  RuleSetStatus,
  RuntimeSnapshot,
  ScoringPolicyDocument,
  ScoringProfileMode,
  ServiceRouteAction,
  ServiceRouteApplyResult,
  ServiceRouteCandidatesPage,
  ServiceRouteId,
  ServiceRoutePreview,
  ServiceRouteRecoveryAction,
  ServiceRouteVerification,
  ServiceRoutesStatus,
  ServiceStatusBoardReport,
  SocketsSnapshot,
  SpeedTestResult,
  StealthAuditReport,
  TailscalePingResult,
  TailscaleStatusReport,
  CertPinApplyResult,
  CertPinRevokeResult,
  CertPinVerification,
  HardeningApplyResult,
  HardeningPreview,
  HardeningRollbackResult,
  RemoteUpgradeAssessment,
  SelfHostedAuditReport,
  SelfHostedFleetNodeItem,
  SelfHostedFleetOverview,
  SelfHostedLlmDiagnosisReport,
  SelfHostedMonitorSample,
  SelfHostedNodeRecord,
  SelfHostedNodeStatus,
  SelfHostedPatrolAlertEvent,
  SelfHostedPatrolAllReport,
  SshTargetConfig,
  TlsInspectReport,
  TracerouteReport,
  TrafficAppDetailSnapshot,
  TrafficAppTarget,
  TrafficRange,
  TrafficStatsSnapshot,
  TunComponentStatus,
} from "./types";

export type TelemetryEvent =
  | { kind: "traffic"; up: number; down: number; window: TrafficWindow }
  | { kind: "memory"; inuse: number };

type LogBatch = { kind: "logs"; api_addr: string; entries: LogEntry[] };

export const api = {
  appUpdateStatus: () => invoke<AppUpdateStatus>("app_update_status"),
  onAppUpdate: (cb: (status: AppUpdateStatus) => void) =>
    listen<AppUpdateStatus>("nodalroute://app-update", event => cb(event.payload), { target: "main" }),
  checkAppUpdate: () => invoke<void>("check_app_update"),
  downloadAppUpdate: () => invoke<void>("download_app_update"),
  cancelAppUpdate: () => invoke<void>("cancel_app_update"),
  installAppUpdate: () => invoke<void>("install_app_update"),
  openAppReleases: () => invoke<void>("open_app_releases"),
  exitProtection: () => invoke<ExitStatus>("exit_protection"),
  setExitProtection: (policy: ExitPolicy, revision: number, reload: boolean) =>
    invoke<ExitStatus>("set_exit_protection", { policy, revision, reload }),
  allowExit: (route: number, service: ExitService) => invoke<ExitStatus>("allow_exit", { route, service }),
  revokeExit: () => invoke<ExitStatus>("revoke_exit"),
  serviceRoutesStatus: (service: ServiceRouteId | null = null) =>
    invoke<ServiceRoutesStatus>("service_routes_status", { service }),
  serviceRouteCandidates: (params: {
    service: ServiceRouteId;
    profileId?: string | null;
    query?: string | null;
    cursor?: number | null;
    limit?: number | null;
  }) =>
    invoke<ServiceRouteCandidatesPage>("service_route_candidates", {
      service: params.service,
      profileId: params.profileId ?? null,
      query: params.query ?? null,
      cursor: params.cursor ?? null,
      limit: params.limit ?? null,
    }),
  previewServiceRoute: (service: ServiceRouteId, action: ServiceRouteAction) =>
    invoke<ServiceRoutePreview>("preview_service_route", { service, action }),
  applyServiceRoute: (token: string, opId: string, confirmReload: boolean) =>
    invoke<ServiceRouteApplyResult>("apply_service_route", { token, opId, confirmReload }),
  verifyServiceRoute: (service: ServiceRouteId) =>
    invoke<ServiceRouteVerification>("verify_service_route", { service }),
  recoverServiceRoute: (action: ServiceRouteRecoveryAction, expectedRevision: number) =>
    invoke<ServiceRoutesStatus>("recover_service_route", { action, expectedRevision }),
  getSnapshot: () => invoke<RuntimeSnapshot>("get_snapshot"),
  onSnapshot: (cb: (s: RuntimeSnapshot) => void): Promise<UnlistenFn> =>
    listen<RuntimeSnapshot>("nodalroute://snapshot", (e) => cb(e.payload)),
  onTelemetry: (cb: (e: TelemetryEvent) => void): Promise<UnlistenFn> =>
    listen<TelemetryEvent>("nodalroute://telemetry", (e) => cb(e.payload)),
  onExitDenied: (cb: (e: { service: ExitService; mode: ExitPolicy["mode"]; at: string }) => void) =>
    listen<{ service: ExitService; mode: ExitPolicy["mode"]; at: string }>("nodalroute://exit-denied", e => cb(e.payload), { target: "main" }),
  onCoreLogs: (cb: (e: LogBatch) => void): Promise<UnlistenFn> =>
    listen<LogBatch>("nodalroute://core-logs", (e) => cb(e.payload), { target: "main" }),
  onEvalState: (cb: (s: EvalStateSnapshot) => void): Promise<UnlistenFn> =>
    listen<EvalStateSnapshot>("nodalroute://eval-state", (e) => cb(e.payload)),

  listProfiles: () => invoke<ProfileMeta[]>("list_profiles"),
  importProfileText: (name: string, rawContent: string) =>
    invoke<ProfileMeta>("import_profile_text", { name, rawContent }),
  previewImport: (input: string, via: boolean, fetch: boolean) =>
    invoke<import("./types").ImportPreview>("preview_import", { input, via, fetch }),
  saveImport: (token: string, name: string, local: boolean, acceptSkip: boolean) =>
    invoke<ProfileMeta>("save_import", { token, name, local, acceptSkip }),
  discardImport: (token: string) => invoke<void>("discard_import", { token }),
  copySubscriptionUrl: (profileId: string) => invoke<void>("copy_subscription_url", { profileId }),
  refreshSubscription: (profileId: string, confirmation: string | null = null) =>
    invoke<number>("refresh_subscription", { profileId, confirmation }),

  listOverrides: () => invoke<OverrideLayer[]>("list_overrides"),
  saveOverride: (layer: OverrideLayer) =>
    invoke<OverrideLayer[]>("save_override", { layer }),
  reorderOverrides: (ids: string[]) => invoke<void>("reorder_overrides", { ids }),
  deleteOverride: (id: string) => invoke<OverrideLayer[]>("delete_override", { id }),
  importOverrideUrl: (
    name: string,
    url: string,
    scope: "global" | "profile",
    profileId: string | null,
    useLocalProxy: boolean,
  ) =>
    invoke<OverrideLayer>("import_override_url", {
      name,
      url,
      scope,
      profileId,
      useLocalProxy,
    }),
  refreshOverride: (id: string, useLocalProxy: boolean) =>
    invoke<OverrideLayer>("refresh_override", { id, useLocalProxy }),
  previewCompile: (profileId: string) =>
    invoke<CompilationOutput>("preview_compile", { profileId }),
  getProfileRaw: (profileId: string) =>
    invoke<{raw: string; version: string}>("get_profile_raw", { profileId }),
  saveProfileRaw: (profileId: string, rawContent: string, expectedVersion: string) =>
    invoke<ProfileMeta>("save_profile_raw", { profileId, rawContent, expectedVersion }),
  updateProfileInfo: (profileId: string, name: string, remoteUrl: string | null, intervalSecs: number | null, via: boolean | null) =>
    invoke<ProfileMeta>("update_profile_info", { profileId, name, remoteUrl, intervalSecs, via }),
  deleteProfile: (profileId: string) =>
    invoke<void>("delete_profile", { profileId }),

  listKernels: () => invoke<KernelVersionRecord[]>("list_kernels"),
  registerKernel: (
    name: string,
    path: string,
    source: "bundled" | "managed_download" | "homebrew" | "system_path" | "custom_binary",
  ) => invoke<KernelVersionRecord>("register_kernel", { name, path, source }),
  switchKernel: (kernelId: string) => invoke<void>("switch_kernel", { kernelId }),
  rollbackKernel: () => invoke<string>("rollback_kernel"),
  deleteKernel: (kernelId: string) => invoke<KernelVersionRecord[]>("delete_kernel", { kernelId }),
  checkKernelUpdate: () => invoke<KernelUpdateInfo>("check_kernel_update"),
  downloadLatestKernel: (useLocalProxy: boolean) =>
    invoke<KernelVersionRecord>("download_latest_kernel", { useLocalProxy }),

  startProfile: (profileId: string) =>
    invoke<RuntimeSnapshot>("start_profile", { profileId }),
  stopKernel: () => invoke<RuntimeSnapshot>("stop_kernel"),
  restartKernel: () => invoke<RuntimeSnapshot>("restart_kernel"),

  enableSystemProxy: (services: string[]) =>
    invoke<RuntimeSnapshot>("enable_system_proxy", { services }),
  disableSystemProxy: () =>
    invoke<[RuntimeSnapshot, unknown]>("disable_system_proxy"),
  abandonSystemProxyConflict: () =>
    invoke<RuntimeSnapshot>("abandon_system_proxy_conflict"),
  panicReset: () => invoke<RuntimeSnapshot>("panic_reset"),
  listNetworkServices: () => invoke<NetworkServiceProxy[]>("list_network_services"),

  killSwitchSession: () => invoke<boolean>("kill_switch_session"),
  protectionStatus: () => invoke<GuardStatus>("protection_status"),
  protectionPreview: (options: GuardOptions) => invoke<GuardPreview>("protection_preview", { options }),
  killSwitch: (action: "arm" | "verify" | "release", options?: GuardOptions, stamp?: string) =>
    invoke<void>("kill_switch", { action, options, stamp }),
  tunStatus: () => invoke<TunComponentStatus>("tun_status"),
  enableTun: (allowUnverified = false) => invoke<RuntimeSnapshot>("enable_tun", { allowUnverified }),
  disableTun: () => invoke<RuntimeSnapshot>("disable_tun"),
  reloadTun: () => invoke<RuntimeSnapshot>("reload_tun"),
  uninstallTun: () => invoke<RuntimeSnapshot>("uninstall_tun"),

  getProxies: () => invoke<ProxiesSnapshot>("get_proxies"),
  overviewSelection: () => invoke<LinkStep[] | null>("overview_selection"),
  probeTargetPath: (target: PathTarget) => invoke<TargetPath>("probe_target_path", { target }),
  selectProxy: (controllerId: string, group: string, node: string) =>
    invoke<void>("select_proxy", { controllerId, group, node }),
  testProxyDelay: (name: string) => invoke<number>("test_proxy_delay", { name }),
  testProxiesBatch: (names: string[]) =>
    invoke<Record<string, number | null>>("test_proxies_batch", { names }),

  getConnectionCount: () => invoke<number>("get_connection_count"),
  getConnections: () => invoke<ConnectionsSnapshot>("get_connections"),
  getTrafficStats: (range: TrafficRange = "today") =>
    invoke<TrafficStatsSnapshot>("get_traffic_stats", { range }),
  getTrafficAppDetail: (
    target: TrafficAppTarget,
    range: TrafficRange = "today",
    refresh = false,
    includeConnections = false,
    controllerId: string | null = null,
  ) =>
    invoke<TrafficAppDetailSnapshot>("get_traffic_app_detail", {
      target,
      range,
      refresh,
      includeConnections,
      controllerId,
    }),
  resetTrafficStats: (range: TrafficRange = "today") =>
    invoke<TrafficStatsSnapshot>("reset_traffic_stats", { range }),
  getAppIcons: (apps: string[], size?: number) =>
    invoke<Record<string, string>>("get_app_icons", size === undefined ? { apps } : { apps, size }),
  closeConnection: (id: string) => invoke<void>("close_connection", { id }),
  closeAllConnections: () => invoke<void>("close_all_connections"),
  setRoutingMode: (mode: RoutingMode) =>
    invoke<RuntimeSnapshot>("set_routing_mode", { mode }),
  getRecentLogs: () => invoke<LogEntry[]>("get_recent_logs"),

  inspectRuleSets: (profileId: string) =>
    invoke<RuleSetStatus[]>("inspect_rule_sets", { profileId }),
  simulateRuleLab: (profileId: string, input: RuleLabInput) =>
    invoke<RuleLabTrace>("simulate_rule_lab", { profileId, input }),

  runDoctor: () => invoke<DoctorReport>("run_doctor"),
  applyDoctorRepair: (id: string) => invoke<void>("apply_doctor_repair", { id }),
  checkEmbeddedSupport: () => invoke<{ version: string; accepted: boolean }>("check_embedded_support"),
  exportDiagnostics: () => invoke<unknown>("export_redacted_diagnostics"),
  getSettings: () => invoke<AppSettings>("get_settings"),
  updateSettings: (settings: AppSettings) =>
    invoke<AppSettings>("update_settings", { settings }),
  importClashPartyDir: (dirPath: string) =>
    invoke<[number, number]>("import_clash_party_dir", { dirPath }),
  setWebdavPassword: (password: string) =>
    invoke<void>("set_webdav_password", { password }),
  uploadEncryptedBackup: (passphrase: string) =>
    invoke<void>("upload_encrypted_backup", { passphrase }),
  restoreEncryptedBackup: (passphrase: string) =>
    invoke<[number, number]>("restore_encrypted_backup", { passphrase }),

  probeExitSummary: () => invoke<ExitSummaryReport>("probe_exit_summary"),
  verifyRuleLabLive: (target: string, port: number | null) =>
    invoke<RuleLabLiveProbe>("verify_rule_lab_live", { target, port }),
  probeConnectivityMatrix: () =>
    invoke<ConnectivityMatrixReport>("probe_connectivity_matrix"),
  probeCloudflareDiagnostics: () =>
    invoke<CloudflareDiagnosticsReport>("probe_cloudflare_diagnostics"),
  runCloudflareSpeedtest: (downloadMb: number, uploadMb: number) =>
    invoke<SpeedTestResult>("run_cloudflare_speedtest", { downloadMb, uploadMb }),
  probeAiReadiness: () => invoke<AiReadinessReport>("probe_ai_readiness"),
  getEvalState: () => invoke<EvalStateSnapshot>("get_eval_state"),
  setEvalInterval: (intervalMins: number) =>
    invoke<EvalStateSnapshot>("set_eval_interval", { intervalMins }),
  getScoringPolicy: () => invoke<ScoringPolicyDocument>("get_scoring_policy"),
  updateScoringPolicyJson: (rawJson: string) =>
    invoke<ScoringPolicyDocument>("update_scoring_policy_json", { rawJson }),
  updateScoringPolicyFromUrl: (url: string, useLocalProxy: boolean) =>
    invoke<ScoringPolicyDocument>("update_scoring_policy_from_url", { url, useLocalProxy }),
  resetScoringPolicy: () => invoke<ScoringPolicyDocument>("reset_scoring_policy"),
  setScoringProfileMode: (mode: ScoringProfileMode) =>
    invoke<EvalStateSnapshot>("set_scoring_profile_mode", { mode }),
  setAiGuardConfig: (guard: AutoGuardConfig) =>
    invoke<EvalStateSnapshot>("set_ai_guard_config", { guard }),
  getEvalHistory: () => invoke<EvalHistorySnapshot>("get_eval_history"),
  clearEvalHistory: () => invoke<EvalHistorySnapshot>("clear_eval_history"),
  probeAiServiceDetail: (serviceId: string, force = false) =>
    invoke<AiServiceDetailReport>("probe_ai_service_detail", { serviceId, force }),
  switchAiGroupToBestNode: (expected: string) => invoke<string>("switch_ai_group_to_best_node", { expected }),
  getIntelApiKeysStatus: () => invoke<IntelApiKeysStatus>("get_intel_api_keys_status"),
  setIntelApiKeys: (ipapiIsKey: string | null, abuseipdbKey: string | null) =>
    invoke<IntelApiKeysStatus>("set_intel_api_keys", { ipapiIsKey, abuseipdbKey }),
  chainPreview: (profile: string) => invoke<ChainPreview>("chain_preview", { profile }),
  changeChain: (change: ChainChange) => invoke<ChainOutcome>("change_chain", { change }),
  applyNetworkHardening: (opts: {
    enableDnsOverride?: boolean;
    enableBlockQuic?: boolean;
    enableTcpFastOpen?: boolean;
    disableIpv6?: boolean;
  }) =>
    invoke<RuntimeSnapshot>("apply_network_hardening", {
      enableDnsOverride: opts.enableDnsOverride ?? null,
      enableBlockQuic: opts.enableBlockQuic ?? null,
      enableTcpFastOpen: opts.enableTcpFastOpen ?? null,
      disableIpv6: opts.disableIpv6 ?? null,
    }),
  getLaunchAtLogin: () => invoke<boolean>("get_launch_at_login"),
  onLaunchAtLogin: (cb: (enabled: boolean) => void) =>
    listen<boolean>("nodalroute://launch-at-login", event => cb(event.payload)),
  setLaunchAtLogin: (enabled: boolean) =>
    invoke<boolean>("set_launch_at_login", { enabled }),
  setAdsTelemetryShield: (enabled: boolean) =>
    invoke<RuntimeSnapshot>("set_ads_telemetry_shield", { enabled }),
  applyAiAppsProxyPreset: () => invoke<RuntimeSnapshot>("apply_ai_apps_proxy_preset"),
  openServiceStatus: (id: string) => invoke<void>("open_service_status", { id }),
  probeServiceStatuses: (modelsOnly: boolean) =>
    invoke<ServiceStatusBoardReport>("probe_service_statuses", { modelsOnly }),
  privacyZone: () => invoke<string>("privacy_zone"),
  checkBrowser: (id: string, onLink: (url: string) => void) => {
    const link = new Channel<string>();
    link.onmessage = onLink;
    return invoke<BrowserReport>("check_browser", { id, link });
  },
  cancelBrowserCheck: (id: string) => invoke<void>("cancel_browser_check", { id }),
  privacyRoutes: () => invoke<PrivacyRoutes>("privacy_routes"),
  probeLeaks: () => invoke<LeakDiagnosticsReport>("probe_leaks"),
  offlineIpLookup: (query: string) =>
    invoke<{ country: string | null; asn: number | null; owner: string | null; month: string } | null>("offline_ip_lookup", { query }),
  probeIpIntel: (query: string | null) =>
    invoke<IpIntelReport>("probe_ip_intel", { query }),
  probeRdap: (query: string) => invoke<RdapLookupReport>("probe_rdap", { query }),

  // Local Network, Tailscale, Stealth & Recon Toolbox
  getLocalOverviewBundle: () =>
    invoke<{
      local_net: LocalNetworkSnapshot;
      tailscale: TailscaleStatusReport;
      stealth: StealthAuditReport;
    }>("get_local_overview_bundle"),
  inspectLocalNetwork: (force = false) =>
    invoke<LocalNetworkSnapshot>("inspect_local_network", { force }),
  inspectPortConflict: (request: string) =>
    invoke<PortInspection>("inspect_port_conflict", { request }),
  releasePortConflict: (request: string, ticket: string, force: boolean) =>
    invoke<PortInspection>("release_port_conflict", { request, ticket, force }),
  inspectLocalSockets: (force = false) =>
    invoke<SocketsSnapshot>("inspect_local_sockets", { force }),
  killLocalProcess: (pid: number, name: string) => invoke<void>("kill_local_process", { pid, name }),
  scanLanDevices: () => invoke<LanRadarReport>("scan_lan_devices"),
  inspectTailscale: (force = false) =>
    invoke<TailscaleStatusReport>("inspect_tailscale", { force }),
  tailscalePingPeer: (target: string) =>
    invoke<TailscalePingResult>("tailscale_ping_peer", { target }),
  tailscaleSetExitNode: (exitNode: string | null) =>
    invoke<TailscaleStatusReport>("tailscale_set_exit_node", { exitNode }),
  tailscaleSetConnected: (connect: boolean) =>
    invoke<TailscaleStatusReport>("tailscale_set_connected", { connect }),
  applyTailscaleCoexistence: (magicDnsSuffix: string | null) =>
    invoke<RuntimeSnapshot>("apply_tailscale_coexistence", { magicDnsSuffix }),
  auditLocalStealth: (force = false) =>
    invoke<StealthAuditReport>("audit_local_stealth", { force }),
  setMacosStealthFirewall: (enableFirewall: boolean, enableStealth: boolean) =>
    invoke<FirewallStatus>("set_macos_stealth_firewall", { enableFirewall, enableStealth }),
  applyPublicWifiShield: () => invoke<RuntimeSnapshot>("apply_public_wifi_shield"),
  upsertAppRouteRule: (processName: string, action: AppRouteAction, note?: string | null) =>
    invoke<RuntimeSnapshot>("upsert_app_route_rule", {
      processName,
      action,
      note: note ?? null,
    }),
  deleteAppRouteRule: (ruleId: string) =>
    invoke<RuntimeSnapshot>("delete_app_route_rule", { ruleId }),
  runTraceroute: (target: string) => invoke<TracerouteReport>("run_traceroute", { target }),
  inspectTlsCert: (host: string, port?: number | null) =>
    invoke<TlsInspectReport>("inspect_tls_cert", { host, port: port ?? 443 }),
  compareDnsResolvers: (domain: string) =>
    invoke<DnsCompareReport>("compare_dns_resolvers", { domain }),
  inspectNetworkToolchain: () =>
    invoke<NetworkToolchainReport>("inspect_network_toolchain"),
  flushSystemDnsCache: () =>
    invoke<NetworkCommandResult>("flush_system_dns_cache"),
  applyNetworkInitPreset: (preset: NetworkInitPreset) =>
    invoke<RuntimeSnapshot>("apply_network_init_preset", { preset }),
  // Self-hosted sing-box node audit, cert pinning & reversible hardening (main window only)
  listSelfHostedNodes: (profileId: string) =>
    invoke<SelfHostedNodeRecord[]>("list_self_hosted_nodes", { profileId }),
  getSelfHostedNodeStatus: (profileId: string, nodeTag: string) =>
    invoke<SelfHostedNodeStatus>("get_self_hosted_node_status", { profileId, nodeTag }),
  connectSelfHostedNode: (profileId: string, nodeTag: string, ssh: SshTargetConfig, endpoint: NonNullable<SelfHostedNodeStatus["endpoint"]>) =>
    invoke<SelfHostedNodeStatus>("connect_self_hosted_node", { profileId, nodeTag, ssh, endpoint }),
  markSelfHostedNode: (profileId: string, nodeTag: string, ssh: SshTargetConfig | null) =>
    invoke<SelfHostedNodeStatus>("mark_self_hosted_node", { profileId, nodeTag, ssh }),
  forgetMissingSelfHostedNode: (bindingId: string) =>
    invoke<void>("forget_missing_self_hosted_node", { bindingId }),
  unbindSelfHostedNode: (profileId: string, nodeTag: string) =>
    invoke<void>("unbind_self_hosted_node", { profileId, nodeTag }),
  auditSelfHostedNode: (profileId: string, nodeTag: string) =>
    invoke<SelfHostedAuditReport>("audit_self_hosted_node", { profileId, nodeTag }),
  verifySelfHostedCertPin: (profileId: string, nodeTag: string) =>
    invoke<CertPinVerification>("verify_self_hosted_cert_pin", { profileId, nodeTag }),
  applySelfHostedCertPin: (
    verificationToken: string,
    confirm: boolean,
    reloadIfActive = true,
  ) =>
    invoke<CertPinApplyResult>("apply_self_hosted_cert_pin", {
      verificationToken,
      confirm,
      reloadIfActive,
    }),
  revokeSelfHostedCertPin: (profileId: string, nodeTag: string, reloadIfActive = true) =>
    invoke<CertPinRevokeResult>("revoke_self_hosted_cert_pin", {
      profileId,
      nodeTag,
      reloadIfActive,
    }),
  previewSelfHostedHardening: (
    profileId: string,
    nodeTag: string,
    rollbackWindowSecs?: number | null,
  ) =>
    invoke<HardeningPreview>("preview_self_hosted_hardening", {
      profileId,
      nodeTag,
      rollbackWindowSecs: rollbackWindowSecs ?? null,
    }),
  applySelfHostedHardening: (planId: string, confirm: boolean, onProgress: (step: string) => void) => {
    const progress = new Channel<string>();
    progress.onmessage = onProgress;
    return invoke<HardeningApplyResult>("apply_self_hosted_hardening", { planId, confirm, progress });
  },
  rollbackSelfHostedHardening: (
    profileId: string,
    nodeTag: string,
    backupId: string,
    auditId: string,
  ) =>
    invoke<HardeningRollbackResult>("rollback_self_hosted_hardening", {
      profileId,
      nodeTag,
      backupId,
      auditId,
    }),
  monitorSelfHostedNode: (
    profileId: string,
    nodeTag: string,
    resetBaseline = false,
  ) =>
    invoke<SelfHostedMonitorSample>("monitor_self_hosted_node", {
      profileId,
      nodeTag,
      resetBaseline,
    }),
  diagnoseSelfHostedLlm: (profileId: string, nodeTag: string) =>
    invoke<SelfHostedLlmDiagnosisReport>("diagnose_self_hosted_llm", {
      profileId,
      nodeTag,
    }),
  getSelfHostedFleetOverview: () =>
    invoke<SelfHostedFleetOverview>("get_self_hosted_fleet_overview"),
  setSelfHostedPatrolPolicy: (
    bindingId: string,
    enabled: boolean,
    intervalMins: number,
  ) =>
    invoke<SelfHostedFleetNodeItem>("set_self_hosted_patrol_policy", {
      bindingId,
      enabled,
      intervalMins,
    }),
  patrolSelfHostedNode: (bindingId: string) =>
    invoke<SelfHostedFleetNodeItem>("patrol_self_hosted_node", { bindingId }),
  patrolAllSelfHostedNodes: () =>
    invoke<SelfHostedPatrolAllReport>("patrol_all_self_hosted_nodes"),
  assessSelfHostedUpgrade: (
    profileId: string,
    nodeTag: string,
    refreshAudit = false,
  ) =>
    invoke<RemoteUpgradeAssessment>("assess_self_hosted_upgrade", {
      profileId,
      nodeTag,
      refreshAudit,
    }),
  onSelfHostedPatrolAlert: (cb: (event: SelfHostedPatrolAlertEvent) => void) =>
    listen<SelfHostedPatrolAlertEvent>(
      "nodalroute://self-hosted-patrol-alert",
      (e) => cb(e.payload),
      { target: "main" },
    ),
  onSelfHostedPatrolUpdated: (cb: () => void) =>
    listen<void>("nodalroute://self-hosted-patrol-updated", () => cb(), {
      target: "main",
    }),

  showMainWindow: (tab?: string | null) =>
    invoke<void>("show_main_window", { tab: tab ?? null }),
  hideTrayPopover: () => invoke<void>("hide_tray_popover"),
  copyProxyEnvVars: () => invoke<string>("copy_proxy_env_vars"),
  openDataDir: () => invoke<void>("open_data_dir"),
  onTrayOpened: (cb: () => void) => listen<void>("nodalroute://tray-opened", () => cb()),
  onTunStartError: (cb: (error: unknown) => void) =>
    listen<unknown>("nodalroute://tun-start-error", (e) => cb(e.payload)),
  onNavigate: (cb: (tab: string) => void) =>
    listen<string>("nodalroute://navigate", (e) => cb(e.payload)),
};

// Display/quick-rule preference only. Automatic failover requires live path evidence.
export const hasAiLabel = (name: string) => /(?:^|[^a-z0-9])(?:ai|openai)(?:$|[^a-z0-9])/i.test(name);

export { maskIp, maskNodeName } from "./ipPrivacy";

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatRelativeTime(iso: string | null | undefined, nowMs = Date.now()): string {
  if (!iso) return "";
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return "";
  const diffSec = Math.max(0, Math.floor((nowMs - ts) / 1000));
  if (diffSec < 15) return tr("刚刚更新");
  if (diffSec < 60) return tr("{0} 秒前", diffSec);
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return tr("{0} 分钟前", diffMin);
  const diffHr = Math.floor(diffMin / 60);
  return tr("{0} 小时前", diffHr);
}

function translatePreflightMessage(message: string): string {
  const match = /^((?:Hysteria2|AnyTLS) #\d+ · )(.+)$/.exec(message);
  if (!match) return statusLabel(message);
  const [, prefix, rest] = match;
  return prefix + rest.split(/(?<=。) /).map(statusLabel).join(" ");
}

export function networkErrorSummary(e: { stage?: string; message: string; rolled_back?: boolean; code?: string | null }) {
  // Commands serialize ApiError using Rust variant names. Snapshots use snake_case.
  const stage = e.stage?.replace(/([a-z])([A-Z])/g, "$1_$2").toLowerCase();
  if (stage?.startsWith("system_proxy_")) {
    if (stage === "system_proxy_auth") return e.rolled_back
      ? tr("未获得系统代理授权，已恢复原设置。请重试并允许授权。")
      : tr("未获得修改系统代理的授权，请重试并允许授权。");
    if (e.rolled_back) return tr("系统代理更改未完成，已自动恢复原设置。");
    if (e.message === "系统代理写入后未通过验证。" || e.message === "未能确认系统代理已还原。")
      return statusLabel(e.message) + tr("请打开网络医生检查代理状态。");
    if (stage === "system_proxy_read") return tr("无法读取系统代理设置，请稍后重试。");
    if (/^[A-Za-z]/.test(e.message)) return tr("系统代理更改未完成，请打开网络医生检查代理状态。");
    return statusLabel(e.message);
  }
  if (stage === "tun_start" && e.code === "authorization_cancelled") {
    return e.rolled_back ? tr("已取消 TUN 授权，普通代理内核已恢复。可重新开启 TUN。")
      : tr("已取消 TUN 授权，可重新开启 TUN。");
  }
  if (stage === "tun_start" && e.rolled_back) {
    return tr("TUN 启动失败，已恢复普通代理内核。请检查管理员授权后重试。");
  }
  if (stage === "tun_stop" && /^[A-Za-z]/.test(e.message)) {
    return tr("未能关闭 TUN，请检查运行状态和管理员授权。");
  }
  return null;
}

export function formatError(err: unknown): string {
  if (typeof err === "object" && err !== null && "message" in err) {
    const e = err as { stage?: string; message: string; detail?: string; rolled_back?: boolean; code?: string | null };
    if (e.code === "traffic_stale") return tr("流量会话已变化，请重试。");
    if (e.code === "traffic_unavailable") return tr("无法读取实时连接，请重试。");
    if (
      e.code &&
      ["protection_conflict", "verification_failed", "rule_conflict", "identity_changed", "unsupported_dependency", "stale_preview", "source_changed", "reload_required", "recovery_required"].includes(e.code)
    ) {
      return statusLabel(e.message);
    }
    if (/^(当前保护策略|没有当前节点的近期|请填写规范的私有|节点或保护范围已变化|允许的固定节点数量超过上限|无法核验防漂移 DNS 规则)/.test(e.message) || e.message?.startsWith("全机断线保护需要全局模式")) return statusLabel(e.message);
    if (e.stage === "SelectorRejected" || e.stage === "selector_rejected") {
      return e.message === "此策略组不支持手动切换，请在手动选择组中切换节点。"
        ? tr("此策略组不支持手动切换，请在手动选择组中切换节点。")
        : tr("节点切换被拒绝，请刷新策略组后重新选择。");
    }
    if (e.message?.startsWith("请先在虚拟网卡 TUN 设置中解除") || e.message?.startsWith("请先开启 TUN 和全局模式") || e.message?.startsWith("无法确认隧道或节点地址")) {
      return statusLabel(e.message);
    }
    if (e.detail?.includes("NodalRoute PF:")) {
      if (e.detail.includes("existing PF states") || e.detail.includes("unsupported PF root"))
        return tr("现有防火墙规则或连接状态与保护冲突。未清除其他规则，请检查 VPN 或防火墙。");
      return tr("无法验证防火墙状态。请检查 TUN 和系统规则，必要时在此解除本次保护。");
    }
    if ((e.stage === "TunStart" || e.stage === "tun_start") &&
        typeof e.message === "string" && e.message.includes("Tailscale")) {
      return statusLabel(e.message) + (e.detail ? `\n${statusLabel(e.detail)}` : "");
    }
    if (
      (e.stage === "KernelPreflight" || e.stage === "kernel_preflight") &&
      !e.detail &&
      !e.rolled_back
    ) {
      return translatePreflightMessage(e.message);
    }
    if (!e.rolled_back && !e.detail && typeof e.message === "string" &&
        /^(出口保护|请至少选择一项 AI|网络状态已变化|请先关闭 TUN 再修改保护|修改保护规则|当前网络或策略|内核未确认|无法确认临时放行|无法确认当前选中的节点|请重新启动 TUN)/.test(e.message)) {
      return statusLabel(e.message);
    }
    const network = networkErrorSummary(e);
    if (network) return network;
    const msg = typeof e.message === "string" ? coreText(e.message) : String(e.message);
    const rb = e.rolled_back ? tr(" (已自动回滚至上一可用版)") : "";
    const detail = e.detail ? `\n${e.detail}` : "";
    return `[${e.stage ?? "Error"}] ${msg}${rb}${detail}`;
  }
  return String(err);
}

export function formatOrigin(origin: ProvenanceOrigin): string {
  switch (origin.origin) {
    case "raw_profile": return tr("原始配置");
    case "translated_from_clash": return tr("Clash 转译");
    case "global_override": return tr("全局覆写 · {0}", origin.name);
    case "profile_override": return tr("订阅覆写 · {0}", origin.name);
    case "runtime_injected": return tr("内置规则");
  }
}
