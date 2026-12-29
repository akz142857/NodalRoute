export type RoutingMode = "rule" | "global" | "direct";

export type KernelState =
  | { status: "stopped" }
  | { status: "waiting_for_port"; port: number }
  | { status: "validating"; profile_id: string }
  | { status: "starting"; profile_id: string }
  | {
      status: "running";
      profile_id: string;
      kernel_version: string;
      pid: number;
      mixed_port: number;
      api_addr: string;
      started_at: string;
    }
  | { status: "rolling_back"; from_profile_id: string; reason: string }
  | { status: "error"; stage: string; message: string };

export interface ProxyConflict {
  service_id: string;
  service_name: string;
  field: string;
  written_value: string;
  current_value: string;
  original_value: string;
}

export type SystemProxyState =
  | { status: "disabled" }
  | { status: "active"; services: string[]; mixed_port: number; verified_at: string }
  | { status: "conflict"; conflicts: ProxyConflict[] }
  | { status: "auth_cancelled"; message: string }
  | { status: "error"; message: string };

export type TunState =
  | { status: "disabled" }
  | { status: "installing" }
  | {
      status: "active";
      interface_name: string;
      stack: string;
      provider: string;
      pid: number | null;
      mixed_port?: number | null;
      profile_id?: string | null;
    }
  | { status: "residual_detected"; detail: string }
  | { status: "error"; message: string };

export interface PortConflict {
  id: string;
  port: number;
  tcp: boolean;
  allow_lan: boolean;
  profile_id: string | null;
  tun: boolean;
}

export interface PortInspection {
  tcp: boolean;
  status: "available" | "busy" | "unknown" | "protected" | "changed" | "force" | "failed";
  owners: { pid: number; application: string | null; process: string; address: string }[];
  ticket: string | null;
}

export interface RouteError {
  port_conflict?: PortConflict;
  stage: string;
  message: string;
  detail: string | null;
  recoverable: boolean;
  rolled_back: boolean;
  code?: string | null;
}

export interface RuntimeSnapshot {
  telemetry_id?: string | null;
  instance_id?: string;
  revision: number;
  kernel: KernelState;
  system_proxy: SystemProxyState;
  tun: TunState;
  routing_mode: RoutingMode;
  service_route_count?: number;
  active_profile_id: string | null;
  active_kernel_id: string | null;
  kernel_ready: boolean;
  tun_proxy_ready?: boolean;
  tun_issue?: "identity" | "interface" | "unresponsive" | null;
  tun_dns_ready?: boolean | null;
  traffic_routed: boolean;
  isolated_nodes?: string[];
  tun_isolated_nodes?: string[];
  last_error: RouteError | null;
  updated_at: string;
}

export interface SubscriptionUserInfo {
  upload_bytes: number;
  download_bytes: number;
  total_bytes: number;
  expire_timestamp: number | null;
}

export interface ImportPreview {
  token: string | null;
  origin: string | null;
  wrapped: boolean;
  credentialed: boolean;
  nodes: number;
  unsupported: number;
  blocked: number;
  issues: string[];
  format: ProfileMeta["source_kind"] | null;
}

export interface ProfileMeta {
  wrapped?: boolean;
  pending_activation?: boolean;
  migration_notice?: string | null;
  requires_certificate_probe?: boolean;
  download_via_proxy?: boolean | null;
  refresh_notice?: string | null;
  refresh_paused?: boolean;
  retry_after?: string | null;
  id: string;
  name: string;
  source_kind: "sing_box_json" | "clash_yaml" | "uri_list";
  has_remote_url: boolean;
  remote_url_display: string | null;
  update_interval_secs: number | null;
  subscription_userinfo: SubscriptionUserInfo | null;
  last_updated_at: string | null;
  last_compiled_hash: string | null;
  last_known_good_hash: string | null;
  proxy_count: number;
  rule_count: number;
}

export interface OverrideLayer {
  id: string;
  name: string;
  scope: "global" | "profile";
  profile_id: string | null;
  kind: "yaml_patch" | "json_patch" | "js_script";
  enabled: boolean;
  order: number;
  content: string;
  remote_url?: string | null;
  updated_at: string;
}

export type ProvenanceOrigin =
  | { origin: "raw_profile"; profile_id: string }
  | { origin: "translated_from_clash"; profile_id: string }
  | { origin: "global_override"; layer_id: string; name: string }
  | { origin: "profile_override"; layer_id: string; name: string }
  | { origin: "runtime_injected" };

export interface RuleProvenance {
  index: number;
  section: string;
  summary: string;
  origin: ProvenanceOrigin;
}

export interface ConfigDiffItem {
  kind: "added" | "modified" | "removed";
  path: string;
  before: string | null;
  after: string | null;
}

export interface CompilationOutput {
  requires_certificate_probe?: boolean;
  compiled_json: unknown;
  compiled_pretty: string;
  sha256: string;
  provenance: RuleProvenance[];
  diff_from_previous: ConfigDiffItem[];
  warnings: string[];
}

export interface KernelVersionRecord {
  id: string;
  name: string;
  path: string;
  version: string;
  sha256: string;
  source: "bundled" | "managed_download" | "homebrew" | "system_path" | "custom_binary";
  added_at: string;
}

export interface KernelUpdateInfo {
  current_version: string | null;
  latest_version: string;
  release_tag: string;
  download_url: string;
  asset_name: string;
  asset_digest: string | null;
  has_update: boolean;
  published_at: string | null;
}

export interface ProxyGroupInfo {
  automatic?: string | null;
  effective?: string | null;
  follow?: string | null;
  name: string;
  type: string;
  now: string | null;
  all: string[];
}

export interface ProxyNodeInfo {
  name: string;
  type: string;
  udp: boolean | null;
  delay_ms: number | null;
  alive: boolean | null;
}

export interface ProxiesSnapshot {
  controller_id?: string;
  global_outbound?: string | null;
  groups: ProxyGroupInfo[];
  nodes: Record<string, ProxyNodeInfo>;
}

export interface ConnectionRecord {
  id: string;
  host: string;
  destination_ip: string;
  destination_port: string;
  network: string;
  process: string | null;
  rule: string;
  rule_payload: string;
  chains: string[];
  upload: number;
  download: number;
  start: string;
}

export interface ConnectionsSnapshot {
  download_total: number;
  upload_total: number;
  connections: ConnectionRecord[];
}

export type TrafficRange = "today" | "last_3d" | "last_7d" | "last_14d" | "last_30d" | "all";

export type TrafficAppKind =
  | { kind: "app"; name: string }
  | { kind: "unknown" }
  | { kind: "other" }
  | { kind: "unattributed" };

export interface TrafficTotals {
  upload: number;
  download: number;
}

export interface AppTrafficBucket {
  kind: TrafficAppKind;
  upload: number;
  download: number;
  proxy_bytes: number;
  direct_bytes: number;
  connections: number;
}

export interface TrafficChartPoint {
  key: string;
  upload: number;
  download: number;
}

export interface TrafficStatsSnapshot {
  range: TrafficRange;
  lifetime: TrafficTotals;
  session: TrafficTotals;
  today_date: string;
  today: TrafficTotals;
  last_3d: TrafficTotals;
  last_7d: TrafficTotals;
  last_14d: TrafficTotals;
  last_30d: TrafficTotals;
  first_recorded_at: string | null;
  updated_at: string | null;
  daily_30d: TrafficChartPoint[];
  monthly: TrafficChartPoint[];
  apps: AppTrafficBucket[];
}

export type TrafficAppTarget =
  | { kind: "app"; name: string }
  | { kind: "system" }
  | { kind: "other" };

export interface TrafficBreakdownItem {
  key: string;
  upload: number;
  download: number;
  proxy_bytes: number;
  direct_bytes: number;
  tcp_bytes?: number;
  udp_bytes?: number;
  connections: number;
}

export interface TrafficHourlyPoint {
  hour: number;
  upload: number;
  download: number;
}

export interface TrafficLivePoint {
  ts_ms: number;
  up_bps: number;
  down_bps: number;
}

export interface TrafficAppLiveConnection {
  id: string;
  host: string;
  destination_ip: string;
  destination_port: string;
  network: string;
  process: string | null;
  rule: string;
  rule_payload: string;
  chains: string[];
  direct: boolean;
  upload: number;
  download: number;
  up_bps: number;
  down_bps: number;
  start: string;
}

export interface TrafficAppDetailSnapshot {
  controller_id: string | null;
  target: TrafficAppTarget;
  range: TrafficRange;
  ledger_revision?: number;
  today_date: string;
  bundle_path: string | null;
  upload: number;
  download: number;
  proxy_bytes: number;
  direct_bytes: number;
  unattributed_bytes: number;
  tcp_bytes: number;
  udp_bytes: number;
  connections: number;
  live_up_bps: number;
  live_down_bps: number;
  live_count: number;
  live_proxy_count: number;
  live_direct_count: number;
  live_series: TrafficLivePoint[];
  period_total_bytes: number;
  rank: number | null;
  today: TrafficTotals;
  last_30d: TrafficTotals;
  active_days_30d: number;
  daily_30d: TrafficChartPoint[];
  today_hourly: TrafficHourlyPoint[];
  hosts: TrafficBreakdownItem[];
  hosts_other: TrafficBreakdownItem | null;
  outbounds: TrafficBreakdownItem[];
  outbounds_other: TrafficBreakdownItem | null;
  rules: TrafficBreakdownItem[];
  rules_other: TrafficBreakdownItem | null;
  processes: TrafficBreakdownItem[];
  processes_other: TrafficBreakdownItem | null;
  active_connections: TrafficAppLiveConnection[];
}

export interface LogEntry {
  timestamp: string;
  level: string;
  message: string;
}

export interface RuleSetStatus {
  bundled?: boolean;
  runtime?: { source: "initial" | "cache" | "previous" | "remote"; updated: number; next: number; failure: string; size: number } | null;
  tag: string;
  source_type: string;
  format: string;
  url: string | null;
  update_interval: string | null;
  download_detour: string | null;
  cached_size_bytes: number | null;
  potential_loop_risk: boolean;
}

export interface RuleLabInput {
  target: string;
  port: number | null;
  network: string;
  process_name: string | null;
}

export interface PathEvidence {
  mode: "rule" | "global" | "direct";
  status: "observed" | "uncertain" | "absent" | "other_profile" | "unavailable" | "offline" | "ambiguous" | "port_required";
  epoch: number;
  observed_at: string;
  started_at: string | null;
  preview: string | null;
  applied: string | null;
  managed_digest: string | null;
  chains: string[];
}

export interface RuleLabTrace {
  evidence?: PathEvidence;
  query: RuleLabInput;
  matched_dns_rule: string | null;
  dns_server: string | null;
  matched_route_rule: string | null;
  rule_origin: ProvenanceOrigin | null;
  final_outbound: string;
  resolution_chain: string[];
  notes: string[];
}

export interface DoctorCheckItem {
  id: string;
  title: string;
  status: "ok" | "warning" | "error";
  expected: string;
  actual: string;
  fix_hint: string | null;
}

export interface DoctorReport {
  repair?: { id: string; services: number; expires_at: string } | null;
  overall: "ok" | "warning" | "error";
  checks: DoctorCheckItem[];
  generated_at: string;
}

export interface TunComponentStatus {
  provider: string;
  installed: boolean;
  plist_path: string;
  running_pid: number | null;
  active_utun: string[];
  verified_binary_path: string | null;
}

export interface NetworkServiceProxy {
  service_id: string;
  service_name: string;
  interface_name: string | null;
  is_active: boolean;
  http_enabled: boolean;
  http_host: string | null;
  http_port: number | null;
  https_enabled: boolean;
  https_host: string | null;
  https_port: number | null;
  socks_enabled: boolean;
  socks_host: string | null;
  socks_port: number | null;
  pac_enabled: boolean;
  pac_url: string | null;
  bypass_domains: string[];
}

export interface TunSettings {
  stack: string;
  interface_name: string | null;
  mtu: number;
  auto_route: boolean;
  strict_route: boolean;
  route_exclude_address: string[];
}

export interface SniffSettings {
  enabled: boolean;
  override_destination: boolean;
  exclude_domains: string[];
  exclude_cidrs: string[];
}

export type DnsMode = "real_ip" | "fake_ip";

export interface HostEntry {
  domain: string;
  ips: string[];
}

export interface InternalDnsResolver {
  server: string;
  suffixes: string;
}

export interface InternalDnsScene extends InternalDnsResolver {
  name: string;
  additional?: InternalDnsResolver[];
}

export interface DnsOverrideSettings {
  enabled: boolean;
  mode: DnsMode;
  bootstrap_dns: string;
  direct_dns: string;
  remote_dns: string;
  fakeip_inet4_range: string;
  fakeip_inet6_range: string;
  fakeip_exclude_domains: string[];
  custom_hosts: HostEntry[];
  internal: InternalDnsResolver & { enabled: boolean; name?: string; additional?: InternalDnsResolver[]; saved?: InternalDnsScene[] };
}

export interface ChainProxyRule {
  id: string;
  enabled: boolean;
  landing_tag: string;
  transit_tag: string;
}

export interface IntelApiKeysStatus {
  has_ipapi_is_key: boolean;
  has_abuseipdb_key: boolean;
}

export type AppRouteAction = "proxy" | "direct" | "block";

export interface AppRouteRule {
  id: string;
  enabled: boolean;
  process_name: string;
  action: AppRouteAction;
  note?: string | null;
}

export interface TailscaleCoexistenceSettings {
  enabled: boolean;
  bypass_cgnat: boolean;
  route_magic_dns: boolean;
  magic_dns_suffix: string | null;
}

export interface EvidenceItem {
  category?: string;
  source: string;
  label: string;
  value: string;
  status: "ok" | "warning" | "error";
}

export interface AppUpdateStatus {
  revision: number;
  phase: "idle" | "checking" | "current" | "available" | "downloading" | "verifying" | "ready" | "installing" | "restoring" | "installed";
  current: string;
  version: string | null;
  notes: string | null;
  checked_at: string | null;
  downloaded: number;
  total: number | null;
  error: "missing" | "network" | "manifest" | "platform" | "too_large" | "verification" | "location" | "busy"
    | "protection" | "route_changed" | "session_storage" | "proxy_auth" | "proxy_restored" | "stop_restored" | "tun_stop" | "recovery"
    | "install" | "install_recovery" | "restart" | "restart_recovery" | null;
}

export interface AppSettings {
  mixed_port: number;
  allow_lan: boolean;
  default_test_url: string;
  test_timeout_ms: number;
  auto_start_kernel: boolean;
  resume_traffic_on_launch: boolean;
  auto_restore_on_exit: boolean;
  auto_update_kernel: boolean;
  check_app_updates_on_startup: boolean;
  tun_stack: string;
  enable_ipv6: boolean;
  block_quic: boolean;
  tcp_fast_open: boolean;
  block_ads_telemetry: boolean;
  ai_core_stability: boolean;
  log_level: string;
  store_fakeip: boolean;
  tun: TunSettings;
  sniff: SniffSettings;
  dns_override: DnsOverrideSettings;
  system_proxy_bypass: string[];
  chain_proxies: ChainProxyRule[];
  app_route_rules: AppRouteRule[];
  tailscale: TailscaleCoexistenceSettings;
  auto_eval_interval_mins: number;
  external_intel_enabled?: boolean;
  link_monitor_enabled: boolean;
  scoring_profile_mode?: ScoringProfileMode;
  scoring_policy_url?: string | null;
  ai_guard?: AutoGuardConfig;
  webdav_url: string | null;
  webdav_username: string | null;
  context_rules: {
    id: string;
    name: string;
    enabled: boolean;
    ssid_pattern: string;
    action:
      | { type: "switch_routing_mode"; mode: RoutingMode }
      | { type: "switch_profile"; profile_id: string }
      | { type: "disable_system_proxy" }
      | { type: "enable_system_proxy" };
  }[];
}

export interface IpGeoSummary {
  ip: string;
  country: string | null;
  country_code: string | null;
  region: string | null;
  city: string | null;
  asn: string | null;
  org: string | null;
  timezone: string | null;
  is_hosting: boolean | null;
  is_proxy: boolean | null;
  source: string;
}

export interface SplitExitEntry {
  id: string;
  label: string;
  category: string;
  target: string;
  path: "direct" | "proxy" | string;
  exit_ip: string | null;
  country: string | null;
  country_code: string | null;
  org: string | null;
  colo: string | null;
  latency_ms: number | null;
  ok: boolean;
  error: string | null;
}

export type ObservationTargetKind =
  | "default_probe"
  | "direct_comparison"
  | "service_host"
  | "manual_query";

export type AddressFamily = "ipv4" | "ipv6" | "unknown";

export type EvidenceGranularity =
  | "ip"
  | "prefix"
  | "asn"
  | "service_endpoint"
  | "official_status";

export type EvidenceOrigin = "provider" | "local_heuristic" | "direct_observation";

export type SourceOutcome =
  | "value"
  | "explicit_negative"
  | "disabled"
  | "unsupported"
  | "timeout"
  | "rate_limited"
  | "invalid_response"
  | "failed";

export type RpkiValidationState =
  | "valid"
  | "invalid"
  | "not_found"
  | "missing_prefix"
  | "request_failed"
  | "unknown";

export interface ObservationTarget {
  kind: ObservationTargetKind;
  service_id?: string | null;
  host?: string | null;
  ip?: string | null;
  address_family: AddressFamily;
  probe_method: string;
  route_generation?: number | null;
  auth_generation?: number | null;
  proves_live_exit: boolean;
}

export interface EvidenceSourceRecord {
  source: string;
  granularity: EvidenceGranularity;
  origin: EvidenceOrigin;
  outcome: SourceOutcome;
  observed_at: string;
  data_window_days?: number | null;
  ttl_secs?: number | null;
  stale: boolean;
  reason_code?: string | null;
  summary?: string | null;
}

export interface EvidenceCoverage {
  total_sources: number;
  answered_sources: number;
  positive_sources: number;
  negative_sources: number;
  failed_sources: number;
  timeout_sources: number;
  disabled_sources: number;
  unsupported_sources: number;
}

export type MergedNetworkType =
  | "unknown"
  | "unconfirmed_non_hosting"
  | "isp_unconfirmed"
  | "residential"
  | "hosting"
  | "conflict";

export interface NetworkTypeVerdict {
  kind: MergedNetworkType;
  label: string;
  conflict: boolean;
  supporting_sources: string[];
  coverage: EvidenceCoverage;
}

export interface ProxyAttributeVerdict {
  vpn_or_proxy?: boolean | null;
  tor_exit?: boolean | null;
  conflict: boolean;
  supporting_sources: string[];
  positive_sources?: string[];
  coverage: EvidenceCoverage;
}

export interface LocationVerdict {
  observed_country_code?: string | null;
  registered_country_code?: string | null;
  registration_differs?: boolean | null;
  observed_location_conflict: boolean;
  supporting_sources: string[];
  coverage: EvidenceCoverage;
}

export interface ReputationVerdict {
  has_risk_signal?: boolean | null;
  dnsbl_hits?: number | null;
  dnsbl_answered?: number | null;
  dnsbl_queried?: number | null;
  proxycheck_risk?: number | null;
  ipapi_abuser?: boolean | null;
  abuseipdb_confidence?: number | null;
  rpki_state?: RpkiValidationState | null;
  conflict: boolean;
  prior_risk_unconfirmed?: boolean;
  prior_risk_sources?: string[];
  supporting_sources: string[];
  coverage: EvidenceCoverage;
}

export interface ServiceResponseVerdict {
  endpoints_total: number;
  endpoints_reachable: number;
  cf_challenged?: boolean | null;
  geo_blocked?: boolean | null;
  official_indicator?: string | null;
  exit_observed: boolean;
  exit_address_family: AddressFamily;
}

export interface MergedEvidenceVerdict {
  network_type: NetworkTypeVerdict;
  proxy_attribute: ProxyAttributeVerdict;
  location: LocationVerdict;
  reputation: ReputationVerdict;
  service_response?: ServiceResponseVerdict | null;
}

export interface ExitEvidenceSummary {
  schema_version: number;
  target: ObservationTarget;
  sources: EvidenceSourceRecord[];
  coverage: EvidenceCoverage;
  verdict: MergedEvidenceVerdict;
  stale: boolean;
}

export interface FamilyExitObservation {
  family: AddressFamily;
  host: string;
  path: "proxy" | "direct" | string;
  outcome: SourceOutcome;
  ip?: string | null;
  latency_ms?: number | null;
  checked_at: string;
  reason_code?: string | null;
  geo?: IpGeoSummary | null;
}

export interface DualStackExitObservation {
  path: "proxy" | "direct" | string;
  ipv4?: FamilyExitObservation | null;
  ipv6?: FamilyExitObservation | null;
  single_stack_note?: string | null;
}

export interface ExitSummaryReport {
  proxy_running: boolean;
  mixed_port: number | null;
  direct_exit: IpGeoSummary | null;
  proxy_exit: IpGeoSummary | null;
  cloudflare_colo: string | null;
  split_checks: SplitExitEntry[];
  unique_exit_ips: string[];
  dual_stack_exit?: DualStackExitObservation | null;
  proxy_evidence?: ExitEvidenceSummary | null;
  direct_evidence?: ExitEvidenceSummary | null;
  generated_at: string;
}

export type LatencyTier = "excellent" | "good" | "slow" | "timeout";

export interface SiteProbeResult {
  id: string;
  name: string;
  group: string;
  url: string;
  reachable: boolean;
  status_code: number | null;
  latency_ms: number | null;
  tier: LatencyTier;
  error: string | null;
}

export interface ConnectivityGroupSummary {
  group: string;
  total: number;
  reachable: number;
  avg_latency_ms: number | null;
  items: SiteProbeResult[];
}

export interface ConnectivityMatrixReport {
  via_proxy: boolean;
  groups: ConnectivityGroupSummary[];
  total_reachable: number;
  total_tested: number;
  generated_at: string;
}

export interface CloudflareTierTrace {
  label: string;
  tier: string;
  host: string;
  ok: boolean;
  ip: string | null;
  loc: string | null;
  colo: string | null;
  colo_location: string | null;
  http_version: string | null;
  tls_version: string | null;
  sni: string | null;
  kex: string | null;
  warp: string | null;
  gateway: string | null;
  latency_ms: number | null;
  error: string | null;
}

export interface CloudflareDiagnosticsReport {
  via_proxy: boolean;
  primary_ip: string | null;
  primary_colo: string | null;
  primary_colo_location: string | null;
  primary_loc: string | null;
  protocol_summary: string | null;
  warp_status: string | null;
  routing_consistent: boolean;
  consistency_note: string;
  tiers: CloudflareTierTrace[];
  generated_at: string;
}

export interface SpeedTestResult {
  via_proxy: boolean;
  download_mbps: number;
  upload_mbps: number;
  rtt_ms: number;
  jitter_ms: number;
  downloaded_bytes: number;
  uploaded_bytes: number;
  colo: string | null;
  colo_location: string | null;
  exit_ip: string | null;
  generated_at: string;
}

export interface EndpointTrend {
  responses: number;
  challenges: number;
  p50_ms: number | null;
  p95_ms: number | null;
}

export interface AiEndpointProbe {
  timing?: {
    attempts: number;
    same_trace_connection?: boolean | null;
    redirected?: boolean;
    first_redirect?: number | null;
    login_page?: boolean;
    wait_ms: number;
    dns_ms: number | null;
    connection_ms: number | null;
    headers_ms: number;
  } | null;
  name: string;
  host: string;
  reachable: boolean;
  status_code: number | null;
  latency_ms: number | null;
  cf_mitigated: string | null;
  geo_blocked: boolean;
  error: string | null;
}

export type ScoringProfileMode = "balanced" | "ai_risk_first" | "low_latency_dev";

export interface PolicyEndpointDef {
  name: string;
  url: string;
  is_api_endpoint: boolean;
}

export interface ServicePolicyDef {
  id: string;
  name: string;
  endpoints: PolicyEndpointDef[];
}

export interface ScoringPolicy {
  version: string;
  restricted_ai_countries: string[];
  extra_hosting_keywords: string[];
  services: ServicePolicyDef[];
  latency_free_ms: number;
  latency_max_ms: number;
  network_latency_max_penalty: number;
  service_latency_max_penalty: number;
  jitter_free_ms: number;
  jitter_max_ms: number;
  jitter_max_penalty: number;
  proxy_disabled_penalty: number;
  cf_trace_failed_penalty: number;
  cf_waf_challenge_penalty: number;
  geo_blocked_penalty: number;
  region_unsupported_penalty: number;
  region_unknown_penalty: number;
  claude_hosting_penalty: number;
  default_hosting_penalty: number;
  proxy_or_tor_penalty: number;
  dnsbl_per_hit_penalty: number;
  dnsbl_max_penalty: number;
  proxycheck_network_max_penalty: number;
  proxycheck_service_max_penalty: number;
  unreachable_endpoint_penalty: number;
  unreachable_max_penalty: number;
  official_degraded_penalty: number;
  timezone_mismatch_penalty: number;
  same_ip_ema_alpha: number;
}

export interface ScoringPolicyDocument {
  policy: ScoringPolicy;
  source: string;
  remote_url: string | null;
  updated_at: string | null;
}

export interface AutoGuardConfig {
  enabled: boolean;
  auto_switch: boolean;
  approve_advice?: string;
  threshold: number;
  consecutive_breaches: number;
}

export interface GuardAdvice {
  trends?: {
    service: string;
    samples: number;
    endpoints: EndpointTrend[];
    comparison: { node: string; samples: number; p95_ms: number } | null;
  }[];
  id: string;
  group: string | null;
  current: string | null;
  candidate: string | null;
  candidate_samples: number;
  candidate_score: number | null;
  service: string | null;
  reason: string;
  armed: boolean;
  samples: {
    service: string;
    score: number;
    transport_score?: number | null;
    phase: string;
    reachable: number;
    total: number;
    p50_ms: number | null;
    p95_ms: number | null;
    verified: boolean;
  }[];
}

export interface AutoGuardEvent {
  id: string;
  kind: "alert" | "auto_switched" | "rolled_back" | "paused" | string;
  group_name: string | null;
  from_node: string | null;
  to_node: string | null;
  worst_service: string;
  worst_score: number;
  threshold: number;
  message: string;
  timestamp: string;
}

export interface EvalHistoryPoint {
  samples?: { service: string; verified: boolean }[];
  timestamp: string;
  exit_ip: string | null;
  country_code: string | null;
  active_ai_node: string | null;
  network_score: number;
  claude_score: number;
  gpt_score: number;
  gemini_score: number;
  antigravity_score: number;
  avg_latency_ms: number | null;
  cf_challenged: boolean;
  scoring_mode?: ScoringProfileMode;
}

export interface NodeEvalStats {
  node_name: string;
  exit_ip: string | null;
  sample_count: number;
  avg_ai_score: number;
  avg_network_score: number;
  waf_trigger_rate: number;
  last_ai_score: number;
  last_seen: string;
}

export interface EvalHistorySnapshot {
  points: EvalHistoryPoint[];
  node_stats: NodeEvalStats[];
  guard_events: AutoGuardEvent[];
}

export interface ScoreBreakdown {
  ip_purity_score: number;
  gate_waf_score: number;
  link_quality_score: number;
  deductions: string[];
}

export interface ShadowCategoryPenalty {
  category: string;
  applied_penalty: number;
  cap: number;
  sources: string[];
}

export interface ShadowScoreComparison {
  algorithm_version: string;
  policy_version: string;
  scoring_mode?: ScoringProfileMode;
  legacy_score: number;
  shadow_score: number;
  delta: number;
  ip_purity_score?: number | null;
  gate_waf_score: number;
  link_quality_score?: number | null;
  categories: ShadowCategoryPenalty[];
  display_only_signals?: string[];
}

export interface LinkCheck {
  status: "reachable" | "port_unavailable" | "proxy_failed" | "direct_failed" | "both_failed";
  since: string;
}

export interface LinkTiming {
  latency_ms: number;
  variation_ms: number | null;
  partial: boolean;
}

export interface LinkStep {
  tag: string;
  kind: "group" | "proxy" | "direct" | "outbound";
}

export type PathTarget = "gpt" | "claude" | "gemini" | "direct";
export interface ObservedPath {
  host: string;
  steps: LinkStep[];
  country_code: string | null;
}
export interface TargetPath {
  instance_id: string;
  route: number;
  path: ObservedPath;
  checked_at: string;
  http_status: number;
  latency_ms: number;
  port: number;
  tun_interface: string | null;
}

export interface LinkHealth {
  observed?: ObservedPath | null;
  condition: "checking" | "healthy" | "port_unavailable" | "failed" | "direct_only" | "unverified" | "unknown";
  mode: RoutingMode;
  port: number;
  source: { kind: "kernel"; pid: number; started_at: string }
    | { kind: "tun"; pid: number | null; interface_name: string };
  checked_at: string;
  host: string | null;
  samples: LinkTiming[];
}

export interface EvalStateSnapshot {
  instance_id?: string;
  revision?: number;
  route?: number;
  previous_report?: AiReadinessReport | null;
  link_check?: LinkCheck | null;
  link_health: LinkHealth | null;
  link_monitor_enabled: boolean;
  running: boolean;
  interval_mins: number;
  engine_version: string;
  profile_mode?: ScoringProfileMode;
  policy_source?: string;
  guard?: AutoGuardConfig;
  consecutive_breaches?: number;
  last_guard_event?: AutoGuardEvent | null;
  guard_advice?: GuardAdvice | null;
  report: AiReadinessReport | null;
  last_error: string | null;
}

export interface AiServiceReadiness {
  id: string;
  name: string;
  exit_trace?: {
    host: string;
    checked_at: string;
    country_code?: string | null;
    address_family?: AddressFamily | null;
    error: "timeout" | "unavailable" | "invalid_response" | null;
  } | null;
  score: number;
  score_label: string;
  breakdown?: ScoreBreakdown | null;
  exit_ip: string | null;
  exit_country_code: string | null;
  exit_colo: string | null;
  ip_type: string;
  risk_source_score: number | null;
  subnet_devices: number | null;
  cf_challenged: boolean;
  dnsbl_hits: number;
  dnsbl_total: number;
  tor_exit: boolean;
  ptr_hostname: string | null;
  score_reasons: string[];
  evidence_items: EvidenceItem[];
  region_supported: boolean | null;
  region_note: string;
  status: "ok" | "warning" | "error";
  official_status: string | null;
  official_indicator: string | null;
  endpoints: AiEndpointProbe[];
  exit_evidence?: ExitEvidenceSummary | null;
  shadow_score?: ShadowScoreComparison | null;
  smoothed_latency_ms?: number | null;
}

export interface EnvConsistencyCheck {
  local_timezone: string | null;
  exit_timezone: string | null;
  timezone_match: boolean | null;
  local_locale: string | null;
  exit_country_code: string | null;
  notes: string[];
}

export interface AiReadinessReport {
  scoring_version?: string;
  scoring_mode?: ScoringProfileMode;
  via_proxy: boolean;
  exit_geo: IpGeoSummary | null;
  direct_exit: IpGeoSummary | null;
  cloudflare_colo: string | null;
  avg_latency_ms: number | null;
  jitter_ms: number | null;
  dnsbl_hits: number;
  dnsbl_total: number;
  tor_exit: boolean;
  proxycheck_risk: number | null;
  proxycheck_type: string | null;
  subnet_devices: number | null;
  ptr_hostname: string | null;
  ipapi_abuser: boolean | null;
  abuseipdb_confidence: number | null;
  network_score: number;
  network_label: string;
  network_breakdown?: ScoreBreakdown | null;
  network_reasons: string[];
  claude_score: number;
  gpt_score: number;
  gemini_score: number;
  antigravity_score: number;
  risk_score: number;
  risk_label: string;
  risk_reasons: string[];
  evidence_items: EvidenceItem[];
  action_hints: string[];
  services: AiServiceReadiness[];
  env_consistency: EnvConsistencyCheck;
  exit_evidence?: ExitEvidenceSummary | null;
  direct_evidence?: ExitEvidenceSummary | null;
  dual_stack_exit?: DualStackExitObservation | null;
  shadow_score?: ShadowScoreComparison | null;
  generated_at: string;
}

export interface ServiceIncidentItem {
  name: string;
  status: string;
  impact: string;
  updated_at: string;
}

export interface ExternalServiceStatus {
  id: string;
  name: string;
  category: string;
  indicator: string;
  description: string;
  status_url: string;
  latency_ms: number | null;
  active_incidents: ServiceIncidentItem[];
  affected_components: string[];
}

export interface ServiceStatusBoardReport {
  via_proxy: boolean;
  services: ExternalServiceStatus[];
  degraded_count: number;
  generated_at: string;
}

export interface DnsResolverObservation {
  resolver_ip: string;
  geo: string | null;
  path: string;
  matches_exit: boolean | null;
}

export interface StunObservation {
  path: string;
  server: string;
  mapped_ip: string | null;
  mapped_port: number | null;
  latency_ms: number | null;
  ok: boolean;
  error: string | null;
}

export type ListenerScope = "loopback" | "external" | "local_test" | "unknown";
export interface Exposure {
  transport: ("tls_configured" | "unverified_tls" | "plain_proxy" | "unknown")[];
  mixed: ListenerScope;
  controller: ListenerScope;
  auth_required: boolean | null;
  proxy_settings: string[] | null;
}
export interface PrivacyRoutes {
  ipv4: PrivacyPath;
  ipv6: PrivacyPath;
  exposure: Exposure;
}
export interface BrowserReport {
  environment: {
    ua: string; platform: string; renderer: string; language: string; timezone: string;
    offset: number; voice_languages: string[]; chinese_font: boolean | null; chrome_major: number | null;
  } | null;
  dns_source: string | null;
  resolver_origins: string[];
  dns_failed: boolean;
  web: string[];
  candidates: ["host" | "srflx" | "prflx" | "relay", string][];
  hidden: number;
  resolvers: string[];
  dns_a: boolean;
  dns_aaaa: boolean;
  ice_complete: boolean;
  exposed: boolean;
  differs: boolean;
  has_reference: boolean;
  generated_at: string;
}

export type PrivacyPath = "tunnel" | "outside" | "unavailable" | "unknown";

export interface LeakDiagnosticsReport {
  coverage?: { system_path: string; dns_target: string; local_public_available: boolean; address_families: string[] };
  proxy_running: boolean;
  proxy_exit_ip: string | null;
  proxy_exit_country: string | null;
  direct_exit_ip: string | null;
  system_dns_servers: string[];
  dns_observations: DnsResolverObservation[];
  dns_verdict: "ok" | "warning" | "error";
  dns_summary: string;
  stun_observations: StunObservation[];
  udp_verdict: "ok" | "warning" | "error";
  udp_summary: string;
  generated_at: string;
}

export interface DnsblEntry {
  name: string;
  zone: string;
  category: string;
  listed: boolean;
  return_code: string | null;
  latency_ms: number;
  error: string | null;
}

export interface IpIntelReport {
  query: string;
  resolved_ip: string;
  geo: IpGeoSummary | null;
  ptr: string | null;
  is_bogon: boolean;
  trust_score: number | null;
  trust_label: string;
  dnsbl_listed_count: number;
  dnsbl_total_count: number;
  dnsbl: DnsblEntry[];
  rdap_handle: string | null;
  rdap_cidr: string | null;
  rdap_rir: string | null;
  rdap_abuse_email: string | null;
  exit_evidence?: ExitEvidenceSummary | null;
  generated_at: string;
}

export interface RdapLookupReport {
  query: string;
  kind: "domain" | "ip" | "asn" | string;
  handle: string | null;
  name: string | null;
  registrar_or_rir: string | null;
  country: string | null;
  cidr: string | null;
  statuses: string[];
  nameservers: string[];
  created_at: string | null;
  updated_at: string | null;
  expires_at: string | null;
  abuse_email: string | null;
  raw_json: string;
  generated_at: string;
}

export interface RuleLabLiveProbe {
  target: string;
  port: number;
  direct_reachable: boolean;
  direct_status_code: number | null;
  direct_latency_ms: number | null;
  direct_error: string | null;
  proxy_running: boolean;
  proxy_reachable: boolean | null;
  proxy_status_code: number | null;
  proxy_latency_ms: number | null;
  proxy_error: string | null;
  proxy_exit_ip: string | null;
  proxy_exit_country: string | null;
  generated_at: string;
}

export interface BgpUpstreamPeer {
  asn: number;
  name: string;
  power: number;
  share_pct: number;
  is_tier1: boolean;
}

export interface BgpTopologyReport {
  source_asn: number;
  source_name: string;
  prefix: string | null;
  rpki_status: string;
  rpki_state?: RpkiValidationState | null;
  rpki_reason?: string | null;
  observed_paths: number;
  upstreams: BgpUpstreamPeer[];
  peers_count: number;
  queried_at: string;
}

export interface GeoSourcePoint {
  source: string;
  country_code: string | null;
  country: string | null;
  region: string | null;
  city: string | null;
  note: string | null;
}

export interface AiServiceDetailReport {
  service_id: string;
  exit_ip: string | null;
  is_bogon: boolean;
  ip_native: boolean | null;
  rdap_country: string | null;
  rdap_handle: string | null;
  rdap_name: string | null;
  rdap_cidr: string | null;
  rdap_rir: string | null;
  rdap_created_at: string | null;
  rdap_abuse_email: string | null;
  ptr: string | null;
  rpki_status: string | null;
  bgp_topology: BgpTopologyReport | null;
  geo_sources: GeoSourcePoint[];
  dnsbl: DnsblEntry[];
  dnsbl_listed_count: number;
  dnsbl_total_count: number;
  leaks: LeakDiagnosticsReport | null;
  exit_evidence?: ExitEvidenceSummary | null;
  generated_at: string;
}

// ─── Local Network, Tailscale, Stealth Audit & Recon Toolbox ───

export interface NetworkInterfaceInfo {
  name: string;
  display_name: string | null;
  kind: string;
  status: string;
  is_primary: boolean;
  mac_address: string | null;
  ipv4: string[];
  ipv6: string[];
  mtu: number | null;
}

export interface WifiInfo {
  interface: string;
  ssid: string | null;
  bssid: string | null;
  channel: string | null;
  rssi: number | null;
  noise: number | null;
  tx_rate_mbps: number | null;
  security: string | null;
}

export interface GatewayInfo {
  ip: string;
  interface: string;
  mac_address: string | null;
  vendor: string | null;
}

export interface RouteEntry {
  destination: string;
  gateway: string;
  flags: string;
  interface: string;
}

export interface MitmCheckResult {
  status: "ok" | "warning" | "error";
  gateway_ip: string | null;
  current_mac: string | null;
  baseline_mac: string | null;
  duplicate_mac_ips: string[];
  summary: string;
}

export interface LocalNetworkSnapshot {
  hostname: string;
  primary_interface: string | null;
  wifi: WifiInfo | null;
  gateway: GatewayInfo | null;
  dns_servers: string[];
  interfaces: NetworkInterfaceInfo[];
  routes: RouteEntry[];
  mitm_check: MitmCheckResult;
  generated_at: string;
}

export interface SocketEntry {
  pid: number;
  process_name: string;
  user: string;
  protocol: string;
  local_addr: string;
  local_port: number;
  remote_addr: string | null;
  remote_port: number | null;
  state: string;
  exposed_lan: boolean;
  risk_note: string | null;
}

export interface ProcessNetSummary {
  pid: number;
  process_name: string;
  user: string;
  listen_count: number;
  outbound_count: number;
  exposed_lan_ports: number[];
  remote_hosts: string[];
}

export interface SocketsSnapshot {
  listening: SocketEntry[];
  outbound: SocketEntry[];
  processes: ProcessNetSummary[];
  exposed_lan_count: number;
  generated_at: string;
}

export interface BonjourService {
  name: string;
  service_type: string;
  domain: string;
}

export interface LanDevice {
  ip: string;
  mac: string;
  interface: string;
  vendor: string | null;
  hostname: string | null;
  is_self: boolean;
  is_gateway: boolean;
  is_new: boolean;
  open_hint_ports: number[];
}

export interface LanRadarReport {
  subnet_cidr: string | null;
  interface: string | null;
  gateway_ip: string | null;
  devices: LanDevice[];
  bonjour_services: BonjourService[];
  new_device_count: number;
  generated_at: string;
}

export interface FirewallStatus {
  global_enabled: boolean | null;
  stealth_mode: boolean | null;
  block_all_incoming: boolean | null;
  raw_summary: string;
}

export interface SecurityCheckItem {
  id: string;
  category: string;
  title: string;
  status: "ok" | "warning" | "error";
  detail: string;
  action_hint: string | null;
}

export interface StealthAuditReport {
  score: number;
  grade: string;
  firewall: FirewallStatus;
  exposed_lan_ports: number;
  checks: SecurityCheckItem[];
  generated_at: string;
}

export interface TailscalePeer {
  id: string;
  hostname: string;
  dns_name: string;
  os: string | null;
  tailscale_ips: string[];
  online: boolean;
  active: boolean;
  direct_addr: string | null;
  relay: string | null;
  rx_bytes: number;
  tx_bytes: number;
  exit_node_option: boolean;
  is_exit_node: boolean;
  tags: string[];
}

export interface TailscaleStatusReport {
  installed: boolean;
  cli_path: string | null;
  version: string | null;
  backend_state: string;
  running: boolean;
  tailnet_name: string | null;
  magic_dns_suffix: string | null;
  self_hostname: string | null;
  self_dns_name: string | null;
  self_ips: string[];
  active_exit_node_id: string | null;
  active_exit_node_name: string | null;
  peers: TailscalePeer[];
  online_peer_count: number;
  exit_node_candidates: string[];
  primary_routes?: string[];
  address_conflict?: boolean;
  addresses_checked?: boolean;
  coexistence_ready: boolean;
  conflict_warnings: string[];
  error: string | null;
  generated_at: string;
}

export interface TailscalePingResult {
  target: string;
  reachable: boolean;
  via: string;
  sample_count?: number;
  latency_ms: number | null;
  raw_output: string;
}

export interface TracerouteHop {
  hop: number;
  ip: string | null;
  rtt_ms: number[];
  timed_out: boolean;
}

export interface TracerouteReport {
  target: string;
  hops: TracerouteHop[];
  completed: boolean;
  raw_error: string | null;
  generated_at: string;
}

export interface TlsInspectReport {
  host: string;
  port: number;
  ok: boolean;
  tls_version: string | null;
  cipher: string | null;
  subject: string | null;
  issuer: string | null;
  not_before: string | null;
  not_after: string | null;
  san_domains: string[];
  verify_ok: boolean;
  verify_message: string;
  latency_ms: number;
  error: string | null;
  generated_at: string;
}

export interface DnsCompareEntry {
  resolver_name: string;
  resolver_endpoint: string;
  ips: string[];
  latency_ms: number;
  ok: boolean;
  error: string | null;
}

export interface DnsCompareReport {
  domain: string;
  entries: DnsCompareEntry[];
  consistent: boolean;
  verdict: string;
  generated_at: string;
}

export type NetworkInitPreset = "ai_dev" | "fast_dev" | "public_wifi";

export interface NetworkToolItem {
  name: string;
  category: "builtin" | "extension" | string;
  role: string;
  available: boolean;
  path: string | null;
  install_hint: string | null;
}

export interface NetworkToolchainReport {
  platform: string;
  builtin_ready: number;
  builtin_total: number;
  extension_ready: number;
  extension_total: number;
  tools: NetworkToolItem[];
  generated_at: string;
}

export interface NetworkCommandResult {
  command: string;
  ok: boolean;
  summary: string;
  detail: string | null;
  generated_at: string;
}

export type ExitService = "openai" | "claude" | "gemini" | "antigravity";
export type ExitPolicy = {
  mode: "notify" | "confirm" | "block";
  services: ExitService[];
};
export type ExitPath = "proxy" | "direct" | "mixed" | "unknown" | "rejected";
export interface ExitStatus {
  policy: ExitPolicy;
  applied: ExitPolicy | null;
  paths: { service: ExitService; host: string; path: ExitPath }[];
  route: number;
  revision: number;
  routing_mode: RoutingMode;
  tun: boolean;
  tun_live_policy?: boolean;
  lease: {service: ExitService; until: string} | null;
  domains: Record<ExitService, string[]>;
  uncertain: boolean;
}

export type SelfHostedProtocol = "shadowsocks" | "hysteria2" | "other";

export interface SelfHostedEndpoint {
  protocol: SelfHostedProtocol;
  server: string;
  server_port: number;
  sni: string | null;
}

export interface SshTargetConfig {
  direct_management?: boolean;
  user: string;
  host: string;
  port: number;
}

export interface TrustedCertPin {
  leaf_sha256: string;
  pin_only: boolean;
  bound_at: string;
  verified_via_ssh_host: string;
  subject_cn: string | null;
  not_after: string | null;
}

export interface SelfHostedNodeRecord {
  id: string;
  profile_id: string;
  last_node_tag: string;
  endpoint: SelfHostedEndpoint;
  ssh: SshTargetConfig | null;
  trusted_cert_pin: TrustedCertPin | null;
  last_backup_id: string | null;
  marked_at: string;
  updated_at: string;
}

export interface SelfHostedNodeStatus {
  profile_id: string;
  node_tag: string;
  endpoint: SelfHostedEndpoint | null;
  protocol_supported_for_audit: boolean;
  tls_pin_supported: boolean;
  has_salamander: boolean;
  outbound_insecure: boolean;
  binding: SelfHostedNodeRecord | null;
  cached_audit?: SelfHostedAuditReport | null;
}

export type AuditSeverity = "pass" | "info" | "warn" | "critical";

export interface AuditFinding {
  id: string;
  category: string;
  severity: AuditSeverity;
  title: string;
  detail: string;
  remediation: string | null;
}

export interface DropInAuditSummary {
  path: string;
  compatible_pure_hardening: boolean;
  directives: string[];
  rejected_reason: string | null;
}

export interface DeploymentSummary {
  os_id: string;
  os_pretty: string;
  is_debian: boolean;
  systemd_available: boolean;
  unit_name: string;
  unit_load_state: string;
  unit_active_state: string;
  unit_sub_state: string;
  unit_fragment_path: string | null;
  unit_dropins: string[];
  dropin_details?: DropInAuditSummary[];
  config_path: string;
  config_exists: boolean;
  config_mode?: string;
  has_state_dir_flag?: boolean;
  config_dir_extra_json?: string[];
  single_file_deployment: boolean;
  other_singbox_units: string[];
  exec_start_summary: string | null;
  state_digest?: string | null;
  can_privilege_escalate: boolean;
}

export interface VersionSummary {
  sing_box_version: string | null;
  binary_path: string | null;
}

export interface IsolationSummary {
  service_user: string | null;
  service_group: string | null;
  runs_as_root: boolean;
  no_new_privileges: boolean | null;
  protect_system: string | null;
  protect_home: string | null;
  private_tmp: boolean | null;
  private_devices: boolean | null;
  protect_kernel_tunables: boolean | null;
  protect_kernel_modules?: boolean | null;
  protect_kernel_logs?: boolean | null;
  protect_control_groups: boolean | null;
  restrict_suid_sgid: boolean | null;
  lock_personality: boolean | null;
  restrict_namespaces?: boolean | null;
  system_call_architectures?: string | null;
  umask?: string | null;
  capability_bounding_set: string | null;
  nodalroute_dropin_present: boolean;
  nodalroute_backup_count: number;
  latest_backup_id: string | null;
  latest_backup_restored?: boolean | null;
  restorable_backup_id?: string | null;
  restored_backup_ids?: string[];
}

export interface FilePermissionSummary {
  role: string;
  path: string;
  exists: boolean;
  mode_octal: string | null;
  owner: string | null;
  group: string | null;
  world_readable: boolean;
  world_writable: boolean;
  group_writable: boolean;
}

export interface FirewallSummary {
  backend: string;
  active: boolean | null;
  default_incoming: string | null;
  note: string | null;
}

export interface MatchedInboundSummary {
  inbound_type: string;
  tag: string | null;
  listen: string | null;
  listen_port: number;
  protocol_family: string;
  ss_method: string | null;
  is_ss_2022: boolean | null;
  has_salamander_obfs: boolean | null;
  has_masquerade: boolean | null;
}

export interface ListeningPortSummary {
  proto: string;
  bind_addr: string;
  port: number;
  is_loopback: boolean;
  process_matches_singbox: boolean;
}

export interface CoHostedInboundSummary {
  inbound_type: string;
  tag: string | null;
  listen_port: number;
  protocol_family: string;
}

export interface ListenersSummary {
  matched_inbound: MatchedInboundSummary | null;
  all_inbounds?: CoHostedInboundSummary[];
  listening_ports: ListeningPortSummary[];
  clash_api_enabled: boolean;
  clash_api_listen: string | null;
  clash_api_has_secret: boolean | null;
  clash_api_exposed_externally: boolean;
}

export interface TlsAuditSummary {
  applicable: boolean;
  enabled: boolean | null;
  cert_path: string | null;
  key_path_configured: boolean;
  leaf_sha256: string | null;
  spki_sha256_b64: string | null;
  subject_cn: string | null;
  san_dns_names: string[];
  not_before: string | null;
  not_after: string | null;
  days_until_expiry: number | null;
  self_signed: boolean | null;
  is_ca: boolean | null;
}

export interface AuthAuditSummary {
  protocol: string;
  ss_method: string | null;
  ss_2022_enabled: boolean | null;
  user_count: number | null;
  salamander_enabled: boolean | null;
  password_present: boolean;
  password_length_ok: boolean | null;
  weak_findings: string[];
}

export interface SelfHostedAuditReport {
  audit_id: string;
  audit_digest: string;
  binding_id: string;
  profile_id: string;
  node_tag: string;
  endpoint: SelfHostedEndpoint;
  audited_at: string;
  deployment: DeploymentSummary;
  version: VersionSummary;
  isolation: IsolationSummary;
  permissions: FilePermissionSummary[];
  firewall: FirewallSummary;
  listeners: ListenersSummary;
  tls: TlsAuditSummary;
  auth: AuthAuditSummary;
  findings: AuditFinding[];
  hardening_eligible: boolean;
  hardening_blockers: string[];
}

export interface CertPinVerification {
  verification_token: string;
  profile_id: string;
  node_tag: string;
  endpoint: SelfHostedEndpoint;
  ssh_leaf_sha256: string;
  spki_sha256_b64: string | null;
  handshake_matched: boolean;
  name_matched: boolean;
  pin_only: boolean;
  subject_cn: string | null;
  not_after: string | null;
  days_until_expiry: number | null;
  existing_pin_sha256: string | null;
  drift_detected: boolean;
  expires_at: string;
}

export interface CertPinApplyResult {
  binding: SelfHostedNodeRecord;
  reloaded: boolean;
  reload_note: string | null;
}

export interface CertPinRevokeResult {
  status: SelfHostedNodeStatus;
  reloaded: boolean;
  reload_note: string | null;
}

export interface HardeningActionPreview {
  kind: string;
  target_path: string;
  summary: string;
  before: string | null;
  after: string | null;
}

export interface HardeningPreview {
  plan_id: string;
  audit_id: string;
  binding_id: string;
  profile_id: string;
  node_tag: string;
  eligible: boolean;
  blockers: string[];
  rollback_window_secs: number;
  backup_dir_preview: string;
  dropin_path: string;
  dropin_content: string;
  actions: HardeningActionPreview[];
  co_hosted_inbounds?: CoHostedInboundSummary[];
  restart_impact_notice?: string | null;
  explicit_exclusions: string[];
  expires_at: string;
}

export type HardeningOutcomeStatus =
  | "applied_verified"
  | "rolled_back_after_failure"
  | "pending_server_auto_rollback"
  | "aborted_before_change";

export interface HardeningApplyResult {
  status: HardeningOutcomeStatus;
  backup_id: string | null;
  rollback_window_secs: number;
  ssh_verified: boolean;
  forwarding_verified: boolean;
  forwarding_delay_ms: number | null;
  disarmed_auto_rollback: boolean;
  summary: string;
  detail: string | null;
  post_audit: SelfHostedAuditReport | null;
}

export interface HardeningRollbackResult {
  backup_id: string;
  restored: boolean;
  ssh_verified: boolean;
  forwarding_verified: boolean | null;
  forwarding_delay_ms: number | null;
  summary: string;
  post_audit: SelfHostedAuditReport | null;
}

export type MonitorSamplingState = "baseline_only" | "computed";

export interface ServerProcessStatus {
  unit_name: string;
  active_state: string;
  sub_state: string;
  main_pid: number | null;
  process_uptime_secs: number | null;
  host_uptime_secs: number | null;
  restart_count: number | null;
  inbound_port_listening: boolean | null;
  inbound_protocol_family: string;
}

export interface ServerResourceMetrics {
  host_cpu_percent: number | null;
  host_cpu_cores: number | null;
  load_avg_1m: number | null;
  load_avg_5m: number | null;
  load_avg_15m: number | null;
  process_cpu_percent: number | null;
  host_mem_total_bytes: number | null;
  host_mem_used_bytes: number | null;
  host_mem_available_bytes: number | null;
  host_mem_used_percent: number | null;
  process_rss_bytes: number | null;
  process_memory_current_bytes: number | null;
}

export interface ServerNetworkMetrics {
  scope: string;
  interface_name: string | null;
  rx_bytes_per_sec: number | null;
  tx_bytes_per_sec: number | null;
  rx_bytes_total: number | null;
  tx_bytes_total: number | null;
  delta_window_secs: number | null;
}

export interface ServerConnectionMetrics {
  inbound_port: number;
  inbound_protocol_family: string;
  inbound_tcp_established: number | null;
  inbound_udp_sockets: number | null;
  process_tcp_connections: number | null;
  process_udp_sockets: number | null;
  host_tcp_established: number | null;
  host_udp_sockets: number | null;
  udp_metric_note: string | null;
}

export interface SelfHostedMonitorSample {
  binding_id: string;
  profile_id: string;
  node_tag: string;
  endpoint: SelfHostedEndpoint;
  sampled_at: string;
  sampling_state: MonitorSamplingState;
  delta_window_secs: number | null;
  process: ServerProcessStatus;
  resources: ServerResourceMetrics;
  network: ServerNetworkMetrics;
  connections: ServerConnectionMetrics;
  notes: string[];
}

export type LlmServiceId = "openai" | "claude" | "gemini" | "antigravity";

export type ProbeEndpointOutcome =
  | "ok"
  | "auth_required"
  | "bad_request"
  | "not_found"
  | "method_not_allowed"
  | "rate_limited"
  | "waf_challenge"
  | "geo_blocked"
  | "access_restricted"
  | "server_error_5xx"
  | "dns_error"
  | "tls_error"
  | "connect_error"
  | "timeout"
  | "untested";

export interface EndpointProbeObservation {
  endpoint_id: string;
  label: string;
  host: string;
  is_api: boolean;
  reachable: boolean;
  http_status: number | null;
  latency_ms: number | null;
  outcome: ProbeEndpointOutcome;
  error_kind: string | null;
  checked_at: string;
}

export interface OfficialServiceSnapshot {
  source_ids: string[];
  indicator: string;
  description: string;
  active_incidents: string[];
  affected_components: string[];
  coverage_note: string | null;
  checked_at: string;
}

export type LocalProbeAttribution =
  | "selected_node_verified"
  | "routed_to_other_outbound"
  | "routing_mode_direct"
  | "kernel_not_running"
  | "different_profile_active"
  | "node_isolated"
  | "exit_protection_blocked"
  | "unverified";

export interface LocalServiceProbeSnapshot {
  attribution: LocalProbeAttribution;
  expected_node_tag: string;
  observed_chain: string[];
  routing_mode: string;
  via_tun: boolean;
  exit_protection_mode: string;
  exit_protection_path: string | null;
  endpoints: EndpointProbeObservation[];
  note: string | null;
  checked_at: string;
}

export interface ServerServiceProbeSnapshot {
  ssh_reachable: boolean;
  endpoints: EndpointProbeObservation[];
  note: string | null;
  checked_at: string;
}

export type DiagnosisVerdict =
  | "healthy"
  | "official_incident"
  | "server_egress"
  | "node_link"
  | "local_issue"
  | "uncertain";

export type DiagnosisConfidence = "high" | "medium" | "low";

export interface LlmJointServiceDiagnosis {
  service_id: LlmServiceId;
  service_name: string;
  verdict: DiagnosisVerdict;
  confidence: DiagnosisConfidence;
  summary: string;
  possible_causes: string[];
  suggestions: string[];
  official: OfficialServiceSnapshot;
  server_probe: ServerServiceProbeSnapshot;
  local_probe: LocalServiceProbeSnapshot;
  checked_at: string;
}

export interface DiagnosisServerSummary {
  ssh_reachable: boolean;
  ssh_error: string | null;
  unit_active_state: string | null;
  unit_sub_state: string | null;
  inbound_port_listening: boolean | null;
  inbound_protocol_family: string;
  host_cpu_percent: number | null;
  host_cpu_cores: number | null;
  load_avg_1m: number | null;
  host_mem_used_percent: number | null;
  process_rss_bytes: number | null;
  process_uptime_secs: number | null;
  resource_pressure: boolean;
}

export interface DiagnosisLocalContext {
  kernel_ready: boolean;
  active_profile_matches: boolean;
  routing_mode: string;
  via_tun: boolean;
  node_isolated: boolean;
  exit_protection_mode: string;
  exit_protection_uncertain: boolean;
  selected_in_groups: string[];
}

export interface SelfHostedLlmDiagnosisReport {
  diagnosis_id: string;
  binding_id: string;
  profile_id: string;
  node_tag: string;
  endpoint: SelfHostedEndpoint;
  generated_at: string;
  server: DiagnosisServerSummary;
  local_context: DiagnosisLocalContext;
  services: LlmJointServiceDiagnosis[];
}

export type PatrolHealthStatus =
  | "never_checked"
  | "healthy"
  | "warning"
  | "critical"
  | "offline";

export type PatrolTriggerKind = "manual" | "manual_all" | "scheduled";

export type PatrolAnomalyKind =
  | "ssh_unreachable"
  | "service_inactive"
  | "inbound_not_listening"
  | "critical_security_risk"
  | "security_warning"
  | "cert_expired"
  | "cert_expiring_soon"
  | "cert_fingerprint_drift"
  | "cert_missing"
  | "resource_pressure";

export interface PatrolAnomalySummary {
  key: string;
  kind: PatrolAnomalyKind;
  severity: AuditSeverity;
  title: string;
  detail: string;
}

export interface SelfHostedPatrolPolicy {
  enabled: boolean;
  interval_mins: number;
  disabled_reason: string | null;
  bound_node_tag: string | null;
  bound_endpoint: SelfHostedEndpoint | null;
  bound_ssh: SshTargetConfig | null;
  updated_at: string | null;
  revision: number;
}

export interface PatrolAlertState {
  in_alert_state: boolean;
  active_signature: string | null;
  active_keys: string[];
  active_max_severity: AuditSeverity | null;
  last_notified_signature: string | null;
  last_notified_at: string | null;
}

export interface PatrolHistoryEntry {
  checked_at: string;
  trigger: PatrolTriggerKind;
  health: PatrolHealthStatus;
  sing_box_version: string | null;
  unit_active_state: string | null;
  inbound_port_listening: boolean | null;
  critical_count: number;
  warn_count: number;
  anomaly_keys: string[];
  summary: string;
  error: string | null;
}

export interface SelfHostedPatrolNodeState {
  in_progress: boolean;
  health: PatrolHealthStatus;
  last_checked_at: string | null;
  next_check_at: string | null;
  sing_box_version: string | null;
  binary_path: string | null;
  unit_active_state: string | null;
  inbound_port_listening: boolean | null;
  cert_days_until_expiry: number | null;
  cert_fingerprint_drifted: boolean;
  critical_count: number;
  warn_count: number;
  active_anomalies: PatrolAnomalySummary[];
  last_error: string | null;
  last_trigger: PatrolTriggerKind | null;
  alert_state: PatrolAlertState;
  history: PatrolHistoryEntry[];
}

export type SelfHostedPatrolAlertKind =
  | "anomaly_detected"
  | "anomaly_changed"
  | "recovered";

export interface SelfHostedPatrolAlertEvent {
  event_id: string;
  kind: SelfHostedPatrolAlertKind;
  binding_id: string;
  profile_id: string;
  profile_name: string;
  node_tag: string;
  ssh_label: string;
  health: PatrolHealthStatus;
  title: string;
  detail: string;
  anomaly_keys: string[];
  occurred_at: string;
}

export type RemoteVersionComparison =
  | "behind_baseline"
  | "matches_baseline"
  | "ahead_of_baseline"
  | "prerelease_or_custom"
  | "unknown";

export interface SelfHostedFleetNodeItem {
  binding: SelfHostedNodeRecord;
  profile_name: string;
  profile_exists: boolean;
  is_active_profile: boolean;
  current_node_tag: string | null;
  endpoint_present_in_profile: boolean;
  protocol_supported_for_audit: boolean;
  patrol_policy: SelfHostedPatrolPolicy;
  patrol_state: SelfHostedPatrolNodeState;
  installed_version: string | null;
  version_comparison: RemoteVersionComparison;
}

export interface SelfHostedFleetOverview {
  generated_at: string;
  project_locked_singbox_version: string;
  patrol_all_in_progress: boolean;
  items: SelfHostedFleetNodeItem[];
}

export type PatrolBatchItemOutcome = "succeeded" | "failed" | "skipped";

export interface SelfHostedPatrolAllItemResult {
  binding_id: string;
  profile_id: string;
  node_tag: string;
  outcome: PatrolBatchItemOutcome;
  health: PatrolHealthStatus;
  error: string | null;
}

export interface SelfHostedPatrolAllReport {
  started_at: string;
  finished_at: string;
  total: number;
  succeeded: number;
  failed: number;
  skipped: number;
  results: SelfHostedPatrolAllItemResult[];
}

export type UpgradePlanReadiness =
  | "ready_for_manual_plan"
  | "blocked"
  | "no_upgrade_needed"
  | "downgrade_warning"
  | "audit_required";

export interface UpgradeImpactScope {
  unit_name: string;
  config_mode: string;
  config_path: string;
  co_hosted_inbounds: CoHostedInboundSummary[];
  co_hosted_bindings_count: number;
  restart_required: boolean;
  summary: string;
}

export interface RemoteUpgradeAssessment {
  binding_id: string;
  profile_id: string;
  node_tag: string;
  endpoint: SelfHostedEndpoint;
  assessed_at: string;
  source_audit_id: string | null;
  source_audited_at: string | null;
  audit_stale: boolean;
  execution_supported: boolean;
  execution_disabled_reason: string;
  installed_version_raw: string | null;
  installed_version_parsed: string | null;
  binary_path: string | null;
  project_locked_version: string;
  baseline_is_not_latest_note: string;
  version_comparison: RemoteVersionComparison;
  readiness: UpgradePlanReadiness;
  blockers: string[];
  risks: string[];
  impact_scope: UpgradeImpactScope;
  backup_preparation: string[];
  rollback_preparation: string[];
  verification_steps: string[];
  unverified_items: string[];
}

export type ServiceRouteId = "openai" | "claude" | "gemini" | "antigravity";

export interface ServiceRouteCandidate {
  ref_id: string;
  profile_id: string;
  profile_name: string;
  is_active_profile: boolean;
  tag: string;
  protocol: string;
  server_display: string;
  selectable: boolean;
  unavailable_reason: string | null;
  requires_certificate_probe: boolean;
}

export interface ServiceRouteCandidatesPage {
  catalog_version: number;
  catalog_revision: string;
  total: number;
  next_cursor: number | null;
  items: ServiceRouteCandidate[];
}

export type ServiceRouteAction =
  | { kind: "bind_node"; ref_id: string }
  | { kind: "block_service"; reason: string | null }
  | { kind: "inherit" };

export interface ServiceRoutePreview {
  token: string | null;
  service: ServiceRouteId;
  action: "bind_node" | "block_service" | "inherit";
  catalog_version: number;
  before_summary: string;
  after_summary: string;
  path_preview: string;
  domains: string[];
  excluded_note: string | null;
  overridden_rules: string[];
  reload_required: boolean;
  offline_save_only: boolean;
  direct_risk_warning: string | null;
  blocker_code: string | null;
  blocker_message: string | null;
  conflicts: string[];
  expires_at: string;
}

export interface ServiceRouteItemStatus {
  service: ServiceRouteId;
  domains: string[];
  excluded_note: string | null;
  intent_kind: "inherit" | "fixed_node" | "blocked";
  node_label: string | null;
  profile_id: string | null;
  profile_name: string | null;
  binding_revision: number | null;
  execution_state: string;
  issue_code: string | null;
  issue_message: string | null;
  observed_connections: number;
  last_observed_hosts: string[];
}

export interface ServiceRoutesStatus {
  catalog_version: number;
  store_revision: number;
  routing_mode: RoutingMode;
  active_profile_id: string | null;
  kernel_running: boolean;
  tun_active: boolean;
  kill_switch_active: boolean;
  protection_blocked: boolean;
  protection_reason: string | null;
  pending_recovery: boolean;
  recovery_required: boolean;
  recovery_reason: string | null;
  active_binding_count: number;
  paused_in_direct_count: number;
  services: ServiceRouteItemStatus[];
}

export interface ServiceRouteApplyResult {
  stage: "applied" | "saved_pending_start" | "unchanged";
  reloaded: boolean;
  status: ServiceRoutesStatus;
}

export interface ServiceRouteHostEvidence {
  host: string;
  predicted_rule_outbound: string;
  predicted_global_outbound: string;
  predicted_direct_outbound: string;
  observed_app_connections: number;
  observed_chains: string[];
  status: string;
}

export interface ServiceRouteVerification {
  service: ServiceRouteId;
  catalog_version: number;
  store_revision: number;
  routing_mode: RoutingMode;
  execution_state: string;
  hosts: ServiceRouteHostEvidence[];
  note: string;
}

export type ServiceRouteRecoveryAction = "reconcile" | "block_affected" | "clear_corrupted";
