export type RoutingMode = "rule" | "global" | "direct";

export type KernelState =
  | { status: "stopped" }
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
    }
  | { status: "residual_detected"; detail: string }
  | { status: "error"; message: string };

export interface RouteError {
  stage: string;
  message: string;
  detail: string | null;
  recoverable: boolean;
  rolled_back: boolean;
}

export interface RuntimeSnapshot {
  kernel: KernelState;
  system_proxy: SystemProxyState;
  tun: TunState;
  routing_mode: RoutingMode;
  active_profile_id: string | null;
  active_kernel_id: string | null;
  kernel_ready: boolean;
  traffic_routed: boolean;
  last_error: RouteError | null;
  updated_at: string;
}

export interface SubscriptionUserInfo {
  upload_bytes: number;
  download_bytes: number;
  total_bytes: number;
  expire_timestamp: number | null;
}

export interface ProfileMeta {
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
  source: "homebrew" | "system_path" | "custom_binary";
  added_at: string;
}

export interface ProxyGroupInfo {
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

export interface LogEntry {
  timestamp: string;
  level: string;
  message: string;
}

export interface RuleSetStatus {
  tag: string;
  source_type: string;
  format: string;
  url: string | null;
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

export interface RuleLabTrace {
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

export interface AppSettings {
  mixed_port: number;
  allow_lan: boolean;
  default_test_url: string;
  test_timeout_ms: number;
  auto_start_kernel: boolean;
  auto_restore_on_exit: boolean;
  tun_stack: string;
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
