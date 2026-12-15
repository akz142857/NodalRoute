import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  AppSettings,
  CompilationOutput,
  ConnectionsSnapshot,
  DoctorReport,
  KernelVersionRecord,
  LogEntry,
  NetworkServiceProxy,
  OverrideLayer,
  ProfileMeta,
  ProxiesSnapshot,
  RoutingMode,
  RuleLabInput,
  RuleLabTrace,
  RuleSetStatus,
  RuntimeSnapshot,
  TunComponentStatus,
} from "./types";

export type TelemetryEvent =
  | { kind: "traffic"; up: number; down: number }
  | { kind: "log"; entry: LogEntry };

export const api = {
  getSnapshot: () => invoke<RuntimeSnapshot>("get_snapshot"),
  onSnapshot: (cb: (s: RuntimeSnapshot) => void): Promise<UnlistenFn> =>
    listen<RuntimeSnapshot>("nodalroute://snapshot", (e) => cb(e.payload)),
  onTelemetry: (cb: (e: TelemetryEvent) => void): Promise<UnlistenFn> =>
    listen<TelemetryEvent>("nodalroute://telemetry", (e) => cb(e.payload)),

  listProfiles: () => invoke<ProfileMeta[]>("list_profiles"),
  importProfileText: (name: string, rawContent: string) =>
    invoke<ProfileMeta>("import_profile_text", { name, rawContent }),
  importProfileUrl: (name: string, url: string, useLocalProxy: boolean) =>
    invoke<ProfileMeta>("import_profile_url", { name, url, useLocalProxy }),
  refreshSubscription: (profileId: string, useLocalProxy: boolean) =>
    invoke<CompilationOutput>("refresh_subscription", { profileId, useLocalProxy }),

  listOverrides: () => invoke<OverrideLayer[]>("list_overrides"),
  saveOverride: (layer: OverrideLayer) =>
    invoke<OverrideLayer[]>("save_override", { layer }),
  deleteOverride: (id: string) => invoke<OverrideLayer[]>("delete_override", { id }),
  previewCompile: (profileId: string) =>
    invoke<CompilationOutput>("preview_compile", { profileId }),
  getProfileRaw: (profileId: string) =>
    invoke<string>("get_profile_raw", { profileId }),
  saveProfileRaw: (profileId: string, rawContent: string) =>
    invoke<ProfileMeta>("save_profile_raw", { profileId, rawContent }),
  updateProfileInfo: (profileId: string, name: string, remoteUrl: string | null) =>
    invoke<ProfileMeta>("update_profile_info", { profileId, name, remoteUrl }),
  deleteProfile: (profileId: string) =>
    invoke<void>("delete_profile", { profileId }),

  listKernels: () => invoke<KernelVersionRecord[]>("list_kernels"),
  registerKernel: (
    name: string,
    path: string,
    source: "homebrew" | "system_path" | "custom_binary",
  ) => invoke<KernelVersionRecord>("register_kernel", { name, path, source }),
  switchKernel: (kernelId: string) => invoke<void>("switch_kernel", { kernelId }),
  rollbackKernel: () => invoke<string>("rollback_kernel"),

  startProfile: (profileId: string) =>
    invoke<RuntimeSnapshot>("start_profile", { profileId }),
  stopKernel: () => invoke<RuntimeSnapshot>("stop_kernel"),

  enableSystemProxy: (services: string[]) =>
    invoke<RuntimeSnapshot>("enable_system_proxy", { services }),
  disableSystemProxy: () =>
    invoke<[RuntimeSnapshot, unknown]>("disable_system_proxy"),
  panicReset: () => invoke<RuntimeSnapshot>("panic_reset"),
  listNetworkServices: () => invoke<NetworkServiceProxy[]>("list_network_services"),

  tunStatus: () => invoke<TunComponentStatus>("tun_status"),
  enableTun: () => invoke<RuntimeSnapshot>("enable_tun"),
  disableTun: () => invoke<RuntimeSnapshot>("disable_tun"),
  uninstallTun: () => invoke<RuntimeSnapshot>("uninstall_tun"),

  getProxies: () => invoke<ProxiesSnapshot>("get_proxies"),
  selectProxy: (group: string, node: string) =>
    invoke<void>("select_proxy", { group, node }),
  testProxyDelay: (name: string) => invoke<number>("test_proxy_delay", { name }),

  getConnections: () => invoke<ConnectionsSnapshot>("get_connections"),
  closeConnection: (id: string) => invoke<void>("close_connection", { id }),
  setRoutingMode: (mode: RoutingMode) =>
    invoke<RuntimeSnapshot>("set_routing_mode", { mode }),
  getRecentLogs: () => invoke<LogEntry[]>("get_recent_logs"),

  inspectRuleSets: (profileId: string) =>
    invoke<RuleSetStatus[]>("inspect_rule_sets", { profileId }),
  simulateRuleLab: (profileId: string, input: RuleLabInput) =>
    invoke<RuleLabTrace>("simulate_rule_lab", { profileId, input }),

  runDoctor: () => invoke<DoctorReport>("run_doctor"),
  exportDiagnostics: () => invoke<unknown>("export_redacted_diagnostics"),
  getSettings: () => invoke<AppSettings>("get_settings"),
  updateSettings: (settings: AppSettings) =>
    invoke<AppSettings>("update_settings", { settings }),
  importClashPartyDir: (dirPath: string) =>
    invoke<[number, number]>("import_clash_party_dir", { dirPath }),
};

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatError(err: unknown): string {
  if (typeof err === "object" && err !== null && "message" in err) {
    const e = err as { stage?: string; message: string; detail?: string; rolled_back?: boolean };
    const rb = e.rolled_back ? " (已自动回滚至上一可用版)" : "";
    const detail = e.detail ? `\n${e.detail}` : "";
    return `[${e.stage ?? "Error"}] ${e.message}${rb}${detail}`;
  }
  return String(err);
}
