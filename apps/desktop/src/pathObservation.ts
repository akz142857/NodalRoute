import type { PathTarget, RuntimeSnapshot, TargetPath } from "./types";

// The panel owns one observation. Remount it on a routing transition, even
// when the user later returns to the original profile. Ignore heartbeats.
export function pathScope(snapshot: RuntimeSnapshot, session: string | null, route: string) {
  const { instance_id, active_profile_id, active_kernel_id, routing_mode, kernel, tun } = snapshot;
  const source = tun.status === "active" ? tun : kernel.status === "running" ? kernel : null;
  const port = source?.mixed_port;
  const iface = tun.status === "active" ? tun.interface_name : null;
  const key = JSON.stringify([instance_id, session, active_profile_id, active_kernel_id,
    source?.profile_id, port, iface, routing_mode, route, snapshot.tun_issue]);
  const generation = Number(route.slice(route.lastIndexOf("/") + 1));
  const validRoute = Number.isSafeInteger(generation) && generation >= 0
    && route === `${instance_id ?? ""}/${generation}`;
  const conflict = (!!route && !validRoute) || (!!source?.profile_id && source.profile_id !== active_profile_id);
  const canReplay = validRoute && !!instance_id && !!session && !!port && !!source?.profile_id
    && !conflict && !snapshot.tun_issue;
  return { key, port, iface, instance: instance_id, route, conflict, canReplay };
}

const hosts = { gpt: "chatgpt.com", claude: "claude.ai", gemini: "gemini.google.com", direct: "www.cloudflare.com" };

// The backend timestamps this request on completion. Bound both ends at
// receipt, never when revisiting a legitimately old observation.
export function matchesObservation(scope: ReturnType<typeof pathScope>, target: PathTarget,
  response: TargetPath, started: number, now = Date.now()) {
  const at = Date.parse(response?.checked_at);
  return !scope.conflict && !!scope.port && response?.port === scope.port && response.tun_interface === scope.iface
    && response.instance_id === (scope.instance ?? "")
    && (!scope.route || scope.route === `${response.instance_id}/${response.route}`)
    && response.path?.host === hosts[target] && at >= started - 5000 && at <= now + 5000
    && Number.isInteger(response.http_status) && response.http_status >= 100 && response.http_status <= 999
    && Number.isSafeInteger(response.latency_ms) && response.latency_ms >= 0
    && Array.isArray(response.path.steps) && response.path.steps.every(step =>
      typeof step?.tag === "string" && ["group", "proxy", "direct", "outbound"].includes(step.kind));
}
