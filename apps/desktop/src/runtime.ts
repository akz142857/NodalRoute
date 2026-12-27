import { snapshotOrder } from "./snapshotOrder";
import { tr } from "./interface";
import { useCallback, useEffect, useState } from "react";
import type { AiServiceReadiness, ProxyConflict, RuntimeSnapshot, TailscaleStatusReport } from "./types";

export const routingModes = [
  ["rule", "规则分流", "按配置和覆写规则选择出口。可在「分流覆写」中查看顺序和规则集。"],
  ["global", "全局代理", "默认使用全局代理策略组，保留局域网等优先规则。"],
  ["direct", "全局直连", "进入内核的连接直接访问目标，系统代理和 TUN 开关保持不变。"],
] as const;

export function serviceRouteSummary(snapshot: RuntimeSnapshot): string {
  const n = snapshot.service_route_count;
  if (!n) return "";
  if (snapshot.tun.status === "active") {
    return snapshot.tun_proxy_ready && !snapshot.tun_issue
      ? tr("TUN · {0} 项服务策略，变更仅可预览", n)
      : tr("TUN · {0} 项服务策略待核实", n);
  }
  if (!snapshot.kernel_ready) return tr("已保存 {0} 项服务策略", n);
  return snapshot.routing_mode === "direct"
    ? tr("直连期间阻止 {0} 项服务", n)
    : tr("{0} 项服务例外 · 直连时将阻止", n);
}

// An HTTP response proves reachability, not account or API access.
export function serviceStatus(service: AiServiceReadiness): { text: string; tone: "amber" | "green" | "red" | "neutral" } {
  const endpoints = service.endpoints;
  if (endpoints.some(e => e.geo_blocked)) return { text: tr("区域受限"), tone: "red" };
  if (service.cf_challenged) {
    const challenged = endpoints.filter(e => e.cf_mitigated != null);
    const webOnly = service.id === "claude" && challenged.length === 1
      && challenged[0].host === "claude.ai" && challenged[0].name === "Claude Web";
    return { text: webOnly ? tr("网页探测需验证") : tr("需要验证"), tone: "amber" };
  }
  if (!endpoints.length) return { text: tr("待检测"), tone: "neutral" };
  if (!endpoints.some(e => e.reachable)) return { text: tr("无响应"), tone: "red" };
  if (service.region_supported === false) return { text: tr("地区不支持"), tone: "amber" };
  if (endpoints.some(e => !e.reachable)) return { text: tr("部分响应"), tone: "amber" };
  if (endpoints.some(e => e.status_code != null && e.status_code >= 500)) return { text: tr("服务异常"), tone: "amber" };
  if (endpoints.some(e => e.status_code === 403 || e.status_code === 429)) return { text: tr("请求受限"), tone: "amber" };
  return { text: tr("有响应"), tone: "green" };
}

const initial: RuntimeSnapshot = {
  revision: 0,
  kernel: { status: "stopped" },
  system_proxy: { status: "disabled" },
  tun: { status: "disabled" },
  routing_mode: "rule",
  active_profile_id: null,
  active_kernel_id: null,
  kernel_ready: false,
  traffic_routed: false,
  last_error: null,
  updated_at: "",
};

export function useRuntimeSnapshot() {
  const [snapshot, update] = useState(initial);
  const [acceptRevision] = useState(snapshotOrder);
  const accept = useCallback((next: RuntimeSnapshot) => {
    if (acceptRevision(next)) update(next);
  }, [acceptRevision]);
  return [snapshot, accept] as const;
}

// A missed control probe suspends IPC requests but does not start a new
// process. Keep the graph until the actual kernel or TUN session changes.
export function telemetrySession(snapshot: RuntimeSnapshot) {
  const tun = snapshot.tun;
  if (tun.status === "active") {
    return tun.mixed_port
      ? `tun/${tun.pid}/${tun.interface_name}/${tun.mixed_port}`
      : null;
  }
  return snapshot.kernel.status === "running" && snapshot.kernel_ready
    ? `${snapshot.kernel.pid}/${snapshot.kernel.started_at}`
    : null;
}

export function runningSession(snapshot: RuntimeSnapshot) {
  if (snapshot.tun.status === "active" && !snapshot.tun_proxy_ready) return null;
  return telemetrySession(snapshot);
}

export function tailscaleStateLabel(report: TailscaleStatusReport) {
  if (report.error) return tr("状态未知");
  return report.backend_state === "Stopped" ? tr("已停止") : report.backend_state;
}

export function tunWarning(snapshot: RuntimeSnapshot) {
  switch (snapshot.tun_issue) {
    case "identity": return tr("无法确认当前 TUN 进程，正在重新检查。");
    case "interface": return tr("未检测到原虚拟网卡，本机代理端口仍可用。");
    case "unresponsive": return tr("TUN 控制接口或本机代理端口未响应，请检查 TUN。");
  }
}

export function runtimeTitle(snapshot: RuntimeSnapshot) {
  if (snapshot.tun_issue) return tr("TUN 连接异常");
  if (snapshot.tun.status === "active") return tr("TUN 已启动");
  if (snapshot.tun.status === "residual_detected") return tr("TUN 待清理");
  if (snapshot.tun.status === "installing") return tr("正在准备 TUN…");
  switch (snapshot.kernel.status) {
    case "waiting_for_port": return tr("正在等待端口 {0} 释放", snapshot.kernel.port);
    case "validating": return tr("正在校验配置…");
    case "starting": return tr("正在启动内核…");
    case "rolling_back": return tr("正在恢复上次配置…");
    case "error": return tr("内核运行异常");
    case "running": return snapshot.traffic_routed ? tr("系统代理已接管") : tr("内核就绪 · 未接管");
    default: return tr("NodalRoute 待机");
  }
}

// A changed bypass list or missing interface alone doesn't imply another proxy.
export function proxyChangeSummary(changes: ProxyConflict[]) {
  const service = changes[0]?.service_name.trim();
  const network = service && changes.every(change => change.service_id === changes[0].service_id)
    ? service : null;
  if (changes.some(change =>
    ["http_proxy", "https_proxy", "socks_proxy", "pac_proxy"].includes(change.field) &&
    change.current_value.startsWith("on:")
  )) {
    return network ? tr("{0} 已切换到其他代理，当前设置已保留。", network) : tr("检测到其他代理，当前设置已保留。");
  }
  if (changes.length && changes.every(change => change.field === "network_service")) {
    return network ? tr("{0} 暂时不可用，代理设置未更改。", network) : tr("原网络服务暂时不可用，代理设置未更改。");
  }
  return tr("系统代理设置已更改，NodalRoute 已保留当前设置。");
}

export function recoveryMessage(snapshot: RuntimeSnapshot) {
  if (snapshot.system_proxy.status === "conflict") return proxyChangeSummary(snapshot.system_proxy.conflicts);
  if (snapshot.system_proxy.status === "disabled") return tr("系统代理已关闭或恢复");
  return tr("请检查系统代理状态");
}

const privacyKey = "nodalroute_hide_ip";
export function readPrivacy() {
  try {
    return localStorage.getItem(privacyKey) === "1";
  } catch {
    return true;
  }
}

export function useIpPrivacy() {
  const [hidden, setHidden] = useState(readPrivacy);
  useEffect(() => {
    const sync = () => setHidden(readPrivacy());
    window.addEventListener("storage", sync);
    window.addEventListener("focus", sync);
    return () => {
      window.removeEventListener("storage", sync);
      window.removeEventListener("focus", sync);
    };
  }, []);
  const toggle = useCallback(() => {
    const next = !hidden;
    setHidden(next);
    try {
      localStorage.setItem(privacyKey, next ? "1" : "0");
    } catch {
      // Keep the preference in memory when storage is unavailable.
    }
  }, [hidden]);
  return [hidden, toggle] as const;
}
