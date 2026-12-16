import { tr } from "./interface";
import { useCallback, useEffect, useState } from "react";
import type { AiServiceReadiness, ProxyConflict, RuntimeSnapshot } from "./types";

export const routingModes = [
  ["rule", "规则分流", "按配置和覆写规则选择出口。可在「分流覆写」中查看顺序和规则集。"],
  ["global", "全局代理", "默认使用全局代理策略组，保留局域网等优先规则。"],
  ["direct", "全局直连", "通过内核直连目标，保留系统代理接管。"],
] as const;

// An HTTP response proves reachability, not account or API access.
export function serviceStatus(service: AiServiceReadiness): { text: string; tone: "amber" | "green" | "red" | "neutral" } {
  const endpoints = service.endpoints;
  if (endpoints.some(e => e.geo_blocked)) return { text: tr("区域受限"), tone: "red" };
  if (service.cf_challenged) return { text: tr("需要验证"), tone: "amber" };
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
  const accept = useCallback((next: RuntimeSnapshot) => {
    update(previous => {
      // Invariant I30: Reset revision monotonicity cleanly when backend instance_id changes.
      if (previous.instance_id && next.instance_id && previous.instance_id !== next.instance_id) {
        return next;
      }
      return previous.revision > next.revision ? previous : next;
    });
  }, []);
  return [snapshot, accept] as const;
}

export function runningSession(snapshot: RuntimeSnapshot) {
  return snapshot.kernel.status === "running" && snapshot.kernel_ready
    ? `${snapshot.kernel.pid}/${snapshot.kernel.started_at}`
    : null;
}

export function runtimeTitle(snapshot: RuntimeSnapshot) {
  if (snapshot.tun.status === "active") return tr("TUN 已启动");
  if (snapshot.tun.status === "installing") return tr("正在准备 TUN…");
  switch (snapshot.kernel.status) {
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
function readPrivacy() {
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
