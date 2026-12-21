import { useEffect, useState } from "react";
import { formatRelativeTime } from "./api";
import { refreshEvalStateFromBackend, useEvalState } from "./evalStore";
import { tr, useExperience, useLanguage } from "./interface";
import { linkExpiry, linkState, linkQuality, nextLinkTickMs } from "./quality";
import { tunWarning } from "./runtime";
import type { RuntimeSnapshot } from "./types";

export function useLinkClock(visible: boolean, health: ReturnType<typeof useEvalState>["linkHealth"], state: string, expires: number) {
  const [, tick] = useState(0);
  useEffect(() => {
    if (!visible || !expires) return;
    let timer: number | undefined;
    const schedule = () => {
      window.clearTimeout(timer);
      if (document.hidden) return;
      const delay = nextLinkTickMs(health, state, Date.now(), expires);
      if (delay > 0) {
        timer = window.setTimeout(() => {
          tick(n => n + 1);
          schedule();
        }, delay);
      }
    };
    const onVisibility = () => {
      if (!document.hidden) {
        tick(n => n + 1);
        schedule();
      } else {
        window.clearTimeout(timer);
      }
    };
    schedule();
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [visible, health, state, expires]);
}

export function useLinkComparison(snapshot: RuntimeSnapshot, visible = true) {
  const { linkHealth: health, linkEnabled, instance, linkCheck } = useEvalState();
  const now = Date.now();
  const state = linkState(snapshot, linkEnabled, health, now, instance);
  const expires = health && state === health.condition ? linkExpiry(health) : 0;
  // Comparison text has no relative-time seconds; only wake on expiry.
  useLinkClock(visible, health, state === "healthy" ? "comparison" : state, expires);
  const tun = snapshot.tun.status === "active";
  const direct = snapshot.routing_mode === "direct";
  return expires && state !== "unknown" && !tun && !direct ? linkCheck : null;
}

export function useLinkDisplay(snapshot: RuntimeSnapshot, visible = true) {
  useLanguage();
  const policy = useExperience();
  const { linkHealth: health, linkEnabled, instance, linkCheck } = useEvalState();
  const now = Date.now();
  const state = linkState(snapshot, linkEnabled, health, now, instance);
  const expires = health && state === health.condition ? linkExpiry(health) : 0;
  useLinkClock(visible, health, state, expires);
  // Recover a missed event once per stale sample. Rust owns probe scheduling.
  useEffect(() => {
    if (visible && state === "expired" && !document.hidden) void refreshEvalStateFromBackend();
  }, [visible, state, health?.checked_at]);

  const direct = snapshot.routing_mode === "direct";
  const tun = snapshot.tun.status === "active";
  const scope = direct ? tr("直连线路") : snapshot.routing_mode === "rule" ? tr("分流代理") : tr("全局代理");
  const route = tun ? "TUN · " + scope : scope;
  // Missing measurements say nothing about connectivity. Keep the runtime
  // heading and mode, without showing an old grade, warning, or latency.
  const noMeasurement = state === "expired" || state === "unknown";
  const fault = state === "tun_error" ? tunWarning(snapshot) || tr("TUN 待清理")
    : state === "core_error" ? tr("请检查内核和当前配置")
    : state === "takeover_error" ? tr("请检查系统代理设置")
    : state === "port_unavailable" ? tr("代理端口无响应")
    : state === "failed" ? tr("多个测试站点连续无响应") : null;
  const samples = state === "healthy" && health ? health.samples : [];
  const quality = linkQuality(policy, samples);
  const grade = fault ? 1 : quality.grade;
  const label = state === "checking" ? tr("正在检测")
    : state === "disabled" ? tr("监测已关闭")
    : state === "takeover_error" ? tr("接管异常")
    : tr(policy.labels[grade]);
  const time = health ? formatRelativeTime(health.checked_at, now) : "";
  const sample = samples[0];
  const raw = sample ? [tr("响应 {0} ms", sample.latency_ms),
    sample.variation_ms != null && tr("响应波动 {0} ms", sample.variation_ms), time].filter(Boolean).join(" · ") : "";
  let summary = "";
  if (fault) summary = fault;
  else if (snapshot.kernel.status === "waiting_for_port") summary = tr("端口可用后会自动重试，无需修改设置。");
  else if (state === "checking") summary = tun
    ? tr("{0} · 正在检测线路质量…", route) : tr("正在确认当前线路…");
  else if (noMeasurement) summary = route;
  else if (state === "direct_only") summary = tr("仅确认直连，尚未核实代理线路");
  else if (state === "unverified") summary = tr("测试站点有响应，未能核实出口");
  else if (sample) {
    const daily = sample.partial ? tr("仅部分站点通过检测")
      : quality.average != null ? tr("近期加权平均 {0} ms", quality.average)
      : tr("响应 {0} ms", sample.latency_ms);
    summary = [route, policy.detailed ? raw : daily + " · " + time].join(" · ");
  }
  const details = noMeasurement ? route : [tr("链路质量 · {0}", label), sample ? [route, health?.host].join(" · ") : summary,
    sample?.partial && tr("仅部分站点通过检测"), quality.average != null && tr("最近 {0} 次检测", quality.count),
    raw, sample && tr("仅反映实测线路，不代表所有服务。")].filter(Boolean).join("\n");
  const comparison = expires && state !== "unknown" && !tun && !direct ? linkCheck : null;
  return { grade, tone: policy.tones[grade], label, summary, details, comparison, state,
    fault: !!fault, showQuality: state !== "standby" && !noMeasurement,
    sample: sample ? health?.checked_at : undefined };
}
