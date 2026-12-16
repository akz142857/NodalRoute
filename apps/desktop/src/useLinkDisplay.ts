import { useEffect, useState } from "react";
import { formatRelativeTime } from "./api";
import { useEvalState } from "./evalStore";
import { tr, useExperience, useLanguage } from "./interface";
import { fresh, linkQuality } from "./quality";
import type { RuntimeSnapshot } from "./types";

// Shared by the overview and tray. A confirmed monitor failure is independent
// of the AI report, including when a new report is still pending.
export function useLinkDisplay(snapshot: RuntimeSnapshot, visible = true) {
  useLanguage();
  const policy = useExperience();
  const { samples, intervalMins, previousReport, running: evaluating, linkCheck, lastError } = useEvalState();
  const [, tick] = useState(0);
  const running = !snapshot.tun_issue && (snapshot.kernel_ready || snapshot.tun.status === "active");
  const viaPort = snapshot.kernel_ready || (snapshot.tun.status === "active" && snapshot.tun.mixed_port != null);
  const now = Date.now();
  const current = running && !lastError && samples[0]?.viaProxy === viaPort && fresh(samples[0], intervalMins, now)
    ? samples[0] : null;
  const check = intervalMins > 0 && snapshot.kernel_ready && snapshot.tun.status === "disabled" ? linkCheck : null;
  const result = linkQuality(policy, current ? samples : [], check?.status);
  useEffect(() => {
    if (!visible || !current) return;
    let timer: number | null = null;
    const refresh = () => tick(n => n + 1);
    const start = () => {
      if (timer === null && !document.hidden) timer = window.setInterval(refresh, 30_000);
    };
    const stop = () => {
      if (timer !== null) {
        clearInterval(timer);
        timer = null;
      }
    };
    const onVisibility = () => {
      if (document.hidden) stop();
      else {
        refresh();
        start();
      }
    };
    start();
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      stop();
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [visible, current]);

  const pending = !current && !lastError && (!!previousReport || evaluating);
  const label = !result.grade && pending ? tr("待更新") : tr(result.label);
  const time = current ? formatRelativeTime(current.generatedAt, now) : "";
  const raw = current && result.grade ? [
    current.endpoints && !current.responses ? tr("检测端点均无响应")
      : current.latency != null && tr("响应 {0} ms", current.latency),
    current.jitter != null && tr("边缘波动 {0} ms", current.jitter),
    time,
  ].filter(Boolean).join(" · ") : "";
  let summary = raw;
  if (result.fault) summary = tr(result.fault);
  else if (!policy.detailed && current && result.grade) {
    const text = current.responses < current.endpoints
      ? current.responses ? tr("部分端点无响应") : tr("检测端点均无响应")
      : result.average != null ? tr("近期加权平均 {0} ms", result.average)
      : result.slow ? tr("响应稍慢")
      : result.variable ? tr("响应有波动") : tr("响应平稳");
    summary = [text, time].join(" · ");
  }
  const details = [tr("链路质量 · {0}", label), result.fault && tr(result.fault),
    result.average != null && !result.fault && tr("最近 {0} 次检测", result.count), raw].filter(Boolean).join("\n");
  return { ...result, running, label, summary, details, sample: policy.detailed ? current?.generatedAt : undefined };
}
