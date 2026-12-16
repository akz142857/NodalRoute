import React, { useEffect, useState } from "react";
import { formatRelativeTime } from "../api";
import { tr, useLanguage } from "../interface";
import type { summarizeLink } from "../quality";
import type { RuntimeSnapshot } from "../types";

const grades = ["未测", "恶劣", "较差", "尚可", "良好", "极佳"] as const;

const Crystal = React.memo(function Crystal({ grade, sample }: { grade: number; sample?: string }) {
  return (
    <>
      <span key={sample} className="signal-orb" aria-hidden="true">
        <span className="signal-glass" />
      </span>
      <svg viewBox="0 0 48 48" aria-hidden="true">
        {[0, 1, 2, 3, 4].map(i => <circle key={i} cx="24" cy="24" r="19"
          className={i < grade ? "lit" : undefined}
          transform={`rotate(${i * 72 - 85} 24 24)`} />)}
      </svg>
    </>
  );
});

export function OverviewSignal({ snapshot, visible, link, intervalMins, heading, children }: {
  link: ReturnType<typeof summarizeLink> | null;
  intervalMins: number;
  snapshot: RuntimeSnapshot;
  visible: boolean;
  heading: string;
  children: React.ReactNode;
}) {
  useLanguage();
  const report = link?.report;
  const [showCore, setShowCore] = useState(false);
  const [, tick] = useState(0);
  const running = snapshot.kernel_ready || snapshot.tun.status === "active";
  const viaPort = snapshot.kernel_ready || (snapshot.tun.status === "active" && snapshot.tun.mixed_port != null);
  const now = Date.now();
  // Allow a scheduled probe to finish. Manual checks expire too.
  const age = now - (link?.sampledAt ?? NaN);
  const grade = running && link && report?.via_proxy === viaPort
    && age >= -5000 && age <= (Math.max(intervalMins, 5) + 1) * 60_000 ? link.grade : null;
  useEffect(() => {
    if (!visible || !grade) return;
    const timer = window.setInterval(() => tick(n => n + 1), 30_000);
    return () => clearInterval(timer);
  }, [visible, grade]);
  useEffect(() => { if (!grade) setShowCore(false); }, [grade]);

  const label = tr(grades[grade ?? 0]);
  const shortHeading = snapshot.kernel_ready && snapshot.tun.status !== "active"
    ? snapshot.traffic_routed ? tr("正在保护网络") : tr("仅内核运行")
    : null;
  const badge = tr("链路质量 · {0}", label);
  const stats = grade && report ? [
    link.endpoints && !link.responses
      ? tr("检测端点均无响应")
      : tr("响应 {0} ms", report.avg_latency_ms),
    report.jitter_ms != null && tr("边缘波动 {0} ms", report.jitter_ms),
    formatRelativeTime(report.generated_at, now),
  ].filter(Boolean).join(" · ") : "";
  return (
    <div className="overview-signal flex min-w-0 flex-1 items-center gap-4" data-grade={grade ?? 0} data-visible={visible || undefined}>
      <button type="button" className="signal-icon" disabled={!grade} aria-pressed={showCore}
        aria-label={grade ? (showCore ? tr("查看最近检测结果") : tr("查看内核信息")) : heading}
        title={grade ? (showCore ? stats : tr("查看内核信息")) : undefined}
        onClick={() => setShowCore(v => !v)}>
        <Crystal grade={grade ?? 0} sample={report?.generated_at} />
      </button>
      <div className="min-w-0">
        <div className="flex items-center gap-2">
          <h1 className="select-none text-[18px] font-semibold tracking-tight" title={heading}>
            {shortHeading ? <><span className="signal-full">{heading}</span><span className="signal-short">{shortHeading}</span></> : heading}
          </h1>
          {running && <span className="signal-label" aria-live="polite" title={badge} aria-label={badge}>{label}</span>}
        </div>
        {stats && !showCore
          ? <p className="mt-0.5 truncate text-[12px] text-[var(--ds-text-secondary)] tabular-nums" title={stats}>{stats}</p>
          : children}
      </div>
    </div>
  );
}
