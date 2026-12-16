import React, { useEffect, useState } from "react";
import { useLinkDisplay } from "../useLinkDisplay";
import { tr } from "../interface";
import type { RuntimeSnapshot } from "../types";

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

export function OverviewSignal({ snapshot, visible, heading, children }: {
  snapshot: RuntimeSnapshot;
  visible: boolean;
  heading: string;
  children: React.ReactNode;
}) {
  const { grade, label, tone, running, summary, details, sample } = useLinkDisplay(snapshot, visible);
  const [showCore, setShowCore] = useState(false);
  useEffect(() => { if (!grade) setShowCore(false); }, [grade]);
  const shortHeading = snapshot.kernel_ready && snapshot.tun.status !== "active"
    ? snapshot.traffic_routed ? tr("正在保护网络") : tr("仅内核运行")
    : null;
  const badge = tr("链路质量 · {0}", label);
  return (
    <div className="overview-signal flex min-w-0 flex-1 items-center gap-4" data-grade={grade} data-signal-tone={tone} data-visible={visible || undefined}>
      <button type="button" className="signal-icon" disabled={!grade} aria-pressed={showCore}
        aria-label={grade ? (showCore ? tr("查看最近检测结果") : tr("查看内核信息")) : heading}
        title={grade ? details : undefined}
        onClick={() => setShowCore(v => !v)}>
        <Crystal grade={grade} sample={sample} />
      </button>
      <div className="min-w-0">
        <div className="flex items-center gap-2">
          <h1 className="select-none text-[18px] font-semibold tracking-tight" title={heading}>
            {shortHeading ? <><span className="signal-full">{heading}</span><span className="signal-short">{shortHeading}</span></> : heading}
          </h1>
          {running && <span className="signal-label" aria-live="polite" title={details} aria-label={badge}>{label}</span>}
        </div>
        {summary && !showCore
          ? <p className="mt-0.5 truncate text-[12px] text-[var(--ds-text-secondary)] tabular-nums" title={details}>{summary}</p>
          : children}
      </div>
    </div>
  );
}
