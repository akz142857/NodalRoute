import React, { useEffect, useState } from "react";
import { useLinkDisplay } from "../useLinkDisplay";
import { runtimeTitle } from "../runtime";
import { tr } from "../interface";
import type { RuntimeSnapshot } from "../types";

const Crystal = React.memo(function Crystal({ grade, sample }: { grade: number; sample?: string }) {
  return (
    <>
      <span className="signal-lamps" aria-hidden="true">
        <svg viewBox="0 0 48 48">
          {[0, 1, 2, 3, 4].map(i => <circle key={i} cx="24" cy="24" r="19"
            className={i < grade ? "lit" : undefined}
            transform={`rotate(${i * 72 - 85} 24 24)`} />)}
        </svg>
      </span>
      <span className="signal-glass" aria-hidden="true">
        <span key={sample} className="signal-tide" />
      </span>
    </>
  );
});

export const OverviewSignal = React.memo(function OverviewSignal({
  snapshot,
  visible,
  animate = visible,
  onGoDoctor,
  children,
}: {
  snapshot: RuntimeSnapshot;
  visible: boolean;
  animate?: boolean;
  onGoDoctor: () => void;
  children: React.ReactNode;
}) {
  const { grade, label, tone, showQuality, summary, details, sample, fault, state } = useLinkDisplay(snapshot, visible);
  const [showCore, setShowCore] = useState(false);
  useEffect(() => { if (!grade || fault) setShowCore(false); }, [grade, fault]);
  const direct = snapshot.routing_mode === "direct";
  const managedCore = snapshot.kernel_ready && snapshot.tun.status !== "active" && !fault;
  const protecting = managedCore && snapshot.traffic_routed && !direct && state === "healthy";
  const heading = state === "standby" ? tr("NodalRoute 待机中")
    : state === "takeover_error" ? tr("系统代理异常")
    : state === "port_unavailable" ? tr("内核运行异常")
    : state === "failed" ? (direct ? tr("直连测试失败") : tr("线路测试失败"))
    : snapshot.tun.status === "active" && !fault && direct ? tr("TUN · 全局直连")
    : snapshot.tun.status === "active" || fault || !snapshot.kernel_ready ? runtimeTitle(snapshot)
    : !snapshot.traffic_routed ? tr("内核就绪 · 未接管")
    : direct ? tr("全局直连中")
    : protecting ? tr("NodalRoute 正在保护网络") : tr("系统代理已接管");
  const shortHeading = protecting ? tr("正在保护网络")
    : managedCore && !snapshot.traffic_routed ? tr("仅内核运行") : null;
  const badge = tr("链路质量 · {0}", label);
  return (
    <div className="overview-signal flex min-w-0 flex-1 items-center gap-4" data-grade={grade} data-state={state} data-signal-tone={tone} data-visible={animate || undefined}>
      <button type="button" className="signal-icon" disabled={!grade} aria-pressed={fault ? undefined : showCore}
        aria-label={fault ? tr("打开网络医生") : grade ? (showCore ? tr("查看最近检测结果") : tr("查看内核信息")) : heading}
        title={fault ? details + "\n" + tr("打开网络医生") : showQuality ? details : undefined}
        onClick={fault ? onGoDoctor : () => setShowCore(v => !v)}>
        <Crystal grade={grade} sample={sample} />
      </button>
      <div className="min-w-0">
        <div className="flex items-center gap-2">
          <h1 className="select-none text-[18px] font-semibold tracking-tight" title={heading}>
            {shortHeading ? <><span className="signal-full">{heading}</span><span className="signal-short">{shortHeading}</span></> : heading}
          </h1>
          {showQuality && <span className="signal-label" aria-live="polite" title={details} aria-label={badge}>{label}</span>}
        </div>
        {summary && (!showCore || fault)
          ? <div className="mt-0.5 flex min-w-0 items-center gap-2 text-[12px] text-[var(--ds-text-secondary)] tabular-nums">
              <p className="min-w-0 truncate" title={details}>{summary}</p>
              {fault && (
                <button type="button" className="shrink-0 whitespace-nowrap font-medium text-[var(--ds-accent)] hover:underline" onClick={onGoDoctor}>
                  {tr("网络医生")} ›
                </button>
              )}
            </div>
          : children}
      </div>
    </div>
  );
});
