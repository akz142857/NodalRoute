import { tr, useLanguage } from "../interface";
import React from "react";
import type { RuntimeSnapshot } from "../types";
import { NetworkProbePanel, type ProbeSection } from "../components/NetworkProbePanel";
import type { AiServiceId } from "../components/AiServiceDetailView";

interface Props {
  active: boolean;
  visible: boolean;
  hideIp: boolean;
  onToggleHideIp: () => void;
  activeProfileId: string | null;
  initialSection?: ProbeSection;
  initialServiceId?: AiServiceId | null;
  navNonce?: number;
  onSnapshotUpdate: (snap: RuntimeSnapshot) => void;
  onNotify: (msg: string) => void;
}

export const DiagnosticsPage: React.FC<Props> = React.memo(({
  active,
  visible,
  hideIp,
  onToggleHideIp,
  activeProfileId,
  initialSection,
  initialServiceId,
  navNonce,
  onSnapshotUpdate,
  onNotify,
}) => {
  useLanguage();
  return (
    <div className="hig-bento-scope space-y-5 pb-4">
      <div>
        <h1 className="text-[20px] font-semibold tracking-tight">{tr("网络与 AI 环境检测中心")}</h1>
        <p className="mt-0.5 text-[12px] text-[var(--ds-text-secondary)]">
          {tr("5 层实证持续监测：WAF 挑战、商业 IP 风险库、DoH 反解、13 源黑名单/Tor、BGP 拓扑与一键加固")}
        </p>
      </div>

      <NetworkProbePanel
        active={active}
        visible={visible}
        hideIp={hideIp}
        onToggleHideIp={onToggleHideIp}
        activeProfileId={activeProfileId}
        initialSection={initialSection ?? "ai"}
        initialServiceId={initialServiceId ?? null}
        navNonce={navNonce}
        onSnapshotUpdate={onSnapshotUpdate}
        onNotify={onNotify}
      />
    </div>
  );
});
