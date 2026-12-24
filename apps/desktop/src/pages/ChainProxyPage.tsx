import { useEffect, useState } from "react";
import { maskNodeName } from "../api";
import { ChainEditor } from "../components/ChainEditor";
import { tr, useLanguage } from "../interface";
import type { ProfileMeta, RuntimeSnapshot } from "../types";

export default function ChainProxyPage({
  active,
  kernelRunning,
  revision,
  profiles,
  activeProfileId,
  hideIp,
  onApplied,
}: {
  active: boolean;
  kernelRunning: boolean;
  revision: number;
  profiles: ProfileMeta[];
  activeProfileId: string | null;
  hideIp: boolean;
  onApplied: (snapshot: RuntimeSnapshot) => void;
}) {
  useLanguage();
  const fallbackId = activeProfileId ?? profiles[0]?.id ?? null;
  const [selectedId, setSelectedId] = useState<string | null>(fallbackId);

  useEffect(() => {
    if (!selectedId || !profiles.some(p => p.id === selectedId)) {
      setSelectedId(fallbackId);
    }
  }, [fallbackId, profiles, selectedId]);

  useEffect(() => {
    if (activeProfileId) setSelectedId(activeProfileId);
  }, [activeProfileId]);

  const currentId = selectedId ?? fallbackId;

  return (
    <div className="mx-auto max-w-[820px] space-y-4 pb-8 pt-2">
      {profiles.length > 1 && (
        <div className="hig-card flex items-center justify-between gap-3 rounded-[14px] px-4 py-3 text-[13px]">
          <div className="min-w-0">
            <div className="font-medium">{tr("当前配置订阅")}</div>
            <p className="mt-0.5 text-[12px] text-[var(--ds-text-secondary)]">
              {tr("链式代理规则按订阅独立保存，切换下方订阅可分别查看和配置。")}
            </p>
          </div>
          <select
            aria-label={tr("当前配置订阅")}
            value={currentId ?? ""}
            onChange={e => setSelectedId(e.target.value || null)}
            className="pref-field max-w-[260px] shrink-0 truncate"
          >
            {profiles.map(p => {
              const name = maskNodeName(p.name, hideIp);
              const label =
                p.id === activeProfileId
                  ? kernelRunning
                    ? tr("{0}（当前运行）", name)
                    : tr("{0}（当前选用）", name)
                  : name;
              return (
                <option key={p.id} value={p.id}>
                  {label}
                </option>
              );
            })}
          </select>
        </div>
      )}

      <ChainEditor
        active={active}
        revision={revision}
        hideIp={hideIp}
        key={currentId ?? "none"}
        profileId={currentId}
        onApplied={onApplied}
      />
    </div>
  );
}
