import { useEffect, useState } from "react";
import { api } from "../api";
import { tr } from "../interface";

export function OfflineIpEstimate({ query }: { query: string }) {
  const value = query.trim();
  const [result, setResult] = useState<{ query: string; data: Awaited<ReturnType<typeof api.offlineIpLookup>>; failed?: boolean }>();
  useEffect(() => {
    if (!value || value.length > 64 || !/^(?:AS\d+|[\da-f:.]*[.:][\da-f:.]*)$/i.test(value)) return;
    let active = true;
    const timer = window.setTimeout(() => {
      void api.offlineIpLookup(value).then(data => {
        if (active) setResult({ query: value, data });
      }).catch(() => {
        if (active) setResult({ query: value, data: null, failed: true });
      });
    }, 250);
    return () => { active = false; window.clearTimeout(timer); };
  }, [value]);
  if (result?.query !== value) return null;
  const data = result.data;
  return <div role="status" className="flex flex-wrap items-center gap-x-2 gap-y-1 break-words rounded-lg bg-[var(--ds-surface)] px-2.5 py-2 text-[11.5px]">
    <strong>{tr("离线估计")}</strong>
    {data ? <>
      <span className="min-w-0 break-all">{[data.country, data.asn ? "AS" + data.asn : null, data.owner].filter(Boolean).join(" · ")}</span>
      <span className="text-[var(--ds-text-secondary)]">DB-IP Lite · {data.month}</span>
    </> : <span>{result.failed ? tr("离线查询暂不可用") : tr("本地库未收录此地址或 ASN")}</span>}
  </div>;
}
