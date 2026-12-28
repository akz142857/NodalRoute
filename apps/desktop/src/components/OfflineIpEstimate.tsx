import { memo, useEffect, useState } from "react";
import { api } from "../api";
import { tr, useLanguage } from "../interface";
import { isOfflineIpOrAsnQuery, normalizeOfflineQuery } from "../offlineIp";

type LookupData = Awaited<ReturnType<typeof api.offlineIpLookup>>;

const MAX_CACHE_ENTRIES = 128;
const lookupCache = new Map<string, LookupData>();

function cacheGet(key: string): { hit: true; data: LookupData } | { hit: false } {
  if (!lookupCache.has(key)) return { hit: false };
  const data = lookupCache.get(key) ?? null;
  lookupCache.delete(key);
  lookupCache.set(key, data);
  return { hit: true, data };
}

function cacheSet(key: string, data: LookupData) {
  lookupCache.delete(key);
  lookupCache.set(key, data);
  if (lookupCache.size > MAX_CACHE_ENTRIES) {
    const oldest = lookupCache.keys().next().value;
    if (oldest !== undefined) lookupCache.delete(oldest);
  }
}

export const OfflineIpEstimate = memo(function OfflineIpEstimate({ query }: { query: string }) {
  useLanguage();
  const value = query.trim();
  const valid = isOfflineIpOrAsnQuery(value);
  const key = valid ? normalizeOfflineQuery(value) : "";
  const [result, setResult] = useState<{ key: string; data: LookupData; failed?: boolean }>();

  useEffect(() => {
    if (!valid || !key) return;
    const cached = cacheGet(key);
    if (cached.hit) {
      setResult({ key, data: cached.data });
      return;
    }
    let active = true;
    const timer = window.setTimeout(() => {
      void api.offlineIpLookup(value).then(data => {
        cacheSet(key, data);
        if (active) setResult({ key, data });
      }).catch(() => {
        if (active) setResult({ key, data: null, failed: true });
      });
    }, 220);
    return () => { active = false; window.clearTimeout(timer); };
  }, [valid, key, value]);

  if (!valid || result?.key !== key) return null;
  const data = result.data;
  return (
    <div
      role="status"
      className="flex flex-wrap items-center gap-x-2 gap-y-1 break-words rounded-lg bg-[var(--ds-surface)] px-2.5 py-2 text-[11.5px] tabular-nums"
    >
      <strong>{tr("离线估计")}</strong>
      {data ? (
        <>
          <span className="min-w-0 break-all">
            {[data.country, data.asn ? "AS" + data.asn : null, data.owner].filter(Boolean).join(" · ")}
          </span>
          <span className="text-[var(--ds-text-secondary)]">DB-IP Lite · {data.month}</span>
        </>
      ) : (
        <span>{result.failed ? tr("离线查询暂不可用") : tr("本地库未收录此地址或 ASN")}</span>
      )}
    </div>
  );
});
