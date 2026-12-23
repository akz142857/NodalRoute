import type { IpGeoSummary } from "./types";

export type IpTypeCategory =
  | "tor"
  | "proxy"
  | "conflict"
  | "hosting"
  | "residential"
  | "unconfirmed"
  | "unknown";

export type GeoHostingLabelKey =
  | "机房 / 数据中心"
  | "未标为机房（类型待确认）"
  | "类型未知";

/**
 * Maps a raw GeoIP `is_hosting` tri-state flag into an unambiguous UI label key.
 * - `true`: confirmed hosting/datacenter
 * - `false`: explicitly not marked as hosting, never promoted to residential
 * - `null` / `undefined` / missing geo: unknown (never falls back to "非机房")
 */
export function geoHostingLabelKey(
  geo?: Pick<IpGeoSummary, "is_hosting"> | null,
): GeoHostingLabelKey {
  if (geo?.is_hosting === true) return "机房 / 数据中心";
  if (geo?.is_hosting === false) return "未标为机房（类型待确认）";
  return "类型未知";
}

/**
 * Classifies a backend `ip_type` string into an explicit category without substring
 * collisions (e.g., "未标为机房（类型待确认）" must not match hosting, and
 * "类型冲突（机房 / 住宅）" or "待确认（未证实住宅）" must not match residential).
 */
export function classifyIpTypeCategory(ipType?: string | null): IpTypeCategory {
  const raw = ipType?.trim() ?? "";
  if (!raw || raw === "-" || raw === "类型未知" || raw === "未知类型") {
    return "unknown";
  }
  if (raw.includes("Tor")) {
    return "tor";
  }
  if (
    raw === "VPN / 公开代理" ||
    raw === "公开代理 / VPN" ||
    raw.startsWith("代理 / ")
  ) {
    return "proxy";
  }
  if (raw.includes("冲突")) {
    return "conflict";
  }
  if (
    raw === "未标为机房（类型待确认）" ||
    raw === "待确认（未证实住宅）" ||
    raw === "ISP（住宅属性未确认）" ||
    raw === "待确认" ||
    raw.includes("未标为机房") ||
    raw.includes("未证实住宅") ||
    raw.includes("住宅属性未确认")
  ) {
    return "unconfirmed";
  }
  if (
    raw === "机房 / 数据中心" ||
    raw.startsWith("机房 / ") ||
    raw === "机房" ||
    raw.toLowerCase() === "hosting"
  ) {
    return "hosting";
  }
  if (
    raw === "住宅 / 宽带 ISP" ||
    raw.startsWith("住宅 / ") ||
    raw.toLowerCase() === "residential"
  ) {
    return "residential";
  }
  return "unknown";
}

export function isHostingOrRiskType(ipType?: string | null): boolean {
  const cat = classifyIpTypeCategory(ipType);
  return cat === "hosting" || cat === "proxy" || cat === "tor" || cat === "conflict";
}

export function ipTypeTone(
  ipType?: string | null,
): "green" | "amber" | "red" | "neutral" {
  switch (classifyIpTypeCategory(ipType)) {
    case "residential":
      return "green";
    case "hosting":
    case "conflict":
      return "amber";
    case "proxy":
    case "tor":
      return "red";
    case "unconfirmed":
    case "unknown":
      return "neutral";
  }
}

export function proxyDetectionState(
  ipType?: string | null,
): "detected" | "not_detected" | "unknown" {
  const cat = classifyIpTypeCategory(ipType);
  if (cat === "proxy") return "detected";
  // A network type alone cannot prove that proxy checks ran.
  return "unknown";
}
