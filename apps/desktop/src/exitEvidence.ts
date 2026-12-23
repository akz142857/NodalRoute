import type {
  AddressFamily,
  DualStackExitObservation,
  EvidenceCoverage,
  ExitEvidenceSummary,
  ObservationTargetKind,
  RpkiValidationState,
  SourceOutcome,
} from "./types";

export function normalizeRpkiState(
  status?: string | null,
  state?: RpkiValidationState | null,
): RpkiValidationState {
  if (state) return state;
  const raw = status?.trim().toLowerCase() ?? "";
  if (raw === "valid") return "valid";
  if (raw === "invalid" || raw === "invalid_asn" || raw === "invalid_length") {
    return "invalid";
  }
  if (raw === "not_found" || raw === "not-found") return "not_found";
  if (raw === "missing_prefix") return "missing_prefix";
  if (raw === "request_failed") return "request_failed";
  return "unknown";
}

export type RpkiLabelKey =
  | "RPKI 有效"
  | "RPKI 无效"
  | "RPKI 未找到 ROA"
  | "缺少前缀（无法校验 RPKI）"
  | "RPKI 查询失败"
  | "RPKI 状态未知";

export function rpkiLabelKey(state: RpkiValidationState): RpkiLabelKey {
  switch (state) {
    case "valid":
      return "RPKI 有效";
    case "invalid":
      return "RPKI 无效";
    case "not_found":
      return "RPKI 未找到 ROA";
    case "missing_prefix":
      return "缺少前缀（无法校验 RPKI）";
    case "request_failed":
      return "RPKI 查询失败";
    case "unknown":
      return "RPKI 状态未知";
  }
}

export function rpkiTone(
  state: RpkiValidationState,
): "green" | "red" | "amber" | "neutral" {
  switch (state) {
    case "valid":
      return "green";
    case "invalid":
      return "red";
    case "request_failed":
      return "amber";
    case "not_found":
    case "missing_prefix":
    case "unknown":
      return "neutral";
  }
}

export type TargetKindLabelKey =
  | "默认探针"
  | "直连对照"
  | "服务实测"
  | "手动查询（不证明实时出口）";

export function targetKindLabelKey(kind: ObservationTargetKind): TargetKindLabelKey {
  switch (kind) {
    case "default_probe":
      return "默认探针";
    case "direct_comparison":
      return "直连对照";
    case "service_host":
      return "服务实测";
    case "manual_query":
      return "手动查询（不证明实时出口）";
  }
}

export type SourceOutcomeLabelKey =
  | "有结果"
  | "明确未命中"
  | "未启用"
  | "不支持"
  | "超时"
  | "限流"
  | "无效响应"
  | "失败";

export function sourceOutcomeLabelKey(outcome: SourceOutcome): SourceOutcomeLabelKey {
  switch (outcome) {
    case "value":
      return "有结果";
    case "explicit_negative":
      return "明确未命中";
    case "disabled":
      return "未启用";
    case "unsupported":
      return "不支持";
    case "timeout":
      return "超时";
    case "rate_limited":
      return "限流";
    case "invalid_response":
      return "无效响应";
    case "failed":
      return "失败";
  }
}

export function addressFamilyLabel(family?: AddressFamily | null): string | null {
  if (family === "ipv4") return "IPv4";
  if (family === "ipv6") return "IPv6";
  return null;
}

export type DualStackNoteKey =
  | "IPv6 未响应（不推断泄露）"
  | "IPv4 未响应（不推断泄露）"
  | "IPv4 / IPv6 均未响应";

export function dualStackNoteKey(note?: string | null): DualStackNoteKey | null {
  switch (note) {
    case "ipv6_unavailable":
      return "IPv6 未响应（不推断泄露）";
    case "ipv4_unavailable":
      return "IPv4 未响应（不推断泄露）";
    case "both_families_unavailable":
      return "IPv4 / IPv6 均未响应";
    default:
      return null;
  }
}

export interface CoverageSummaryParts {
  answered: number;
  total: number;
  timeout: number;
  failed: number;
  disabled: number;
  unsupported: number;
}

export function extractCoverageParts(
  coverage?: EvidenceCoverage | null,
): CoverageSummaryParts | null {
  if (!coverage || coverage.total_sources === 0) return null;
  return {
    answered: coverage.answered_sources,
    total: coverage.total_sources,
    timeout: coverage.timeout_sources,
    failed: coverage.failed_sources,
    disabled: coverage.disabled_sources,
    unsupported: coverage.unsupported_sources,
  };
}

export function hasDualStackData(dual?: DualStackExitObservation | null): boolean {
  return Boolean(dual && (dual.ipv4 || dual.ipv6));
}

export function registrationDiffInfo(evidence?: ExitEvidenceSummary | null): {
  observed: string;
  registered: string;
} | null {
  const loc = evidence?.verdict.location;
  if (
    !loc ||
    loc.registration_differs !== true ||
    !loc.observed_country_code ||
    !loc.registered_country_code
  ) {
    return null;
  }
  return {
    observed: loc.observed_country_code,
    registered: loc.registered_country_code,
  };
}

export function priorRiskUnconfirmedSources(
  evidence?: ExitEvidenceSummary | null,
): string[] | null {
  if (!evidence || evidence.stale) return null;
  const rep = evidence.verdict?.reputation;
  if (!rep?.prior_risk_unconfirmed || rep.has_risk_signal === true) return null;
  return Array.isArray(rep.prior_risk_sources) ? rep.prior_risk_sources : [];
}

export function hasEvidenceConflict(evidence?: ExitEvidenceSummary | null): boolean {
  if (!evidence || evidence.stale || !evidence.verdict) return false;
  const v = evidence.verdict;
  return Boolean(
    v.network_type?.conflict ||
      v.proxy_attribute?.conflict ||
      v.location?.observed_location_conflict ||
      v.reputation?.conflict,
  );
}
