const IPV4_PART = /^(?:0|[1-9]\d{0,2})$/;
const IPV6_GROUP = /^[\da-f]{1,4}$/i;
const ASN_QUERY = /^AS(\d{1,10})$/i;

export function isValidIpv4(value: string): boolean {
  const parts = value.split(".");
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (!IPV4_PART.test(part) || Number(part) > 255) return false;
  }
  return true;
}

export function isValidIpv6(value: string): boolean {
  if (!value.includes(":") || value.length > 45) return false;
  if (value.startsWith(":") && !value.startsWith("::")) return false;
  if (value.endsWith(":") && !value.endsWith("::")) return false;
  const halves = value.split("::");
  if (halves.length > 2) return false;
  const compressed = halves.length === 2;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves[1] ? halves[1].split(":") : [];

  const tail = compressed ? right : left;
  let embeddedIpv4 = false;
  if (tail.length > 0 && tail[tail.length - 1].includes(".")) {
    if (!isValidIpv4(tail[tail.length - 1])) return false;
    tail.pop();
    embeddedIpv4 = true;
  }

  for (const group of left) {
    if (!IPV6_GROUP.test(group)) return false;
  }
  for (const group of right) {
    if (!IPV6_GROUP.test(group)) return false;
  }

  const groupCount = left.length + right.length + (embeddedIpv4 ? 2 : 0);
  return compressed ? groupCount < 8 : groupCount === 8;
}

export function isOfflineIpOrAsnQuery(raw: string): boolean {
  const value = raw.trim();
  if (!value || value.length > 64) return false;
  const asn = ASN_QUERY.exec(value);
  if (asn) {
    const num = Number(asn[1]);
    return Number.isInteger(num) && num >= 0 && num <= 0xffffffff;
  }
  if (value.includes(":")) return isValidIpv6(value);
  return isValidIpv4(value);
}

export function normalizeOfflineQuery(raw: string): string {
  const value = raw.trim();
  if (/^AS\d+$/i.test(value)) return "AS" + value.slice(2);
  return value.toLowerCase();
}

export type RuleFailureDescriptor =
  | { kind: "certificate" | "invalid" | "too_large" | "storage" | "timeout" | "network" }
  | { kind: "http"; status: string };

export function parseRuleFailure(code: string): RuleFailureDescriptor {
  switch (code) {
    case "certificate":
    case "invalid":
    case "too_large":
    case "storage":
    case "timeout":
      return { kind: code };
    default: {
      const match = /^http_(\d{3})$/.exec(code);
      if (match) {
        const status = Number(match[1]);
        if (status >= 100 && status <= 599) {
          return { kind: "http", status: match[1] };
        }
      }
      return { kind: "network" };
    }
  }
}

export function formatRuleSize(bytes: number): string | null {
  if (!Number.isFinite(bytes) || bytes <= 0) return null;
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb >= 100 ? kb.toFixed(0) : kb.toFixed(1)} KB`;
  return `${(kb / 1024).toFixed(1)} MB`;
}
