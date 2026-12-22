export function maskIp(ip: string | null | undefined, hidden: boolean): string {
  if (!ip) return "-";
  if (!hidden) return ip;
  if (ip.includes(".")) {
    const parts = ip.split(".");
    if (parts.length === 4) return `${parts[0]}.${parts[1]}.*.*`;
  }
  if (ip.includes(":")) {
    const parts = ip.split(":");
    return `${parts.slice(0, 2).join(":")}::****`;
  }
  return "***";
}

// Match addresses inside imported labels as well as plain IP node names.
export function containsAddress(text: string): boolean {
  return /(?:\d{1,3}\.){3}\d{1,3}/.test(text) || /(?:[\da-f]{0,4}:){2}/i.test(text);
}

export function maskNodeName(name: string, hidden: boolean): string {
  if (!hidden || !containsAddress(name)) return name;
  const label = name.trim();
  if (/^[\da-f:.]+$/i.test(label)) return maskIp(label, true);
  // Keep useful labels around IPv4 addresses. IPv6 boundaries in arbitrary
  // text are ambiguous, especially when a port or zone suffix is present.
  const masked = name.replace(/(?:\d{1,3}\.){3}\d{1,3}/g, ip => maskIp(ip, true));
  return containsAddress(masked) ? "***" : masked;
}

// Single-pass alternation prevents the IPv6 branch from re-matching already-masked `::ffff:104.21.*.*`.
const COMBINED_IP_CIDR_RE =
  /(?<![:\da-fA-F])::ffff:(\d{1,3}(?:\.\d{1,3}){3})(\/\d{1,3})?(?![\d.])|(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(\/\d{1,2})?(?![\d.])|(?<![:\da-fA-F])(?:[\da-fA-F]{0,4}:){2,7}[\da-fA-F]{0,4}(\/\d{1,3})?(?![:\da-fA-F])/gi;

/** Scrub embedded IPv4/IPv6 addresses (and CIDRs) inside free-form prose, logs, or JSON. */
export function scrubIpAddresses(text: string, hidden: boolean): string {
  if (!hidden || !text || !containsAddress(text)) return text;
  return text.replace(
    COMBINED_IP_CIDR_RE,
    (match, mappedV4?: string, mappedCidr?: string, v4?: string, v4Cidr?: string, v6Cidr?: string) => {
      if (mappedV4) return `::ffff:${maskIp(mappedV4, true)}${mappedCidr ? "/**" : ""}`;
      if (v4) return `${maskIp(v4, true)}${v4Cidr ? "/**" : ""}`;
      // Avoid scrubbing pure HH:MM:SS timestamps like 12:34:56
      if (/^\d{1,2}:\d{2}:\d{2}$/.test(match)) return match;
      const bare = v6Cidr ? match.slice(0, -v6Cidr.length) : match;
      return `${maskIp(bare, true)}${v6Cidr ? "/**" : ""}`;
    },
  );
}
