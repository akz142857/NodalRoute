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
