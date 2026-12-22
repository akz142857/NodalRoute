export const guardModes = ["node", "region", "proxy"] as const;
export type GuardMode = typeof guardModes[number];
export type GuardOptions = { mode: GuardMode; trusted_lan: string[]; tailscale: boolean; pause_recovery: boolean };
export type GuardPreview = { node: string; count: number; region: string | null; stamp: string; service_count: number };
export type GuardStatus = {
  state: "off" | "unknown" | "recovering" | "outside" | "blocked" | "verified";
  mode: GuardMode | null;
  node: string | null;
  count: number;
  region: string | null;
  lan_count: number;
  tailscale: boolean;
  tailscale_installed: boolean;
  pause_recovery: boolean;
};

export function guardTone(s?: GuardStatus) {
  if (!s || s.state === "off") return "neutral";
  if (s.state === "blocked" || s.state === "outside") return "red";
  if (s.state === "verified" && s.mode && s.node && s.count > 0 && (s.mode !== "region" || s.region)) return "green";
  return "amber";
}
