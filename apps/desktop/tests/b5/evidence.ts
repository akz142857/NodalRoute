// B5 read-only experiment. The caller stamps requests before dispatch, and
// replaces the context on invalidation. No subscription to the live client.
import type { AiServiceReadiness, TargetPath } from "../../src/types.ts";
import type { ChainPreview } from "../../src/chain.ts";
import { measuredExit, missingExitReason } from "../../src/serviceExit.ts";
import { maskIp, maskNodeName } from "../../src/ipPrivacy.ts";

type Sample = Pick<AiServiceReadiness, "id" | "exit_ip" | "exit_trace">;
type Recovery = NonNullable<ChainPreview["recovery"]>;
type Reading<T> = { context: object; data: T };
export type Input = {
  service: "claude" | "openai" | "gemini" | "antigravity";
  profile: string;
  context: object;
  report?: Reading<Sample>;
  path?: Reading<TargetPath>;
  recovery?: Reading<Recovery>;
};

const hosts = {
  claude: "claude.ai", openai: "chatgpt.com", gemini: "gemini.google.com", antigravity: null,
};

export function evidence(input: Input) {
  const { service, profile, context } = input;
  const host = hosts[service];
  function current<T>(reading?: Reading<T>) {
    return reading?.context === context ? reading.data : undefined;
  }
  const sample = current(input.report);
  const target = current(input.path);
  const recovery = current(input.recovery);
  const validTrace = host && sample?.id === service && sample.exit_trace?.host === host
    && Number.isFinite(Date.parse(sample.exit_trace.checked_at)) ? sample : undefined;
  const address = measuredExit(validTrace);
  const path = host && target?.path.host === host && Number.isFinite(Date.parse(target.checked_at))
    ? target : undefined;
  const steps = path?.path.steps ?? [];
  const hops = steps.filter(s => s.kind !== "group");
  const concrete = steps.every(s => s.tag.trim()) && steps.at(-1)?.kind !== "group"
    && ((hops.length === 1 && hops[0].kind === "direct")
      || (hops.length > 0 && hops.every(s => s.kind === "proxy")));
  // A group is a label, not a network hop. Keep the two timestamps separate.
  const labels = concrete ? steps.map(s => s.kind === "direct" ? "直连"
    : (s.kind === "group" ? "策略组 " : "节点 ") + maskNodeName(s.tag, true)) : [];
  return {
    host,
    route: { labels, time: path?.checked_at, status: path?.http_status },
    exit: {
      value: address ? maskIp(address, true) : null,
      time: validTrace?.exit_trace?.checked_at,
      reason: address ? null : missingExitReason(validTrace),
    },
    // Pending changes belong to a profile, not to the service. Never derive a
    // restore action from a matching tag or expose raw node labels to the page.
    pending: recovery && recovery.profile === profile ? {
      group: maskNodeName(recovery.group, true),
      previous: maskNodeName(recovery.previous, true),
      current: recovery.current ? maskNodeName(recovery.current, true) : null,
    } : null,
  };
}
