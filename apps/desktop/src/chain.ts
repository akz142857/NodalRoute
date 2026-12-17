import type { ChainProxyRule, RuntimeSnapshot } from "./types";

export type ChainNode = { tag: string; type: string; detour?: string; outbounds?: string[]; refs?: string[] | null };
export const isGroup = (node: ChainNode) => node.type === "selector" || node.type === "urltest";

// Retain only the topology, even if the compiled preview contains credentials.
export function chainNodes(config: unknown) {
  const { outbounds } = config as { outbounds?: ChainNode[] };
  const nodes = new Map<string, ChainNode>();
  for (const { tag, type, detour, refs, outbounds: members } of outbounds ?? []) {
    if (tag) nodes.set(tag, { tag, type, detour, refs, outbounds: members });
  }
  return nodes;
}

// The exit dials through the relay. A relay reaching the exit through any
// group member or existing detour would close a loop.
export function chainChoices(nodes: Map<string, ChainNode> | null, saved: Map<string, string>, rules: ChainProxyRule[]) {
  const forward = new Map<string, string[]>(), reverse = new Map<string, string[]>();
  const relays: ChainNode[] = [], exits: ChainNode[] = [];
  const draft = new Map(rules.filter(r => r.enabled).map(r => [r.landing_tag, r.transit_tag]));
  for (const node of nodes?.values() ?? []) {
    const { tag, type, detour } = node;
    // Even an ineligible parent may depend on the landing.
    if (type && tag.trim() === tag && !["direct", "block", "dns"].includes(type)) {
      if (tag !== "direct") relays.push(node);
      if (!isGroup(node)) exits.push(node);
    }
    const via = draft.get(tag) ?? (saved.get(tag) === detour ? undefined : detour);
    const next = [...(node.outbounds ?? []), ...(via ? [via] : [])];
    forward.set(tag, next);
    for (const to of next) {
      if (!reverse.has(to)) reverse.set(to, []);
      reverse.get(to)!.push(tag);
    }
  }
  return { relays, exits, forward, reverse };
}

export function reachable(graph: Map<string, string[]>, start: string) {
  const visited = new Set<string>();
  const stack = [start];
  while (stack.length) {
    const tag = stack.pop()!;
    if (visited.has(tag)) continue;
    visited.add(tag);
    for (const next of graph.get(tag) ?? []) stack.push(next);
  }
  return visited;
}

export type ChainAction = "apply" | "draft" | "remove" | "disable" | "acknowledge";
export type ChainChange = {
  profile: string; version: string; group: string; landing: string; transit: string; action: ChainAction;
};
export type ChainPreview = {
  version: string; repair_only?: boolean; outbounds: ChainNode[]; rules: ChainProxyRule[];
  offline_removals?: string[];
  selections: Record<string, string>; running: boolean; tun: boolean;
  draft: { landing: string; transit: string } | null;
  recovery: {
    profile: string; profile_name?: string; group: string; landing: string; previous: string; expected: string; current: string | null;
    state: "before" | "after" | "changed";
  } | null;
};
export type ChainOutcome = {
  snapshot: RuntimeSnapshot; status: string;
  verification: { host: string | null; http: number | null; control_http: number | null; path: boolean | null } | null;
};

export function chainScope(nodes: Map<string, ChainNode>, choices: ReturnType<typeof chainChoices>,
  landing: string, transit: string, target: string) {
  const groups = choices.relays.filter(n => n.type === "selector" && n.outbounds?.includes(landing));
  const group = groups.find(g => g.tag === target)?.tag ?? "";
  const unchanged = !!transit && nodes.get(landing)?.detour === transit;
  const affected = reachable(choices.reverse, unchanged ? group : landing);
  affected.delete(landing);
  affected.delete(group);
  if (!unchanged) for (const ref of nodes.get(landing)?.refs ?? []) affected.add(ref);
  for (const ref of nodes.get(group)?.refs ?? []) {
    if (ref !== "独立路由或默认出口") affected.add(ref);
  }
  return { groups, group, conflicts: [...affected].filter(Boolean).sort() };
}
