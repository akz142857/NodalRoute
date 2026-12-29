import type { ChainProxyRule, RoutingMode, RuntimeSnapshot } from "./types";

export type ChainNode = {
  tag: string;
  type: string;
  detour?: string;
  outbounds?: string[];
  refs?: string[] | null;
  chain_clone?: boolean;
};
export const isGroup = (node: ChainNode) => node.type === "selector" || node.type === "urltest";

// Retain only the topology, even if the compiled preview contains credentials.
export function chainNodes(config: unknown) {
  const { outbounds } = config as { outbounds?: ChainNode[] };
  const nodes = new Map<string, ChainNode>();
  for (const { tag, type, detour, refs, outbounds: members, chain_clone } of outbounds ?? []) {
    if (tag) nodes.set(tag, { tag, type, detour, refs, outbounds: members, chain_clone });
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
    const { tag, type, detour, chain_clone } = node;
    // Even an ineligible parent may depend on the landing.
    if (!chain_clone && type && tag.trim() === tag && !["direct", "block", "dns"].includes(type)) {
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
  if (!start) return visited;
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
  isolated?: boolean;
  reload_tun?: boolean;
  follow_global?: boolean;
};
export type ChainRuleItem = ChainProxyRule & {
  group?: string;
  isolated?: boolean;
  applied_tag?: string | null;
  active_in_group?: boolean;
  active_in_config?: boolean;
  loaded_in_runtime?: boolean;
  fallback?: { tag: string; proxy_only: boolean } | null;
};
export type ChainPreview = {
  version: string; repair_only?: boolean; outbounds: ChainNode[]; rules: ChainRuleItem[];
  offline_removals?: string[];
  selections: Record<string, string>; running: boolean; tun: boolean;
  tun_live?: boolean;
  tun_needs_reload?: boolean;
  kill_switch?: boolean;
  routing_mode?: RoutingMode;
  global_follow?: string | null;
  global_selection?: string | null;
  draft: { landing: string; transit: string } | null;
  recovery: {
    profile: string; profile_name?: string; group: string; landing: string; previous: string; expected: string; current: string | null;
    previous_global?: string | null; current_global?: string | null;
    state: "before" | "after" | "changed";
  } | null;
};
export type ChainOutcome = {
  snapshot: RuntimeSnapshot; status: string;
  verification: { host: string | null; http: number | null; control_http: number | null; path: boolean | null } | null;
};

// Rules are keyed by exit, so applying a different relay or group replaces the
// saved one. Returns the replaced rule and the group that loses its selection.
export function chainImpact(rules: ChainRuleItem[], change: Pick<ChainChange, "action" | "landing" | "transit" | "group">) {
  const rule = rules.find(r => r.landing_tag === change.landing);
  if (!rule || !["apply", "disable", "remove"].includes(change.action)) return {};
  const applying = change.action === "apply";
  const replaced = applying && (rule.transit_tag !== change.transit || (!!rule.group && rule.group !== change.group))
    ? rule : undefined;
  const released = rule.active_in_group && rule.fallback && (!applying || rule.group !== change.group)
    ? { group: rule.group ?? "", ...rule.fallback } : undefined;
  return { replaced, released };
}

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

/**
 * Scope helper for isolated chain clones (`isolated: true`).
 * The landing node is cloned rather than mutated, so other groups referencing
 * `landing` are untouched. A selector `g` is eligible as long as `transit`
 * cannot reach `g` (preserving DAG / I6 / I69).
 */
export function isolatedChainScope(
  nodes: Map<string, ChainNode>,
  choices: ReturnType<typeof chainChoices>,
  landing: string,
  transit: string,
  target: string,
  preferredGroup?: string | null,
) {
  const fromTransit = reachable(choices.forward, transit);
  const allSelectors = choices.relays.filter(n => n.type === "selector");
  const eligible = allSelectors.filter(g => !fromTransit.has(g.tag));
  const rank = (n: ChainNode) => {
    const hasLanding = !!landing && !!n.outbounds?.includes(landing);
    const isPreferred = !!preferredGroup && n.tag === preferredGroup;
    if (hasLanding && isPreferred) return 0;
    if (hasLanding) return 1;
    if (isPreferred) return 2;
    return 3;
  };
  const groups = [...eligible].sort((a, b) => rank(a) - rank(b));
  const matched = groups.find(g => g.tag === target)?.tag ?? "";
  const autoSelected = !matched && groups.length > 0;
  const group = matched || (autoSelected ? groups[0].tag : "");
  const consumers = new Set<string>();
  if (group) {
    const parents = reachable(choices.reverse, group);
    parents.delete(group);
    for (const parent of parents) consumers.add(parent);
    for (const ref of nodes.get(group)?.refs ?? []) {
      if (ref !== "独立路由或默认出口") consumers.add(ref);
    }
  }
  return {
    groups,
    group,
    autoSelected,
    groupConsumers: [...consumers].filter(Boolean).sort(),
    hasAnySelector: allSelectors.length > 0,
    cycleBlocked: !!transit && allSelectors.length > 0 && eligible.length === 0,
  };
}
