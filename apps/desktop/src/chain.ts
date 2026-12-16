import type { ChainProxyRule } from "./types";

export type ChainNode = { tag: string; type: string; detour?: string; outbounds?: string[] };
export const isGroup = (node: ChainNode) => node.type === "selector" || node.type === "urltest";

// Retain only the topology, even if the compiled preview contains credentials.
export function chainNodes(config: unknown) {
  const { outbounds } = config as { outbounds?: ChainNode[] };
  const nodes = new Map<string, ChainNode>();
  for (const { tag, type, detour, outbounds: members } of outbounds ?? []) {
    if (tag && tag.trim() === tag) nodes.set(tag, { tag, type, detour, outbounds: members });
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
    if (!type || ["direct", "block", "dns"].includes(type)) continue;
    if (tag !== "direct") relays.push(node);
    if (!isGroup(node)) exits.push(node);
    const via = draft.get(tag) ?? (saved.get(tag) === detour ? undefined : detour);
    const next = isGroup(node) ? node.outbounds ?? [] : via ? [via] : [];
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
