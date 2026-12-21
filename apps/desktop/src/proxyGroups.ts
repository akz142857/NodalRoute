import type { ProxiesSnapshot, ProxyGroupInfo, RoutingMode } from "./types";

export function isSelector(group: ProxyGroupInfo) {
  return group.type.toLowerCase() === "selector";
}

// sing-box exposes this inventory in GET /proxies even without a GLOBAL
// outbound. A real user-defined GLOBAL selector or URLTest is a normal group.
export function isInventory(group: ProxyGroupInfo) {
  return group.name === "GLOBAL" && group.type.toLowerCase() === "fallback";
}

export function isProxyNode(type?: string | null) {
  return typeof type === "string" && !["direct", "reject", "block", "dns"].includes(type.toLowerCase());
}

// Offline previews have no controller. Fold only generated parent/child
// pairs with the same membership and explicit defaults as the live graph.
// In this offline input, now holds only the default written by the compiler.
export function previewGroups(groups: ProxyGroupInfo[]) {
  const byName = new Map(groups.map(g => [g.name, g]));
  const privateNames = new Set<string>();
  const policies = groups.map(g => {
    if (!isSelector(g) || g.now == null) return g;
    const [first, ...rest] = g.all;
    const child = byName.get(first);
    if (!child) return g;
    const matches = (tags: string[]) => rest.length === tags.length && rest.every((n, i) => n === tags[i]);
    if (g.now === first && first.startsWith(g.name + " · URLTest") &&
        child.type === "urltest" && matches(child.all)) {
      privateNames.add(first);
      return { ...g, automatic: first };
    }
    if (g.name === "GLOBAL" && first === "GLOBAL · Auto" && isSelector(child) && child.now == null &&
        g.now === rest[0] && matches([g.now, ...child.all.filter(n => n !== g.now)])) {
      privateNames.add(first);
      return { ...g, automatic: first, follow: g.now };
    }
    return g;
  });
  return policies.filter(g => !privateNames.has(g.name));
}

export function proxyGroups(snapshot: ProxiesSnapshot | null, mode: RoutingMode, showHidden: boolean) {
  const global = mode === "global" ? snapshot?.global_outbound : null;
  const groups = snapshot?.groups ?? [];
  const inventory = groups.find(isInventory);
  const generated = groups.find(g => g.follow);
  const followed = groups.find(g => g.name === generated?.follow);
  const members = new Set(generated?.all);
  const duplicate = generated && followed && !followed.automatic && isSelector(followed)
    && followed.all.every(n => members.has(n));
  const policies = groups.filter(g => {
    if (g === inventory) return false;
    if (g === generated) return g.name === global || groups.length === 1;
    return !(duplicate && g === followed && global === generated.name);
  });
  const filtered = policies.filter(g => showHidden || g.name === global ||
    !(/^[._]/.test(g.name) || /^(direct|reject|compatible|pass)$/i.test(g.name)));
  const visible = filtered.length ? filtered : policies;
  const primary = visible.find(g => g.name === global);
  const visibleGroups = primary ? [primary, ...visible.filter(g => g !== primary)] : [...visible];
  const manualGroups = new Map<string, string>();
  const hiddenMembers = new Set<string>();
  const visibleSet = new Set(visible);
  for (const group of policies) {
    if (!isSelector(group)) continue;
    const hidden = !visibleSet.has(group);
    for (const tag of group.all) {
      if (hidden) hiddenMembers.add(tag);
      else if (group === primary || !manualGroups.has(tag)) manualGroups.set(tag, group.name);
    }
  }
  // In Rule/Direct the generated global selector is out of context. Keep
  // its otherwise unreachable nodes testable without repeating every policy.
  if (snapshot && generated && !visibleSet.has(generated)) {
    const covered = new Set(policies.flatMap(g => g.all));
    const all = generated.all.filter(n => !covered.has(n) && snapshot.nodes[n]
      && typeof snapshot.nodes[n].type === "string" && isProxyNode(snapshot.nodes[n].type));
    if (all.length) visibleGroups.push({ name: generated.name, type: "Ungrouped", now: null, all });
  }
  if (inventory && snapshot) {
    // The virtual group's "now" can point to an unrelated default group.
    // Never mark it selected or count nested groups as individual nodes.
    const all = inventory.all.filter(tag => {
      const node = snapshot.nodes[tag];
      return node && typeof node.type === "string" && isProxyNode(node.type);
    });
    if (all.length) visibleGroups.push({ ...inventory, now: null, all });
  }
  return {
    visibleGroups,
    primary,
    manualGroups,
    hiddenMembers,
    policyCount: visible.length,
    hiddenGroupCount: policies.length - visible.length,
  };
}
