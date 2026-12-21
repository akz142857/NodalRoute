import { modifier } from "../../platform";
import { tr } from "../../interface";
import { useRef } from "react";
import { Search, X } from "lucide-react";
import { containsAddress, maskIp } from "../../ipPrivacy";

// Rule descriptions and node labels may contain addresses inside otherwise
// free-form text. Hide the entire value when its boundaries are ambiguous.
export function privateLabel(text: string, hidden: boolean) {
  return hidden && containsAddress(text)
    ? tr("地址已隐藏") : text;
}

export function endpoint(host: string | null, port: string | number | null, hideIp: boolean) {
  if (!host) return "—";
  const bare = host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
  const ipv6 = bare.includes(":");
  const label = ipv6 || /^\d+(\.\d+){3}$/.test(bare) ? maskIp(bare, hideIp) : bare;
  if (port == null || port === "") return label;
  return (ipv6 ? "[" + label + "]" : label) + ":" + port;
}

export interface Filter {
  query: string;
  change: (value: string) => void;
}

export function FilterField({ query, change, label }: Filter & { label: string }) {
  const ref = useRef<HTMLInputElement>(null);
  return (
    <div className="act-search" title={tr("在当前列表中查找 (⌘F)")}>
      <Search size={14} aria-hidden />
      <input ref={ref} aria-label={label} aria-keyshortcuts={modifier + "+f"} placeholder={label} value={query}
        onChange={e => change(e.target.value)} spellCheck={false}
        onKeyDown={e => { if (e.key === "Escape" && !e.nativeEvent.isComposing) change(""); }} />
      {query && <button aria-label={tr("清除搜索")} onClick={() => { change(""); ref.current?.focus(); }}>
        <X size={13} />
      </button>}
    </div>
  );
}

export function Count({ total, shown, unit }: { total: number; shown: number; unit: string }) {
  return <span className="act-count">{shown !== total && <>{shown} / </>}{total} {unit}</span>;
}

export function Empty({ children, icon, hint }: { children: React.ReactNode; icon?: React.ReactNode; hint?: string }) {
  return <div role="status" className="act-empty">
    {icon}
    <span>{children}</span>
    {hint && <p>{hint}</p>}
  </div>;
}

const keys = new Map(Object.entries({
  domain_suffix: "域名后缀", domain: "域名", domain_keyword: "域名关键词", domain_regex: "域名正则",
  ip_cidr: "IP 网段", ip_is_private: "私有地址", source_ip_cidr: "来源网段", process_name: "进程",
  process_path: "进程路径", network: "网络", protocol: "协议", port: "端口", rule_set: "规则集",
  inbound: "入站", clash_mode: "模式", query_type: "查询类型", port_range: "端口范围",
} as const));
const actions = new Map(Object.entries({
  sniff: "嗅探协议", "hijack-dns": "接管 DNS", reject: "拒绝", resolve: "解析域名",
  route: "路由", "route-options": "路由选项", "direct": "直连", "block": "拦截",
} as const));

// Keep the engine's original string available. Never infer a match from a truncated domain list.
export function connectionRule(raw: string) {
  const [condition, action] = raw.split(/\s*=>\s*/, 2);
  const [key, value] = condition.split("=", 2);
  if (key === "clash_mode" && value === "global") return tr("全局代理");
  if (key === "clash_mode" && value === "direct") return tr("全局直连");
  const label = keys.get(key);
  return label ? tr(label) + (action?.startsWith("route(") ? " · " + action.slice(6, -1) : "") : raw || "—";
}

const ruleDescCache = new Map<string, string>();
const MAX_RULE_DESC_CACHE = 2000;

export function describeRule(raw: string) {
  if (!raw.trimStart().startsWith("{")) return raw;
  const cacheKey = `${tr("路由")}\0${raw}`;
  const cached = ruleDescCache.get(cacheKey);
  if (cached !== undefined) return cached;
  let described = raw;
  try {
    const rule = JSON.parse(raw);
    const action = rule.outbound || rule.server || rule.action;
    const known = actions.get(action);
    const result = known ? tr(known) : action;
    const tests = Object.entries(rule).flatMap(([key, value]) => {
      if (["action", "outbound", "server", "invert", "mode", "type"].includes(key)) return [];
      if (key === "rules" && Array.isArray(value)) {
        return [value.length + tr(" 个组合条件") + (rule.mode === "and" ? tr("（全部满足）") : rule.mode === "or" ? tr("（任一满足）") : "")];
      }
      if (key === "ip_is_private" && value === true) return [tr("私有地址")];
      if (key === "clash_mode" && (value === "global" || value === "direct")) return [value === "global" ? tr("全局代理") : tr("全局直连")];
      const knownKey = keys.get(key);
      const label = knownKey ? tr(knownKey) : key;
      if (Array.isArray(value)) return [label + " " + value.slice(0, 2).join("、") + (value.length > 2 ? tr(" 等 ") + value.length + tr(" 项") : "")];
      return [typeof value === "object" ? label : label + " " + value];
    });
    const condition = (rule.invert ? tr("取反 · ") : "") + tests.join(" · ");
    described = [condition, result].filter(Boolean).join(" → ") || raw;
  } catch {
    described = raw;
  }
  if (ruleDescCache.size >= MAX_RULE_DESC_CACHE) {
    const oldest = ruleDescCache.keys().next().value;
    if (oldest !== undefined) ruleDescCache.delete(oldest);
  }
  ruleDescCache.set(cacheKey, described);
  return described;
}

export function RawRule({ value }: { value: string }) {
  let text = value;
  try { text = JSON.stringify(JSON.parse(value), null, 2); } catch { /* plain-text rule */ }
  return <pre className="act-raw mono">{text}</pre>;
}
