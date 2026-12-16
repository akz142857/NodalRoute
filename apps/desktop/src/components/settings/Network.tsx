import { chainChoices, chainNodes, isGroup, reachable, type ChainNode } from "../../chain";
import { PrivateDns } from "./PrivateDns";
import { tr } from "../../interface";
import { useEffect, useMemo, useState } from "react";
import { ArrowRight, Plus } from "lucide-react";
import { api } from "../../api";
import type { ChainProxyRule, TunComponentStatus } from "../../types";
import { Group, Row, Toggle, ListEditor, Remove, ConfirmAction, type SettingsEditor } from "./Controls";

const DEFAULT_TUN_EXCLUDES = [
  "10.0.0.0/8",
  "100.64.0.0/10",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "fc00::/7",
  "fe80::/10",
];

const DEFAULT_BYPASS_LIST = [
  "127.0.0.1",
  "localhost",
  "::1",
  "*.local",
  "*.ts.net",
  "10.0.0.0/8",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "100.64.0.0/10",
  "17.0.0.0/8",
];

const DEFAULT_FAKEIP_EXCLUDES = [
  "localhost",
  "*.local",
  "*.lan",
  "+.ts.net",
  "time.apple.com",
  "*.ntp.org",
];

const DEFAULT_SNIFF_EXCLUDE_DOMAINS = ["push.apple.com"];
const DEFAULT_SNIFF_EXCLUDE_CIDRS = [
  "91.105.192.0/23",
  "91.108.4.0/22",
  "91.108.8.0/21",
  "91.108.12.0/22",
  "91.108.16.0/22",
  "91.108.56.0/22",
  "149.154.160.0/20",
];

export function ConnectionSettings({ settings: s, change }: SettingsEditor) {
  return <>
    <Group title={tr("本地代理")}>
      <Row title={tr("混合端口")} hint={tr("HTTP 和 SOCKS 共用此端口。设为 0 时自动分配。")}>
        <input className="pref-field w-28 text-right" type="number" aria-label={tr("混合端口")} min={0} max={65535}
          value={Number.isNaN(s.mixed_port) ? "" : s.mixed_port} onChange={e => change({ mixed_port: e.target.valueAsNumber })} />
      </Row>
      <Toggle title={tr("允许局域网连接")} hint={tr("允许同一网络的设备使用此代理。仅在可信网络中开启。")}
        value={s.allow_lan} onChange={allow_lan => change({ allow_lan })} />
    </Group>
    <Group title={tr("传输协议")}>
      <Toggle title="IPv6" hint={tr("启用 IPv6 路由和 AAAA 记录解析。")} value={s.enable_ipv6} onChange={enable_ipv6 => change({ enable_ipv6 })} />
      <Toggle title={tr("阻止 QUIC")} hint={tr("阻止 UDP 443 端口的流量，让支持回退的应用改用 TCP。")}
        value={s.block_quic} onChange={block_quic => change({ block_quic })} />
      <Toggle title="TCP Fast Open" hint={tr("在支持的连接上减少握手等待时间。")}
        value={s.tcp_fast_open} onChange={tcp_fast_open => change({ tcp_fast_open })} />
    </Group>
    <Group title={tr("流量规则")}>
      <Toggle title={tr("优先使用 AI 策略组")} hint={tr("规则分流时，优先将 Claude、OpenAI、Gemini 和 Antigravity 交给 AI 策略组。")}
        value={s.ai_core_stability} onChange={ai_core_stability => change({ ai_core_stability })} />
      <Toggle title={tr("屏蔽广告与遥测域名")} value={s.block_ads_telemetry} onChange={block_ads_telemetry => change({ block_ads_telemetry })} />
    </Group>
  </>;
}

export function TunSettings({ settings: { tun }, change, active }: SettingsEditor & { active: boolean }) {
  const [status, setStatus] = useState<TunComponentStatus | null>(null);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    let active = true;
    setStatus(null);
    setFailed(false);
    api.tunStatus().then(value => { if (active) setStatus(value); })
      .catch(() => { if (active) setFailed(true); });
    return () => { active = false; };
  }, []);
  function update(patch: Partial<typeof tun>) {
    change({ tun: { ...tun, ...patch }, tun_stack: patch.stack ?? tun.stack });
  }
  return <>
    <Group title={tr("虚拟网卡")} note={active ? tr("TUN 正在运行。保存后请在概览中关闭并重新开启 TUN。") : tr("请在概览中开启 TUN。此处的参数将在下次开启时生效。")}>
      <Row title={tr("TUN 协议栈")}>
        <select className="pref-field" aria-label={tr("TUN 协议栈")} value={tun.stack} onChange={e => update({ stack: e.target.value })}>
          <option value="mixed">{tr("mixed（推荐）")}</option><option value="system">system</option><option value="gvisor">gvisor</option>
        </select>
      </Row>
      <Row title={tr("网卡名称")} hint={tr("留空自动分配，或填写未占用的名称，如 utun77。")}>
        <input className="pref-field w-44" aria-label={tr("网卡名称")} value={tun.interface_name ?? ""} placeholder={tr("自动分配")}
          onChange={e => update({ interface_name: e.target.value.trim() || null })} />
      </Row>
      <Row title={tr("最大传输单元（MTU）")} hint={tr("范围为 1280 至 9000 字节。")}>
        <input className="pref-field w-28 text-right" type="number" aria-label="MTU" min={1280} max={9000}
          value={Number.isNaN(tun.mtu) ? "" : tun.mtu} onChange={e => update({ mtu: e.target.valueAsNumber })} />
      </Row>
      <Toggle title={tr("自动设置路由")} value={tun.auto_route} onChange={auto_route => update({ auto_route })} />
    </Group>
    <ListEditor title={tr("排除网段")} hint={tun.auto_route
      ? tr("这些网段将绕过 TUN。虚拟网卡自身的通信地址会自动保留。")
      : tr("开启自动设置路由后，排除网段才会影响自动添加的路由。")}
      placeholder={tr("输入 CIDR，例如 172.20.0.0/16")} items={tun.route_exclude_address}
      defaults={DEFAULT_TUN_EXCLUDES} onChange={route_exclude_address => update({ route_exclude_address })} />
    <Group title={tr("系统组件")}>
      <Row title={tr("TUN 辅助程序")} hint={failed ? tr("无法读取安装状态") : !status ? tr("正在检查…") : status.installed ? tr("已安装") : tr("未安装")}>
        <ConfirmAction label={tr("卸载 TUN 组件")} disabled={!status?.installed} message={tr("将移除系统辅助程序，正在使用 TUN 的连接可能中断。")}
          onConfirm={async () => { await api.uninstallTun(); setStatus(await api.tunStatus()); }} />
      </Row>
    </Group>
  </>;
}

export function DnsSettings({ settings, change }: SettingsEditor) {
  const dns = settings.dns_override;
  const internal = dns.internal;
  const [domain, setDomain] = useState("");
  const [ips, setIps] = useState("");
  const addresses = ips.split(/[,;\s]+/).filter(Boolean);
  function update(patch: Partial<typeof dns>) {
    change({ dns_override: { ...dns, ...patch } });
  }
  function addHost() {
    const name = domain.trim();
    if (!name || !addresses.length) return;
    update({ custom_hosts: [...dns.custom_hosts.filter(h => h.domain !== name), { domain: name, ips: addresses }] });
    setDomain("");
    setIps("");
  }
  return <>
    <PrivateDns value={internal} onChange={internal => update({ internal })} />
    <Group title={tr("常规解析")} note={dns.enabled ? tr("启动或重载内核后应用。Fake-IP 地址池用于规则分流，全局模式优先使用对应的解析服务器。") : tr("当前沿用配置文件。开启后才会使用下方的服务器、地址池和 Hosts。")}>
      <Toggle title={tr("使用 NodalRoute 的 DNS 设置")} hint={tr("开启后覆盖订阅中的 DNS 配置。")}
        value={dns.enabled} onChange={enabled => update({ enabled })} />
      <Row title={tr("DNS 解析模式")}>
        <select className="pref-field" aria-label={tr("DNS 解析模式")} value={dns.mode} onChange={e => update({ mode: e.target.value as typeof dns.mode })}>
          <option value="real_ip">Real-IP</option><option value="fake_ip">Fake-IP</option>
        </select>
      </Row>
      {([["bootstrap_dns", tr("引导 DNS（IP）")], ["direct_dns", tr("直连 DNS（DoH）")], ["remote_dns", tr("代理 DNS（DoH）")]] as const).map(([key, title]) =>
        <Row key={key} title={title}>
          <input className="pref-field w-80" aria-label={title} value={dns[key]} onChange={e => update({ [key]: e.target.value })} />
        </Row>)}
      <Toggle title={tr("缓存 Fake-IP 映射")} hint={tr("重启后保留已分配的地址。")} value={settings.store_fakeip} onChange={store_fakeip => change({ store_fakeip })} />
    </Group>
    {dns.mode === "fake_ip" && <>
      <Group title={tr("Fake-IP 地址池")}>
        {([["fakeip_inet4_range", tr("IPv4 网段")], ["fakeip_inet6_range", tr("IPv6 网段")]] as const).map(([key, title]) =>
          <Row title={title} key={key}><input className="pref-field w-56" aria-label={title} value={dns[key]} onChange={e => update({ [key]: e.target.value })} /></Row>)}
      </Group>
      <ListEditor title={tr("Fake-IP 例外")} hint={tr("以下域名返回真实 IP 地址。")} placeholder={tr("例如 *.local")}
        defaults={DEFAULT_FAKEIP_EXCLUDES} items={dns.fakeip_exclude_domains} onChange={fakeip_exclude_domains => update({ fakeip_exclude_domains })} />
    </>}
    <Group title={tr("自定义 Hosts")} note={tr("优先使用指定的地址。多个 IP 用逗号分隔，添加同一域名会更新已有记录。")}>
      <div className="pref-commands">
        <input className="pref-field flex-1" aria-label={tr("域名")} value={domain} placeholder={tr("域名")} onChange={e => setDomain(e.target.value)} />
        <input className="pref-field flex-1" aria-label={tr("IP 地址")} value={ips} placeholder={tr("IP 地址")} onChange={e => setIps(e.target.value)} />
        <button className="pref-button" disabled={!domain.trim() || !addresses.length} onClick={addHost}><Plus className="size-3.5" />{tr("添加")}</button>
      </div>
      {!!dns.custom_hosts.length && <ul className="pref-list">{dns.custom_hosts.map(h =>
        <li key={h.domain}>
          <span className="mono min-w-0 wrap-anywhere">{h.domain} → {h.ips.join(", ")}</span>
          <Remove label={tr("删除 {0}", h.domain)} onClick={() => update({ custom_hosts: dns.custom_hosts.filter(item => item !== h) })} />
        </li>)}</ul>}
    </Group>
  </>;
}

export function SniffSettings({ settings: { sniff }, change }: SettingsEditor) {
  function update(patch: Partial<typeof sniff>) {
    change({ sniff: { ...sniff, ...patch } });
  }
  return <>
    <Group title={tr("流量识别")} note={sniff.enabled ? tr("启动或重载内核后应用。域名排除仅适用于嗅探前已知的域名。") : tr("嗅探已关闭，协议选项和排除列表暂不生效。")}>
      <Toggle title={tr("启用域名嗅探")} hint={tr("从连接握手中识别域名，让直接连接 IP 的流量也能匹配域名规则。")}
        value={sniff.enabled} onChange={enabled => update({ enabled })} />
      <Toggle title={tr("嗅探所有支持的协议")} hint={tr("关闭后仅识别 HTTP 和 TLS。")}
        value={sniff.override_destination} onChange={override_destination => update({ override_destination })} />
    </Group>
    <ListEditor title={tr("排除域名")} hint={tr("跳过这些域名，避免干扰 Apple 推送等服务。")}
      placeholder={tr("例如 push.apple.com")} defaults={DEFAULT_SNIFF_EXCLUDE_DOMAINS} items={sniff.exclude_domains}
      onChange={exclude_domains => update({ exclude_domains })} />
    <ListEditor title={tr("排除 IP 网段")} hint={tr("默认跳过 Telegram MTProto 网段。")} placeholder={tr("例如 149.154.160.0/20")}
      defaults={DEFAULT_SNIFF_EXCLUDE_CIDRS} items={sniff.exclude_cidrs} onChange={exclude_cidrs => update({ exclude_cidrs })} />
  </>;
}

export function BypassSettings({ settings, change, active }: SettingsEditor & { active: boolean }) {
  const timing = active ? tr("已接管系统代理，保存后立即更新。") : tr("下次接管 macOS 系统代理时生效。");
  return <ListEditor title={tr("绕过系统代理的地址")} hint={timing + tr("仅影响使用系统代理的应用。留空会沿用原列表或默认值。")}
    placeholder={tr("输入域名或网段，例如 *.corp.internal 或 10.20.0.0/16")} defaults={DEFAULT_BYPASS_LIST}
    items={settings.system_proxy_bypass} onChange={system_proxy_bypass => change({ system_proxy_bypass })} />;
}

export function ChainSettings({ settings: { chain_proxies: rules }, change, profileId, savedRules }: SettingsEditor & {
  profileId: string | null; savedRules?: ChainProxyRule[];
}) {
  const [nodes, setNodes] = useState<Map<string, ChainNode> | null>(null);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    let live = true;
    setNodes(null);
    setFailed(false);
    if (!profileId) return;
    // Only inspect saved output for the current profile. A preview cannot prove a live connection.
    api.previewCompile(profileId).then(({ compiled_json }) => {
      if (!live) return;
      setNodes(chainNodes(compiled_json));
    }).catch(() => { if (live) setFailed(true); });
    return () => { live = false; };
  }, [profileId, savedRules]);

  const expected = useMemo(() => new Map(savedRules?.filter(r => r.enabled)
    .map(r => [r.landing_tag, r.transit_tag])), [savedRules]);
  function describe(rule: ChainProxyRule) {
    if (!rule.enabled) return tr("已停用");
    if (!profileId) return tr("请先选择订阅配置");
    if (expected.get(rule.landing_tag) !== rule.transit_tag) return tr("保存后检查");
    if (failed) return tr("无法检查当前配置");
    if (!nodes) return tr("正在检查当前配置…");
    if (!nodes.has(rule.landing_tag) || !nodes.has(rule.transit_tag)) return tr("当前配置中缺少节点，请核对名称");
    if (nodes.get(rule.landing_tag)?.detour !== rule.transit_tag) return tr("未写入当前配置，请检查节点类型、循环引用和覆写规则");
    return tr("已写入配置预览，启动或重载内核后使用");
  }
  const [landing_tag, setLanding] = useState("");
  const [transit_tag, setTransit] = useState("");
  const { relays, exits, forward, reverse } = useMemo(() => chainChoices(nodes, expected, rules), [nodes, expected, rules]);
  const blockedExits = reachable(forward, transit_tag);
  const blockedRelays = reachable(reverse, landing_tag);
  const valid = exits.some(n => n.tag === landing_tag) && relays.some(n => n.tag === transit_tag)
    && !blockedExits.has(landing_tag);
  const hint = !profileId ? tr("请先选择订阅配置") : failed ? tr("无法检查当前配置")
    : !nodes ? tr("正在检查当前配置…") : !exits.length || relays.length < 2 ? tr("当前配置没有可搭配的节点")
    : (transit_tag && exits.every(n => blockedExits.has(n.tag))) || (landing_tag && relays.every(n => blockedRelays.has(n.tag)))
      ? tr("没有可搭配的节点，请更换选择以避免循环。") : "";
  function addRule() {
    if (!valid) return;
    const other = rules.filter(rule => rule.landing_tag !== landing_tag);
    change({ chain_proxies: [...other, { id: `chain-${landing_tag}`, enabled: true, landing_tag, transit_tag }] });
    setLanding("");
    setTransit("");
  }
  return <>
    <Group title={tr("添加转发规则")} note={tr("选中落地节点时，连接先经过中转节点，网站看到的是落地节点的出口 IP。适合需要固定出口的线路，多一跳可能增加延迟。同一落地节点只保留一条规则。")}>
      <div className="pref-commands pref-chain">
        <label className="min-w-0 flex-1">
          <span className="mb-1.5 block text-[11px] text-[var(--ds-text-secondary)]">{tr("中转节点")}</span>
          <select className="pref-field w-full truncate" aria-label={tr("中转节点")} value={transit_tag}
            disabled={!relays.length} onChange={e => setTransit(e.target.value)}>
            <option value="">{tr("选择中转节点")}</option>
            {relays.map(n => <option key={n.tag} value={n.tag} disabled={blockedRelays.has(n.tag)}>
              {isGroup(n) ? tr("{0}（策略组）", n.tag) : n.tag}
            </option>)}
          </select>
        </label>
        <ArrowRight aria-hidden className="h-[29px] w-4 shrink-0 text-[var(--ds-text-secondary)]" />
        <label className="min-w-0 flex-1">
          <span className="mb-1.5 block text-[11px] text-[var(--ds-text-secondary)]">{tr("落地节点")}</span>
          <select className="pref-field w-full truncate" aria-label={tr("落地节点")} value={landing_tag}
            disabled={!exits.length} onChange={e => setLanding(e.target.value)}>
            <option value="">{tr("选择落地节点")}</option>
            {exits.map(n => <option key={n.tag} value={n.tag} disabled={blockedExits.has(n.tag)}>{n.tag}</option>)}
          </select>
        </label>
        <button className="pref-button" disabled={!valid} onClick={addRule}>
          <Plus className="size-3.5" aria-hidden />{tr("添加")}
        </button>
        {hint && <p role="status" className="pref-hint w-full">{hint}</p>}
      </div>
    </Group>
    {rules.length > 0 && <Group title={tr("转发规则")}>
      {rules.map(r => <Row key={r.id} title={`${r.transit_tag} → ${r.landing_tag}`} hint={describe(r)}>
        <button className="hig-switch" role="switch" aria-label={tr("启用 {0}", r.landing_tag)} aria-checked={r.enabled}
          onClick={() => change({ chain_proxies: rules.map(rule => rule === r ? { ...rule, enabled: !rule.enabled } : rule) })}>
          <span className="hig-switch-thumb" />
        </button>
        <Remove label={tr("删除 {0}", r.landing_tag)} onClick={() => change({ chain_proxies: rules.filter(rule => rule !== r) })} />
      </Row>)}
    </Group>}
  </>;
}
