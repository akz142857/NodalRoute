import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from "react";
import { LockKeyhole, LockKeyholeOpen, ShieldAlert } from "lucide-react";
import { api, formatError, maskNodeName } from "../api";
import { tr, useLanguage } from "../interface";
import { guardModes, guardTone, type GuardMode, type GuardOptions, type GuardStatus } from "../protection";
import { isWindows } from "../platform";
import { ConfirmSheet } from "./ConfirmSheet";
import { AppleSheet } from "./AppleSheet";
import { Group, Row, Toggle } from "./settings/Controls";

const names = { node: "严格节点锁定", region: "区域锁定", proxy: "仅防直连" } as const;
const help = {
  node: "只允许当前节点，失联时禁止换点和直连。",
  region: "仅允许本次 TUN 中近 10 分钟实测同地区的固定节点。检测到地区变化时阻断。",
  proxy: "允许在全局策略组的受支持固定节点间切换，禁止公网直连。",
} as const;
const colors = {
  red: "var(--ds-red)", green: "var(--ds-green)", amber: "var(--ds-amber)", neutral: "var(--ds-text-secondary)",
};

// Keep exception drafts local to this desktop process. Never import or sync them.
let draft = { mode: "node" as GuardMode, lan: "", recover: true, tailscale: false };
const changes = new Set<() => void>();
function edit(patch: Partial<typeof draft>) {
  draft = { ...draft, ...patch };
  changes.forEach(f => f());
}
function subscribe(refresh: () => void) {
  changes.add(refresh);
  return () => { changes.delete(refresh); };
}
const updated = "nodalroute:protection-updated";
type Confirmation = { action: "arm" | "release" | "verify"; message: string; options?: GuardOptions; stamp?: string };
const labels = { arm: "启用保护", release: "解除保护", verify: "核验规则" } as const;

export function useProtection(visible: boolean, hideIp: boolean, session?: string) {
  useLanguage();
  const prefs = useSyncExternalStore(subscribe, () => draft);
  const [status, setStatus] = useState<GuardStatus>();
  const [failed, setFailed] = useState(false);
  const [busy, setBusy] = useState(false);
  const busyRef = useRef(false);
  const mountedRef = useRef(true);
  const reqSeqRef = useRef(0);
  const [confirm, setConfirm] = useState<Confirmation>();
  const [chooseTailnet, setChooseTailnet] = useState(false);
  const [error, setError] = useState("");
  const seq = useRef(0);
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      reqSeqRef.current++;
    };
  }, []);
  const refresh = useCallback(async () => {
    const id = ++seq.current;
    try {
      const next = await api.protectionStatus();
      if (!next) throw new Error();
      if (id === seq.current) { setStatus(next); setFailed(false); }
    } catch {
      if (id === seq.current) { setStatus(undefined); setFailed(true); }
    }
  }, []);
  useEffect(() => {
    if (isWindows || !visible) return;
    const reload = () => {
      if (document.hidden) return;
      setStatus(previous => previous && previous.state !== "off" ? { ...previous, state: "unknown" } : undefined);
      void refresh();
    };
    reload();
    const interval = window.setInterval(() => {
      if (!document.hidden) void refresh();
    }, 8000);
    window.addEventListener("focus", reload);
    window.addEventListener(updated, reload);
    document.addEventListener("visibilitychange", reload);
    return () => {
      ++seq.current;
      window.clearInterval(interval);
      window.removeEventListener("focus", reload);
      window.removeEventListener(updated, reload);
      document.removeEventListener("visibilitychange", reload);
    };
  }, [visible, session, refresh]);
  const armed = !!status && status.state !== "off";
  const mode = status?.mode ?? prefs.mode;
  const tone = guardTone(status);
  const node = maskNodeName(status?.node ?? "", hideIp);
  const summary = !status ? tr(failed ? "无法读取保护策略" : "正在检查…")
    : !armed ? tr("遵循订阅策略")
    : status.state === "blocked" ? tr("地区变化或核验超时，已阻断")
    : status.state === "outside" ? tr("当前节点不在允许范围内")
    : status.state === "recovering" ? tr("正在恢复隧道")
    : tone !== "green" ? tr("保护状态待核实")
    : mode === "node" ? tr("已锁定 {0}", node)
    : mode === "region" ? tr("已锁定区域 {0} · {1} 个节点", status.region, status.count)
    : tr("防直连 · {0} 个节点", status.count);
  const hint = !armed ? tr(help[mode]) : tone === "green"
    ? tr("上次规则核验通过 · {0}", summary) + (status?.lan_count ? tr(" · {0} 条内网例外", status.lan_count) : "")
        + (status?.tailscale ? tr(" · 已允许 Tailscale") : status?.tailscale_installed ? tr(" · 未放行 Tailscale 中继") : "")
    : summary;
  async function request(action: Confirmation["action"], tailnetChoice?: boolean) {
    if (busyRef.current) return;
    setError("");
    if (action !== "arm") {
      setConfirm({ action, message: action === "verify" ? tr("将请求管理员授权，只读检查 PF 规则和当前 TUN。")
        : tr("移除 NodalRoute 本次设置的 PF 规则后，应用可能恢复直连。") });
      return;
    }
    // A coexistence route does not grant a firewall exception. Choose before
    // preview so the confirmed stamp always covers the exact requested scope.
    if (tailnetChoice === undefined && status?.tailscale_installed && !prefs.tailscale) {
      setChooseTailnet(true);
      return;
    }
    setChooseTailnet(false);
    const options = { mode, tailscale: tailnetChoice ?? prefs.tailscale, pause_recovery: !prefs.recover, trusted_lan: prefs.lan.split(/[\s,，]+/).filter(Boolean) };
    const reqId = ++reqSeqRef.current;
    busyRef.current = true;
    setBusy(true);
    try {
      const plan = await api.protectionPreview(options);
      if (!mountedRef.current || reqId !== reqSeqRef.current) return;
      const scope = tr("当前节点 {0}，允许 {1} 个固定节点。", maskNodeName(plan.node, hideIp), plan.count)
        + (plan.region ? tr("限定地区 {0}。实测地区变化或 3 分钟未验证将阻断，需解除后重新启用。无法保证上游 IP 不变。", plan.region) : "");
      const lan = options.trusted_lan.length
        ? hideIp ? tr("将允许 {0} 条内网例外。", options.trusted_lan.length)
          : tr("允许直连的内网范围为 {0}。", options.trusted_lan.join(", "))
        : "";
      setConfirm({ action, options, stamp: plan.stamp, message: tr(names[mode]) + " · " + scope + lan
        + (plan.service_count ? tr("已核对 {0} 项服务策略，不新增防火墙放行项。保护期间仅可预览服务变更。", plan.service_count) : "")
        + (options.tailscale ? tr("允许 Tailscale 虚拟网络和官方系统扩展的控制与中继连接。")
          : tailnetChoice === false ? tr("本次保护将阻断 Tailscale 中继，远程连接可能中断。") : "")
        + (options.pause_recovery ? tr("已暂停自动恢复。") : "")
        + tr("需管理员授权。本次开机有效，退出后仍会阻断。局域网、远程管理和其他 VPN 可能中断，请在本机操作。") });
    } catch (e) {
      if (mountedRef.current && reqId === reqSeqRef.current) setError(formatError(e));
    } finally {
      if (reqId === reqSeqRef.current) {
        busyRef.current = false;
        if (mountedRef.current) setBusy(false);
      }
    }
  }
  const sheet = chooseTailnet ? <AppleSheet open title={tr("保护期间允许 Tailscale？")}
    onClose={() => setChooseTailnet(false)} dismissOnBackdrop={false}
    maxWidthClass="w-[min(420px,calc(100vw-2rem))]"
    footer={<button type="button" data-initial-focus className="hig-bezel rounded-lg px-4 py-1.5 text-xs"
      onClick={() => setChooseTailnet(false)}>{tr("取消")}</button>}>
    <p className="text-[13px] leading-relaxed">{tr("已检测到 Tailscale。普通共存设置不会放行防火墙流量。请选择本次保护范围，下一步核对后生效。")}</p>
    <div className="mt-3 grid gap-2">
      {[true, false].map(allow => <button key={String(allow)} type="button"
        className="rounded-lg border border-[var(--ds-separator)] p-3 text-left hover:bg-[var(--ds-row-hover)]"
        onClick={() => void request("arm", allow)}>
        <span className="block text-[13px] font-medium">{allow ? tr("允许 Tailscale") : tr("阻断 Tailscale")}</span>
        <span className="mt-1 block text-xs text-[var(--ds-text-secondary)]">{allow
          ? tr("仅支持 macOS 独立版。允许虚拟网络与控制连接，使用中继传输，不开放公网 UDP 或出口节点。")
          : tr("本次保护将阻断 Tailscale 中继，远程连接可能中断。")}</span>
      </button>)}
    </div>
  </AppleSheet> : confirm && <ConfirmSheet title={tr("{0}？", tr(labels[confirm.action]))} action={tr(labels[confirm.action])}
    message={confirm.message} onCancel={() => setConfirm(undefined)}
    onConfirm={async () => {
      busyRef.current = true;
      setBusy(true);
      try { await api.killSwitch(confirm.action, confirm.options, confirm.stamp); }
      finally {
        busyRef.current = false;
        if (mountedRef.current) setBusy(false);
        window.dispatchEvent(new Event(updated));
      }
    }} />;
  const select = armed ? <span className="text-[11.5px] text-[var(--ds-text-secondary)]">{status?.mode ? tr(names[mode]) : tr("保护状态待核实")}</span>
    : <select aria-label={tr("保护方式")} disabled={busy || !status} value={mode}
      className="hig-bezel max-w-full rounded-md px-1.5 py-0.5 text-[11.5px] font-medium text-[var(--ds-accent)]"
      onChange={e => { setError(""); edit({ mode: e.target.value as GuardMode }); }}>
      {guardModes.map(key => <option key={key} value={key}>{tr(names[key])}</option>)}
    </select>;
  const Icon = tone === "red" || tone === "amber" ? ShieldAlert : armed ? LockKeyhole : LockKeyholeOpen;
  return { armed, busy, status, failed, summary, hint, color: colors[tone], tone, select, Icon, prefs, error, request, sheet, refresh };
}

type Guard = ReturnType<typeof useProtection>;

export function GuardBadge({ guard }: { guard: Guard }) {
  const { Icon, summary, color } = guard;
  return <span className="min-w-0 overflow-hidden pl-1 text-[11.5px]" style={{ color }} title={summary}>
    <Icon className="size-3.5 shrink-0" /><span className="truncate">{summary}</span>
  </span>;
}

export function GuardRow({ guard: g, eligible, busy }: { guard: Guard; eligible: boolean; busy: boolean }) {
  const { Icon } = g;
  const hint = !g.status ? g.summary : !g.armed && !eligible ? tr("需要全局模式、运行中的 TUN 和固定 IP 节点。") : g.hint;
  return <>
    <div className="ml-[58px] h-px bg-[var(--ds-separator)]" />
    <div className="overview-row flex items-center justify-between gap-3 px-4 hover:bg-[var(--ds-row-hover)]">
      <div className="flex min-w-0 flex-1 items-center gap-3.5">
        <div className="flex size-7 shrink-0 items-center justify-center rounded-[8px] bg-[var(--ds-accent)]/12"
          style={{ color: g.armed ? g.color : "var(--ds-accent)" }}><Icon className="size-4" /></div>
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[13px] font-medium">
            {tr("断线与防漂移保护")}{g.select}
          </div>
          <p className="mt-0.5 text-[11.5px]" style={{ color: g.color }} role="status">{hint}</p>
          {g.error && <p role="alert" className="text-xs text-[var(--ds-red)]">{g.error}</p>}
        </div>
      </div>
      {g.failed ? <button type="button" className="hig-bezel px-2 text-xs" onClick={g.refresh}>{tr("刷新")}</button> :
        <button type="button" role="switch" aria-label={tr("断线与防漂移保护")} aria-checked={g.armed}
          disabled={busy || g.busy || !g.status || (!g.armed && !eligible)} className="hig-switch"
          style={g.armed ? {backgroundColor: g.color} : undefined}
          onClick={() => void g.request(g.armed ? "release" : "arm")}><span className="hig-switch-thumb" /></button>}
    </div>
    {g.sheet}
  </>;
}

export function GuardSettings({ hideIp }: { hideIp: boolean }) {
  const g = useProtection(true, hideIp);
  const locked = !g.status || g.armed || g.busy;
  return <Group title={tr("全机断线保护（实验性）")}
    note={tr("保护范围在启用时固定，修改前需先解除。高级选项只在本次客户端运行期间保留，卸载前请先解除保护。")}>
    <Row title={tr("断线与防漂移保护")} hint={g.status ? g.hint : g.summary}>
      {g.armed && <button type="button" className="pref-button" disabled={g.busy} onClick={() => void g.request("verify")}>{tr("核验规则")}…</button>}
      <button type="button" className={`pref-button ${g.armed || g.failed ? "pref-danger" : ""}`} disabled={g.busy || (!g.status && !g.failed)}
        onClick={() => void g.request(g.armed || g.failed ? "release" : "arm")}>{tr(g.armed || g.failed ? "解除保护" : "启用保护")}…</button>
    </Row>
    {g.error && <p role="alert" className="px-4 text-xs text-[var(--ds-red)]">{g.error}</p>}
    <Row title={tr("保护方式")} hint={tr(help[g.status?.mode ?? g.prefs.mode])}>{g.select}</Row>
    <Toggle title={tr("自动恢复客户端和隧道")} disabled={locked}
      hint={tr("关闭后仍保留阻断规则，崩溃或切换网卡后需手动恢复。")}
      value={g.armed ? !g.status?.pause_recovery : g.prefs.recover} onChange={recover => edit({recover})} />
    <Toggle title={tr("保护期间允许 Tailscale")} disabled={locked}
      hint={tr("仅支持 macOS 独立版。允许虚拟网络与控制连接，使用中继传输，不开放公网 UDP 或出口节点。")}
      value={g.armed ? !!g.status?.tailscale : g.prefs.tailscale} onChange={tailscale => edit({tailscale})} />
    <Row title={tr("可信内网例外")} hint={tr("仅限 RFC 1918 和 IPv6 ULA 网段。用逗号分隔，留空时阻断局域网直连。")}>
      {g.armed ? <span>{tr("{0} 条例外", g.status?.lan_count)}</span> :
        <input className="pref-field w-[42%] font-mono" disabled={locked} aria-label={tr("可信内网例外")}
          value={g.prefs.lan} placeholder="192.168.10.0/24" onChange={e => edit({lan:e.target.value})} />}
    </Row>
    {g.sheet}
  </Group>;
}
