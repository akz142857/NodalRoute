import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { ChevronDown, Globe, Laptop, MapPin, RefreshCw, Route, Shield } from "lucide-react";
import { api } from "../api";
import { useEvalState } from "../evalStore";
import { statusLabel, tr, useLanguage } from "../interface";
import { privateLabel } from "../pages/activity/common";
import { matchesObservation, pathScope } from "../pathObservation";
import { linkExpiry, sameSession } from "../quality";
import { useLinkClock } from "../useLinkDisplay";
import type { LinkHealth, LinkStep, PathTarget, RuntimeSnapshot, TargetPath } from "../types";
import "./overviewPath.css";

const regionDisplayCache = new Map<string, Intl.DisplayNames>();

function regionName(code: string | null | undefined, locale: string) {
  if (!code || !/^[A-Z]{2}$/.test(code)) return null;
  let formatter = regionDisplayCache.get(locale);
  if (!formatter) {
    formatter = new Intl.DisplayNames(locale, { type: "region" });
    regionDisplayCache.set(locale, formatter);
  }
  return formatter.of(code) ?? code;
}

function useSelection(key: string, visible: boolean, sample?: string) {
  const [selection, set] = useState<{ key: string; steps: LinkStep[] }>();
  useEffect(() => {
    if (!visible) return;
    let stopped = false;
    let timer: number;
    async function refresh() {
      const steps = await api.overviewSelection().catch(() => null);
      if (stopped) return;
      set(steps?.length ? { key, steps } : undefined);
      // Local controller only. URLTest may change selection without a user action.
      timer = window.setTimeout(refresh, 30_000);
    }
    void refresh();
    return () => { stopped = true; window.clearTimeout(timer); };
  }, [key, visible, sample]);
  return selection?.key === key ? selection.steps : undefined;
}

export function OverviewPath({ snapshot, session, active, visible, hideIp, protection }: {
  protection?: React.ReactNode;
  snapshot: RuntimeSnapshot; session: string; active: boolean; visible: boolean; hideIp: boolean;
}) {
  const locale = useLanguage();
  const [open, setOpen] = useState(false);
  const { linkHealth: health, instance, routeKey, linkEnabled } = useEvalState();
  const mode = snapshot.routing_mode;
  const direct = mode === "direct";
  const scope = pathScope(snapshot, session, routeKey);
  const selected = useSelection(scope.key, visible && !direct, health?.checked_at);
  const current = linkEnabled && health && health.mode === mode && sameSession(snapshot, health)
    && (!instance || instance === snapshot.instance_id) ? health : null;
  const observed = current?.observed?.steps.length ? current.observed : null;
  const expires = observed && current ? linkExpiry(current) : 0;
  useLinkClock(visible, current, "path", expires);
  const now = Date.now();
  const age = current ? now - Date.parse(current.checked_at) : NaN;
  const historical = !!observed && (!expires || !Number.isFinite(age) || age < -5000 || now > expires);
  const region = regionName(observed?.country_code, locale);
  const measured = open ? observed?.steps.at(-1) : undefined;
  const leaf = measured ?? selected?.at(-1);
  const heading = measured && (direct ? measured.kind !== "direct" : measured.tag !== selected?.at(-1)?.tag) ? tr("实测节点")
    : leaf?.kind === "direct" || direct ? tr("默认出站")
    : mode === "rule" ? tr("默认节点") : tr("当前节点");
  const node = leaf && leaf.kind !== "direct" ? privateLabel(leaf.tag, hideIp)
    : direct || leaf ? tr("直连") : tr("待确认");
  const exit = region ?? (linkEnabled === false ? tr("监测已关闭") : tr("待确认"));
  const exitLabel = historical && region ? tr("上次出口") : open ? tr("出口") : tr("探测出口");

  return <PathPanel protection={protection} key={scope.key} scope={scope}
    open={open && active} onToggle={() => setOpen(value => !value)}
    defaults={{ heading, node, exitLabel, exit }} snapshot={snapshot} current={current} selected={selected}
    disabled={linkEnabled === false} hideIp={hideIp} />;
}

type Summary = { heading: string; node: string; exitLabel: string; exit: string };
type Choice = "default" | PathTarget;
type Check = { target: Choice; result?: TargetPath; error?: string; previous?: boolean };

// Keep selector names next to the outbound they chose, not as network hops.
function hops(steps: LinkStep[], hidden: boolean) {
  const groups: string[] = [];
  const nodes = [];
  for (const step of steps) {
    const name = privateLabel(step.tag, hidden);
    if (step.kind === "group") groups.push(name);
    else nodes.push({ kind: step.kind, name: step.kind === "direct" ? tr("直连") : name,
      groups: groups.splice(0).join(" → ") });
  }
  return nodes;
}

function PathPanel({ protection, scope, open, onToggle, defaults, snapshot, current, selected, disabled, hideIp }: {
  protection?: React.ReactNode;
  scope: ReturnType<typeof pathScope>;
  open: boolean; onToggle: () => void; defaults: Summary;
  snapshot: RuntimeSnapshot; current: LinkHealth | null; selected?: LinkStep[]; disabled: boolean; hideIp: boolean;
}) {
  const locale = useLanguage();
  const [{ target, result, error, previous }, setCheck] = useState<Check>({ target: "default" });
  const requestId = useRef(0);
  // WebKit can hide and show the window before React commits a render.
  // Preserve pending work on occlusion only, never across navigation.
  useLayoutEffect(() => {
    if (target === "default") return;
    const retain = scope.canReplay && target !== "direct";
    function markPrevious() {
      if (open && !document.hidden) return;
      if (!open || !retain) ++requestId.current;
      setCheck(check => retain && !check.error && (open || check.result)
        ? { ...check, previous: true } : { target: "default" });
    }
    markPrevious();
    if (!open) return;
    document.addEventListener("visibilitychange", markPrevious);
    return () => document.removeEventListener("visibilitychange", markPrevious);
  }, [open, scope.canReplay, target]);
  const labels = { default: tr("默认"), gpt: "GPT", claude: "Claude", gemini: "Gemini", direct: tr("直连") };
  const automatic = target === "default";
  const loading = !automatic && !result && !error;
  async function check(next: Choice) {
    const id = ++requestId.current;
    setCheck({ target: next, previous: document.hidden && next !== "direct" && scope.canReplay });
    if (next === "default") return;
    try {
      const started = Date.now();
      const response = await api.probeTargetPath(next);
      if (id !== requestId.current) return;
      if (!matchesObservation(scope, next, response, started)) {
        setCheck({ target: next, error: tr("检测记录不匹配，请重新检测。") });
        return;
      }
      setCheck(check => ({ ...check, result: response }));
    } catch (err) {
      if (id !== requestId.current) return;
      const message = (err as { message?: string } | null)?.message;
      setCheck({ target: next, error: message && !message.startsWith("Network ")
        ? statusLabel(message) : tr("当前网络或策略已变化，请重新检查。") });
    }
  }

  const path = automatic ? current?.observed : result?.path;
  const checked = automatic ? current?.checked_at : result?.checked_at;
  const port = automatic ? current?.port : result?.port;
  const tun = automatic ? (current?.source.kind === "tun" ? current.source.interface_name : null) : result?.tun_interface;
  const nodes = open ? hops(path?.steps ?? [], hideIp) : [];
  // A trailing unresolved selector is not proof that the preceding relay
  // was the final outbound. An empty connection list also cannot exclude TUN.
  const last = path?.steps.at(-1)?.kind === "group" ? undefined : nodes.at(-1);
  const system = target === "direct" && !tun && !last;
  const region = open ? regionName(path?.country_code, locale) : null;
  const googleRegion = target === "gemini" && !!region;
  const replay = previous && result;
  const summary: Summary = automatic ? defaults : {
    heading: replay ? tr("上次 · {0}", labels[target]) : last ? labels[target] + " ·" : "",
    node: last?.name ?? (replay ? tr("待确认") : system && result ? tr("系统直连") : labels[target]),
    exitLabel: target === "gemini" ? tr("Google 识别地区") : tr("出口"),
    exit: loading ? tr("检测中…") : error ? tr("检测失败") : region ?? tr("待确认"),
  };
  function toggle() {
    if (open && !automatic) void check("default");
    onToggle();
  }

  const site = path?.host === "www.cloudflare.com" ? "Cloudflare" : path?.host;
  const description = !last && !system ? tr("{0} 已响应，所用节点未知。", site)
    : googleRegion ? site + " · " + tr("Google 识别地区为{0}。", region)
    : target === "gemini" ? tr("{0} 已响应，Google 识别的地区未知。", site)
    : region ? tr("访问 {0} 时，出口在{1}。", site, region) : tr("{0} 已响应，出口地区未知。", site);
  const note = target === "direct"
    ? !last ? tr("直连仍可能受 VPN 或 TUN 影响。") : tr("本次请求由 TUN 接管")
    : snapshot.tun.status === "disabled" && snapshot.system_proxy.status === "disabled"
      ? tr("当前实例未接管系统代理或 TUN。") : null;
  const config = open && automatic && selected && (!path || selected.length !== path.steps.length ||
    selected.some((s, i) => s.tag !== path.steps[i].tag)) ? hops(selected, hideIp) : null;
  const details = open && (
    <>
      {replay && <div role="status" className="path-previous">
        <strong>{tr("上次检测 · {0}", replay.path.host)}</strong>
        {" · "}{new Date(replay.checked_at).toLocaleString(locale, { hour12: false })}
        {" · "}{tr("查看当前路径请重新检测。")}
      </div>}
      <div className="path-controls">
        <div role="group" aria-label={tr("探测目标")} className="path-targets">
          {(Object.keys(labels) as Choice[]).map(value => (
            <button type="button" key={value} aria-pressed={value === target}
              onClick={() => { if (target !== value) void check(value); }}>{labels[value]}</button>
          ))}
        </div>
        {!automatic && <button type="button" className="path-retry" disabled={loading} onClick={() => void check(target)}>
          <RefreshCw className={loading ? "size-3 animate-spin" : "size-3"} />{tr("重新检测")}
        </button>}
      </div>
      <div aria-live="polite" aria-busy={loading}>
        {!path || !checked ? <div className="path-empty">
          {error ?? (loading ? tr("正在检测访问 {0} 的路径…", labels[target])
            : disabled ? tr("监测已关闭") : tr("等待下一次线路检测"))}
        </div> : <>
          <ol className="path-track" data-long={nodes.length > 3 || undefined}
            aria-label={replay ? tr("上次访问") : tr("本次访问")}>
            <li><Laptop /><b>{tr("本机")}</b><small>NodalRoute</small></li>
            {system ? <li><Globe /><b>{tr("系统路由")}</b><small>{tr("未使用代理端口")}</small></li>
              : <li>{tun ? <Shield /> : <Globe />}<b>{tun ? "TUN" : tr("代理端口")}</b><small>{tun ?? port}</small></li>}
            {nodes.map((node, i) => (
              <li key={i}>
                <Route /><b>{node.name}</b>
                <small>{node.groups ? tr("策略组 · {0}", node.groups)
                  : node.kind === "proxy" ? tr("代理节点") : tr("出站")}</small>
              </li>
            ))}
            {!last && !system && <li data-known="false"><Route /><b>{tr("待确认")}</b><small>{tr("出站")}</small></li>}
            <li data-known={!!region}>{region ? <MapPin /> : <Globe />}
              <b>{region ? region + " · " + path.country_code : site}</b>
              <small>{googleRegion ? tr("Google 识别地区") : region ? tr("公网出口") : tr("目标站点")}</small>
            </li>
          </ol>
          <div className="path-caption">
            <span>{description}</span>
            <span>{result && <>HTTP {result.http_status} · {result.latency_ms} ms · </>}
              {tr("实测于 {0}", new Date(checked).toLocaleTimeString(locale, { hour12: false }))}</span>
          </div>
          {note && <div className="path-hint">{note}</div>}
        </>}
        {!!config?.length && <div className="path-config">{tr("配置路径")}　{config.map(n => n.name).join(" → ")}</div>}
      </div>
    </>
  );

  return (
    <section className="overview-path hig-card rounded-2xl" aria-label={tr("网络链路")}>
      <button type="button" className="path-summary" aria-expanded={open} aria-controls="path-detail" onClick={toggle}>
        <Route className="size-4 shrink-0 text-[var(--ds-accent)]" />
        <span className="path-node">
          {summary.heading && <span>{summary.heading}</span>}
          <b title={summary.node}>{summary.node}</b>
        </span>
        <span className="path-exit"><span>{summary.exitLabel}</span><b>{summary.exit}</b></span>
        {protection}
        <span className="path-toggle">{open ? tr("收起链路") : tr("查看链路")}<ChevronDown className="size-4" /></span>
      </button>
      <div id="path-detail" hidden={!open}>{details}</div>
    </section>
  );
}
