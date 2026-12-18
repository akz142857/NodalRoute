import { useEffect, useRef, useState } from "react";
import { api, maskIp } from "../api";
import { tr } from "../interface";
import type { BrowserReport, PrivacyPath, AiReadinessReport, LeakDiagnosticsReport, ListenerScope } from "../types";
import { assess, dnsComparison, type PrivacyState } from "../privacyAssessment";
import { copyTextToClipboard } from "../utils/clipboard";

const ipCheck = "https://ipcheck.ing/";
const dnsChecks = [
  ["BrowserLeaks", "https://browserleaks.com/dns"],
  ["DNSLeakTest", "https://www.dnsleaktest.com/"],
] as const;

function pathLabel(path: PrivacyPath) {
  switch (path) {
    case "tunnel": return tr("经当前 TUN");
    case "outside": return tr("未经过当前 TUN");
    case "unavailable": return tr("当前无路由");
    default: return tr("接管未确认");
  }
}

export function PrivacyCheck({ visible, hideIp, onNotify, compact, onOpen, native, exit }: {
  visible: boolean; hideIp: boolean; onNotify: (message: string) => void;
  compact: boolean; onOpen: () => void; native: LeakDiagnosticsReport | null; exit?: AiReadinessReport | null;
}) {
  const [state, setState] = useState<PrivacyState>();
  const [zone, setZone] = useState("");
  const [pending, setPending] = useState(false);
  const [link, setLink] = useState("");
  const [report, setReport] = useState<BrowserReport>();
  const [message, setMessage] = useState("");
  const active = useRef("");
  const cancel = () => {
    const id = active.current;
    active.current = "";
    if (id) void api.cancelBrowserCheck(id).catch(() => {});
    setPending(false);
    setLink("");
  };
  useEffect(() => {
    void api.privacyZone().then(value => setZone(value || "")).catch(() => {});
    const expire = () => {
      cancel();
      setReport(undefined);
      setMessage(tr("网络已变化，请重新检测。"));
    };
    window.addEventListener("offline", expire);
    return () => {
      window.removeEventListener("offline", expire);
      cancel();
    };
  }, []);
  useEffect(() => {
    if (!report) return;
    const timer = window.setTimeout(() => {
      setReport(undefined);
      setMessage(tr("结果已过期，请重新检测。"));
    }, 300_000);
    return () => window.clearTimeout(timer);
  }, [report]);

  const start = async () => {
    const id = crypto.randomUUID();
    active.current = id;
    setReport(undefined);
    setMessage("");
    setPending(true);
    try {
      const result = await api.checkBrowser(id, url => {
        if (active.current === id) setLink(url);
      });
      if (active.current === id) setReport(result);
    } catch {
      if (active.current === id) setMessage(tr("浏览器检测已取消、超时或不可用，请重新检测。"));
    } finally {
      if (active.current === id) {
        active.current = "";
        setPending(false);
        setLink("");
      }
    }
  };
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    if (!visible) return;
    let generation = 0;
    const check = async () => {
      const current = ++generation;
      try {
        const [snap, routes, killSwitch] = await Promise.all([api.getSnapshot(), api.privacyRoutes(), api.killSwitchSession().catch(() => null)]);
        if (current !== generation) return;
        const verified = snap.tun.status === "active" && snap.tun_proxy_ready;
        const path = (value: PrivacyPath) => value === "tunnel" && !verified ? "unknown" : value;
        setState({ snap, exposure: routes.exposure, killSwitch, ipv4: path(routes.ipv4), ipv6: path(routes.ipv6) });
        setFailed(false);
      } catch {
        if (current === generation) { setState(undefined); setFailed(true); }
      }
    };
    void check();
    window.addEventListener("focus", check);
    window.addEventListener("online", check);
    return () => {
      generation++;
      window.removeEventListener("focus", check);
      window.removeEventListener("online", check);
    };
  }, [visible, compact, report, native]);

  const snap = state?.snap;
  const mode = { rule: tr("规则分流"), global: tr("全局"), direct: tr("直连") };
  const indicator = (status?: string) => status === "active" ? tr("已开启")
    : status === "disabled" ? tr("未开启") : tr("待确认");
  const grade = assess(state,report,native);
  const label = {danger:tr("危险"), warning:tr("警告"),unknown:tr("未确认"),sample:tr("本次样本通过")}[grade];
  const tone = {danger:"text-[var(--ds-red)]",warning:"text-[var(--ds-amber)]",unknown:"text-[var(--ds-text-secondary)]",sample:"text-[var(--ds-green)]"}[grade];
  const scope = (s: ListenerScope) => s === "loopback" ? tr("仅本机") : s === "local_test" ? tr("回环可达，本机局域网地址拒绝") : s === "external" ? tr("非回环监听") : tr("待确认");
  const summary = <strong className={tone}>{tr("隐私安全")} · {label}</strong>;
  const risk = grade === "danger" && <p role="alert" className={tone}>{tr("检测到泄露，请暂停登录并检查网络路径。")}</p>;
  if (compact) return <div className="hig-card rounded-2xl px-4 py-3 text-[12px]">
    <button className="flex w-full flex-wrap items-center justify-between gap-2 text-left" onClick={onOpen}>
      {summary}<span className="text-[var(--ds-accent)]">{tr("查看隐私暴露面")} ›</span>
    </button>{risk}
  </div>;
  return (
    <section className="hig-card space-y-3 rounded-2xl p-4 text-[12px]" aria-label={tr("登录前检查")}>
      <div className="flex flex-wrap items-center justify-between gap-1">
        <h3 className="text-[14px] font-semibold">{tr("登录前检查")}</h3>{summary}
      </div>
      {risk}
      {state && snap ? <>
        <dl className="grid gap-3" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(123px, 1fr))" }}>
          {[
            [tr("系统代理"), indicator(snap.system_proxy.status)],
            ["TUN", snap.tun.status === "active" && !snap.tun_proxy_ready ? tr("接管未确认") : indicator(snap.tun.status)],
            [tr("路由模式"), mode[snap.routing_mode]],
            ["IPv4", pathLabel(state.ipv4)], ["IPv6", pathLabel(state.ipv6)],
            ["TUN DNS", snap.tun_dns_ready === true ? tr("已接管") :
              snap.tun_dns_ready === false ? tr("未接管") : tr("待确认")],
          ].map(([name, value]) => <div key={name}>
            <dt className="text-[var(--ds-text-secondary)]">{name}</dt>
            <dd className="mt-1 font-medium">{value}</dd>
          </div>)}
          <div><dt className="text-[var(--ds-text-secondary)]">Kill Switch</dt>
            <dd className="mt-1">{state.killSwitch == null ? tr("待确认") : state.killSwitch ? tr("有记录，待核验") : tr("无保护记录")}</dd></div>
        </dl>
        <div className="rounded-xl bg-black/[.035] px-3 py-2.5 dark:bg-white/5">
          <strong>{tr("代理可见性")}</strong>
          <div className="mt-1 flex flex-wrap gap-x-5 gap-y-1">
            <span>{tr("系统可见")} · {state.exposure.proxy_settings?.join(" / ") ?? tr("待确认")}{state.exposure.proxy_settings?.length === 0 && tr("未开启")}</span>
            {snap.tun.status === "active" && <span>TUN · {snap.tun.interface_name}</span>}
            <span>HTTP / SOCKS · {scope(state.exposure.mixed)}</span>
            <span>{tr("控制接口")} · {scope(state.exposure.controller)} · {state.exposure.auth_required == null ? tr("待确认") :
              state.exposure.auth_required ? tr("拒绝匿名请求") : tr("匿名请求成功")}</span>
          </div>
          <div className="mt-1">{tr("全局路径配置")} · {state.exposure.transport?.map(t => ({
            tls_configured:tr("TLS 配置启用校验"), unverified_tls:tr("TLS 跳过证书校验"),
            plain_proxy:tr("代理未启用 TLS"), unknown:tr("待确认"),
          })[t]).join(" → ") || tr("待确认")}</div>
          {state.exposure.transport?.some(t => t === "plain_proxy" || t === "unverified_tls") &&
            <p className={tone}>{tr("建议检查节点加密和证书设置。此处仅评估配置。")}</p>}
          {state.exposure.mixed === "external" && <p className={tone}>{tr("代理监听了非回环地址。无需共享时，请关闭允许局域网连接并重启内核。")}</p>}
          {(state.exposure.controller === "external" || state.exposure.auth_required === false) && <p className={tone}>{tr("控制接口可能暴露，请停止共享并核查内核配置。")}</p>}
          <div className="mt-1 text-[var(--ds-text-secondary)]">
            {tr("出口信誉")} · {exit?.exit_geo ? [exit.exit_geo.country_code,exit.exit_geo.asn,
              exit.exit_geo.is_hosting && tr("数据中心"),exit.exit_geo.is_proxy && tr("代理标记"),
              exit.proxycheck_type,exit.proxycheck_risk != null && "Risk "+exit.proxycheck_risk,
              new Date(exit.generated_at).toLocaleTimeString()].filter(Boolean).join(" · ") : tr("请在 AI 检测中采样")}
          </div>
        </div>
        {(state.ipv6 === "outside" || state.ipv4 === "outside" || snap.routing_mode === "direct" || snap.tun_dns_ready === false) &&
          <p role="alert" className="text-[var(--ds-amber)]">{tr("存在直连可能。请检查 TUN、IPv6 和分流规则，登录前在浏览器复核。")}</p>}
        <p className="text-[var(--ds-text-secondary)]">{tr("仅检查本机到 Cloudflare 两个地址的路由，其他目标和断线期间仍可能直连。")}</p>
      </> : <p role="status">{failed ? tr("无法读取本机路由，请重新进入此页。") : tr("正在检查…")}</p>}
      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--ds-separator)] pt-3">
        <strong>{report ? tr("浏览器采样 · {0}", new Date(report.generated_at).toLocaleTimeString()) : tr("浏览器未验证")}</strong>
        <div className="flex flex-wrap gap-2">
          <button type="button" className="hig-bezel rounded-lg px-3 py-1.5"
            onClick={() => void copyTextToClipboard(ipCheck, onNotify)}>{tr("复制 IPCheck 链接")}</button>
          {pending && link && <button className="hig-bezel rounded-lg px-3 py-1.5" type="button"
            onClick={() => void copyTextToClipboard(link, onNotify)}>{tr("复制一次性链接")}</button>}
          <button type="button" className="hig-bezel rounded-lg px-3 py-1.5"
            onClick={pending ? cancel : start}>{pending ? tr("取消") : tr("检测登录浏览器")}</button>
        </div>
      </div>
      <div role="status">
        {message}
        {pending && <p>{tr("90 秒内在本机登录浏览器打开一次性链接并开始检测。仅供本机使用，请勿分享。")}</p>}
        {link && <input aria-label={tr("一次性链接")} readOnly value={link} onFocus={e => e.target.select()}
          className="mono mt-1 w-full rounded-lg bg-[var(--ds-surface)] p-2" />}
        {report && <BrowserEvidence report={report} native={native} hideIp={hideIp} />}
      </div>
      {zone && <p className="text-[var(--ds-text-secondary)]">{tr("DNS 采样服务 · {0}", zone)}</p>}
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[var(--ds-text-secondary)]">
        <span>{tr("复制 DNS 检测链接")}</span>
        {dnsChecks.map(([name, url]) => (
          <button key={name} type="button" className="text-[var(--ds-accent)] hover:underline"
            title={url} aria-label={tr("复制 {0} 链接", name)}
            onClick={() => void copyTextToClipboard(url, onNotify)}>
            {name}
          </button>
        ))}
      </div>
      <p className="text-[var(--ds-text-secondary)]">{tr("在登录所用的浏览器配置中打开 {0}，复核网页出口、WebRTC 公网地址和 DNS 解析器。若出现本机公网地址，请暂停登录。", ipCheck)}</p>
    </section>
  );
}

function BrowserEvidence({ report: r, hideIp, native }: { report: BrowserReport; hideIp: boolean; native: LeakDiagnosticsReport | null }) {
  const env = r.environment;
  const comparison = dnsComparison(r,native);
  const explanation = {
    failed:tr("采样服务未返回有效响应，请用备用站复核。"),
    empty:tr("未采到解析器，不能判断是否泄露。"),
    partial:tr("请运行下方系统与代理检测，补充 DNS 对照。"),
    overlap:tr("浏览器与两条路径的解析器均有重合。"),
    different:tr("解析器不同，可能来自轮换或分流，请用备用站复核。"),
    region:tr("解析器地区与出口有差异，请复核 DNS 分流。"),
  }[comparison];
  const addresses = (ips: string[]) => ips.map(ip => maskIp(ip, hideIp)).join(", ") || tr("待确认");
  const observed = r.candidates.some(([type]) => type === "srflx" || type === "prflx");
  const warning = r.exposed ? tr("本机公网地址已暴露，请暂停登录并检查路由。") : r.differs ? tr("网页与 WebRTC 出口不同，请检查分流。")
    : !r.web.length || !observed || !r.ice_complete ? tr("浏览器样本不足，请检查 WebRTC 权限或重试。")
    : tr("已观察到相同出口，仅代表本次样本。");
  return <div className="space-y-1.5 break-words">
    <p className={r.exposed ? "text-[var(--ds-red)]" : "font-medium"}>{warning}
      {!r.has_reference && tr(" · 未取得独立公网地址对照")}</p>
    <div>HTTP · {addresses(r.web)}</div>
    <div>WebRTC · {r.candidates.map(([type, ip]) => type + " " + maskIp(ip, hideIp)).join(", ") || tr("待确认")}
      {r.hidden > 0 && tr(" · 已略去 {0} 个私有或隐藏地址", r.hidden)}</div>
    <div>DNS · {r.dns_source ?? tr("未采样")} · {addresses(r.resolvers)} {r.dns_a && " A"} {r.dns_aaaa && " AAAA"}
      {r.dns_source && r.dns_source !== "Mullvad" && (!r.dns_a || !r.dns_aaaa) && tr(" · DNS 样本不完整")}</div>
    {!!r.resolver_origins?.length && <div>{r.resolver_origins.join(" / ")}</div>}
    <p className="text-[var(--ds-text-secondary)]">{explanation} {tr("解析器地址不代表客户端地址。")}</p>
    {env && <details className="rounded-xl bg-black/[.035] p-3 dark:bg-white/5">
      <summary className="cursor-pointer font-medium">{tr("浏览器环境")} · {env.platform} · {env.language} · {env.timezone}</summary>
      <div className="mt-2 space-y-1 break-all">
        <div>UA · {env.ua}</div>
        <div>WebGL · {env.renderer || tr("待确认")}</div>
        <div>UTC · {env.offset <= 0 ? "+" : "−"}{Math.abs(env.offset)/60} h</div>
        <div>{tr("语音语言样本")} · {env.voice_languages.join(", ") || tr("待确认")}</div>
        <div>{tr("中文字体样本")} · {env.chinese_font ? tr("已观察到") : tr("待确认")}</div>
        {env.chrome_major && <div>Chrome · UA-CH {env.chrome_major}</div>}
        {env.chrome_major && Number(env.ua.match(/Chrome\/(\d+)/)?.[1] ?? env.chrome_major) !== env.chrome_major &&
          <p>{tr("UA 与浏览器报告的主版本不同，请核查浏览器版本。")}</p>}
        {env.platform === "MacIntel" && /Direct3D/i.test(env.renderer) && <p>{tr("平台与渲染后端有差异，请核查浏览器环境。")}</p>}
      </div>
      <p className="mt-2 text-[var(--ds-text-secondary)]">{tr("环境信息仅供诊断，不计分。建议保留浏览器默认标识，检查扩展和 WebRTC 权限。")}</p>
    </details>}
  </div>;
}
