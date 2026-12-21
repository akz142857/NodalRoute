import { tr } from "../../interface";
import { useEffect, useRef, useState } from "react";
import { FlaskConical, Radio } from "lucide-react";
import { api, formatError, formatOrigin, maskIp } from "../../api";
import type { PathEvidence, ProfileMeta, RuleLabInput, RuleLabLiveProbe, RuleLabTrace } from "../../types";
import { ConfirmSheet } from "../../components/ConfirmSheet";
import { describeRule, privateLabel, RawRule } from "./common";

function RuleDetail({ value }: { value: string | null }) {
  const [expanded, setExpanded] = useState(false);
  return value ? <details className="act-disclosure" onToggle={e => setExpanded(e.currentTarget.open)}>
    <summary>{tr("查看原始规则")}</summary>
    {expanded && <RawRule value={value} />}
  </details> : null;
}

function Evidence({ data, hideIp }: { data: PathEvidence; hideIp: boolean }) {
  const status = {
    observed: tr("已匹配一条活动连接"),
    uncertain: tr("连接时间或归属无法确认"),
    absent: tr("未观察到匹配的活动连接"),
    ambiguous: tr("多条连接匹配，无法唯一归因"),
    offline: tr("内核待机，仅显示推演"),
    other_profile: tr("运行中的配置与所选配置不同"),
    unavailable: tr("当前无法读取连接"),
    port_required: tr("请填写端口以匹配实际连接"),
  };
  const mode = { rule: tr("规则分流"), global: tr("全局代理"), direct: tr("全局直连") };
  return <div className="act-pair mt-3">
    <div>
      <h4>{tr("实际连接")} · {new Date(data.observed_at).toLocaleTimeString()}</h4>
      <strong>{data.chains.length ? privateLabel(data.chains.join(" → "), hideIp) : status[data.status]}</strong>
      {data.started_at && <p>{status.observed} · {new Date(data.started_at).toLocaleTimeString()}</p>}
      <p>{tr("连接记录无法证明实际 DNS 路径。")}</p>
    </div>
    <div>
      <h4>{tr("路由与 DNS 版本")} · {mode[data.mode]}</h4>
      <strong>{!data.applied || !data.preview ? tr("运行版本未知") :
        data.preview === data.applied ? tr("预览与运行文件一致") : tr("预览与运行文件不同")}</strong>
      <p>{tr("预览")} {data.preview?.slice(0, 10) || "—"}{data.applied && " · " + tr("运行文件") + " " + data.applied.slice(0, 10)}</p>
      {data.managed_digest && <p>{tr("托管规则")} · {data.managed_digest.slice(0, 10)}</p>}
    </div>
  </div>;
}

function Trace({ trace, hideIp }: { trace: RuleLabTrace; hideIp: boolean }) {
  const skipped = "Target is a literal IP; DNS resolution skipped.";
  const skipDns = trace.notes.includes(skipped);
  const dnsUnknown = trace.notes.includes("DNS match requires runtime evidence.");
  const unresolved = trace.final_outbound === "unknown";
  const outbound = unresolved ? tr("需运行时验证") : trace.final_outbound === "action:reject" ? tr("已阻止") : trace.final_outbound;
  return <section className="act-card hig-card">
    <h3>{tr("推演结果")}</h3>
    <div className="act-path">{trace.final_outbound.startsWith("action:") ? outbound : privateLabel(trace.resolution_chain.join(" → ") || outbound, hideIp)}</div>
    <div className="act-pair">
      <div>
        <h4>{tr("DNS 解析器")}</h4>
        <strong>{skipDns ? tr("目标为 IP，无需解析") : dnsUnknown ? tr("需运行时验证") : trace.dns_server === "action:reject" ? tr("拒绝解析") : privateLabel(trace.dns_server || "", hideIp) || (trace.matched_dns_rule ? tr("默认解析器") : tr("未指定"))}</strong>
        {trace.matched_dns_rule && <p>{privateLabel(describeRule(trace.matched_dns_rule), hideIp)}</p>}
        {!hideIp && <RuleDetail value={trace.matched_dns_rule} />}
      </div>
      <div>
        <h4>{tr("路由出口")}</h4>
        <strong>{privateLabel(outbound, hideIp)}</strong>
        <p>{trace.matched_route_rule ? privateLabel(describeRule(trace.matched_route_rule), hideIp) : tr("默认路由")}</p>
        {trace.rule_origin && <p>{tr("来源 · ")}{formatOrigin(trace.rule_origin)}</p>}
        {!hideIp && <RuleDetail value={trace.matched_route_rule} />}
      </div>
    </div>
    {trace.evidence && <Evidence data={trace.evidence} hideIp={hideIp} />}
    {trace.notes.filter(note => note !== skipped).map((note, i) => <p key={i} className="act-muted mt-2">
      {note === "DNS match requires runtime evidence." ? tr("DNS 规则需要运行时验证") :
        note === "Global mode routes private-only DNS answers directly." ? tr("推演不查询 DNS。全局代理下，若域名只解析到内网地址，实际连接会直连。") :
        note.startsWith("Rule #") ? tr("规则 {0} 需要运行时验证", note.split(" ")[1]) : note}
    </p>)}
  </section>;
}

function Live({ probe, hideIp }: { probe: RuleLabLiveProbe; hideIp: boolean }) {
  return <section className="act-card hig-card">
    <h3>{tr("HTTP 实测结果")}</h3>
    <div className="act-pair">
      {(["direct", "proxy"] as const).map(key => {
        const latency = probe[`${key}_latency_ms`];
        const status = probe[`${key}_status_code`];
        return <div key={key}>
          <h4>{key === "direct" ? tr("直连") : tr("代理")}</h4>
          {key === "proxy" && !probe.proxy_running ? tr("内核未启动") : probe[`${key}_reachable`]
            ? [tr("可达"), status && "HTTP " + status, latency != null && latency + " ms"].filter(Boolean).join(" · ")
            : <span className="act-danger">{tr("不可达 · ") + (probe[`${key}_error`] || tr("未收到响应"))}</span>}
          {key === "proxy" && probe.proxy_exit_ip &&
            <p>{tr("出口 · ")}{maskIp(probe.proxy_exit_ip, hideIp)} {probe.proxy_exit_country}</p>}
        </div>;
      })}
    </div>
  </section>;
}

interface Props {
  context: string;
  visible: boolean;
  profiles: ProfileMeta[];
  defaultProfile?: string;
  initial?: RuleLabInput;
  hideIp: boolean;
}

export function RuleLab({ profiles, defaultProfile, initial, hideIp, context, visible }: Props) {
  const [selected, setSelected] = useState<string>();
  const profile = profiles.some(p => p.id === selected) ? selected : defaultProfile;
  const [target, setTarget] = useState(initial?.target ?? "claude.ai");
  const [port, setPort] = useState(initial ? String(initial.port ?? "") : "443");
  const [network, setNetwork] = useState(initial?.network ?? "tcp");
  const [processName, setProcessName] = useState(initial?.process_name ?? "");
  const [trace, setTrace] = useState<RuleLabTrace>();
  const [probe, setProbe] = useState<RuleLabLiveProbe>();
  const [pending, setPending] = useState<"simulation" | "live">();
  const [error, setError] = useState("");
  const [confirm, setConfirm] = useState(false);
  const generation = useRef(0);
  const invalidPort = port !== "" && (!/^\d+$/.test(port) || Number(port) < 1 || Number(port) > 65535);
  const invalid = invalidPort || !target.trim();

  useEffect(() => {
    generation.current++;
    setConfirm(false);
    setPending(undefined);
    setTrace(undefined);
    setProbe(undefined);
    setError("");
  }, [profile, target, port, network, processName, context]);
  useEffect(() => { if (!visible) setConfirm(false); }, [visible]);

  async function run(kind: "simulation" | "live") {
    if (invalid || pending) return;
    const request = ++generation.current;
    const input = { target: target.trim(), port: port ? Number(port) : null, network, process_name: processName.trim() || null };
    setConfirm(false);
    setPending(kind);
    setError("");
    try {
      if (kind === "live") {
        setProbe(undefined);
        const host = input.target.includes(":") && !input.target.startsWith("[") && !input.target.includes("/")
          && input.target.split(":").length > 2 ? "[" + input.target + "]" : input.target;
        const result = await api.verifyRuleLabLive(host, input.port);
        if (request === generation.current) setProbe(result);
      } else if (profile) {
        setTrace(undefined);
        const result = await api.simulateRuleLab(profile, input);
        if (request === generation.current) setTrace(result);
      }
    } catch (reason) {
      if (request === generation.current) setError(formatError(reason));
    } finally {
      if (request === generation.current) setPending(undefined);
    }
  }

  // A connection jump mounts a fresh form. Subsequent edits never trigger network requests.
  useEffect(() => { if (initial) void run("simulation"); }, [initial]);

  return <div className="act-stack">
    <form className="act-card hig-card" onSubmit={e => { e.preventDefault(); void run("simulation"); }}>
      <div className="act-form">
        <label>{tr("配置")}<select className="act-field" value={profile ?? ""} title={profiles.find(p => p.id === profile)?.name}
          onChange={e => setSelected(e.target.value)}>
          {!profiles.length && <option value="">{tr("暂无配置")}</option>}
          {profiles.map(p => <option key={p.id} value={p.id}>{p.name}</option>)}
        </select></label>
        <label>{tr("目标域名或 IP")}<input className="act-field" required spellCheck={false} value={target}
          onChange={e => setTarget(e.target.value)} placeholder="example.com" /></label>
        <label>{tr("端口")}<input className="act-field" inputMode="numeric" value={port} placeholder={tr("可选")}
          aria-invalid={invalidPort} onChange={e => setPort(e.target.value)} /></label>
        <label>{tr("协议")}<select className="act-field" value={network} onChange={e => setNetwork(e.target.value)}>
          <option value="tcp">TCP</option><option value="udp">UDP</option>
        </select></label>
        <label>{tr("进程名")}<input className="act-field" value={processName} placeholder={tr("可选")}
          spellCheck={false} onChange={e => setProcessName(e.target.value)} /></label>
      </div>
      <div className="act-buttons">
        <button className="act-button act-primary" type="submit" disabled={!profile || invalid || !!pending}>
          <FlaskConical size={14} />{pending === "simulation" ? tr("推演中…") : tr("推演分流与 DNS")}
        </button>
        <button className="act-button hig-bezel" type="button" disabled={invalid || !!pending} onClick={() => setConfirm(true)}>
          <Radio size={14} />{pending === "live" ? tr("实测中…") : tr("实测直连与代理")}
        </button>
      </div>
      <p className="act-muted mt-2">{tr("推演使用所选配置。实测会向目标发送 HTTP(S) 请求，使用当前运行的内核，忽略协议和进程条件。")}</p>
      {!profile && <p className="mt-2">{tr("请先导入配置以进行分流推演。")}</p>}
      {(invalidPort || error) && <p className="act-danger mt-2" role="alert">{invalidPort ? tr("请输入 1 到 65535 之间的整数端口") : error}</p>}
    </form>
    {confirm && visible && <ConfirmSheet title={tr("实测直连与代理")} destructive={false} action={tr("确认实测")}
      message={tr("将向 {0} 的端口 {1} 发送 HEAD 请求。", target.trim(), port || "443") + " " +
        tr("目标可能看到本机出口地址。直连仍可能经过 TUN。仅测试 HTTP 响应，不验证账号或 DNS 路径。")}
      onCancel={() => setConfirm(false)} onConfirm={() => run("live")} />}
    {probe && <Live probe={probe} hideIp={hideIp} />}
    {trace && <Trace trace={trace} hideIp={hideIp} />}
  </div>;
}
