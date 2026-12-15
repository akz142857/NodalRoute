import { tr } from "../../interface";
import { useEffect, useRef, useState } from "react";
import { FlaskConical, Radio } from "lucide-react";
import { api, formatError, formatOrigin, maskIp } from "../../api";
import type { ProfileMeta, RuleLabInput, RuleLabLiveProbe, RuleLabTrace } from "../../types";
import { describeRule, RawRule } from "./common";

function RuleDetail({ value }: { value: string | null }) {
  return value ? <details className="act-disclosure">
    <summary>{tr("查看原始规则")}</summary>
    <RawRule value={value} />
  </details> : null;
}

function Trace({ trace }: { trace: RuleLabTrace }) {
  const skipped = "Target is a literal IP; DNS resolution skipped.";
  const skipDns = trace.notes.includes(skipped);
  return <section className="act-card hig-card">
    <h3>{tr("推演结果")}</h3>
    <div className="act-path">{trace.resolution_chain.join(" → ") || trace.final_outbound}</div>
    <div className="act-pair">
      <div>
        <h4>{tr("DNS 解析器")}</h4>
        <strong>{skipDns ? tr("目标为 IP，无需解析") : trace.dns_server || (trace.matched_dns_rule ? tr("默认解析器") : tr("未指定"))}</strong>
        {trace.matched_dns_rule && <p>{describeRule(trace.matched_dns_rule)}</p>}
        <RuleDetail value={trace.matched_dns_rule} />
      </div>
      <div>
        <h4>{tr("路由出口")}</h4>
        <strong>{trace.final_outbound}</strong>
        <p>{trace.matched_route_rule ? describeRule(trace.matched_route_rule) : tr("默认路由")}</p>
        {trace.rule_origin && <p>{tr("来源 · ")}{formatOrigin(trace.rule_origin)}</p>}
        <RuleDetail value={trace.matched_route_rule} />
      </div>
    </div>
    {trace.notes.filter(note => note !== skipped).map((note, i) => <p key={i} className="act-muted mt-2">{note}</p>)}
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
  profiles: ProfileMeta[];
  defaultProfile?: string;
  initial?: RuleLabInput;
  hideIp: boolean;
}

export function RuleLab({ profiles, defaultProfile, initial, hideIp }: Props) {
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
  const generation = useRef(0);
  const invalidPort = port !== "" && (!/^\d+$/.test(port) || Number(port) < 1 || Number(port) > 65535);
  const invalid = invalidPort || !target.trim();

  useEffect(() => {
    generation.current++;
    setPending(undefined);
    setTrace(undefined);
    setProbe(undefined);
    setError("");
  }, [profile, target, port, network, processName]);

  async function run(kind: "simulation" | "live") {
    if (invalid || pending) return;
    const request = ++generation.current;
    const input = { target: target.trim(), port: port ? Number(port) : null, network, process_name: processName.trim() || null };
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
        <button className="act-button hig-bezel" type="button" disabled={invalid || !!pending} onClick={() => void run("live")}>
          <Radio size={14} />{pending === "live" ? tr("实测中…") : tr("实测直连与代理")}
        </button>
      </div>
      <p className="act-muted mt-2">{tr("推演使用所选配置。实测会向目标发送 HTTP(S) 请求，使用当前运行的内核，忽略协议和进程条件。")}</p>
      {!profile && <p className="mt-2">{tr("请先导入配置以进行分流推演。")}</p>}
      {(invalidPort || error) && <p className="act-danger mt-2" role="alert">{invalidPort ? tr("请输入 1 到 65535 之间的整数端口") : error}</p>}
    </form>
    {probe && <Live probe={probe} hideIp={hideIp} />}
    {trace && <Trace trace={trace} />}
  </div>;
}
