import { statusLabel, tr } from "../../interface";
import { useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, RefreshCw, ShieldAlert, XCircle } from "lucide-react";
import { api, formatError } from "../../api";
import type { DoctorReport, NetworkServiceProxy } from "../../types";
import { Empty, endpoint } from "./common";

const status = {
  ok: { get label() { return tr("正常"); }, Icon: CheckCircle2 },
  warning: { get label() { return tr("需留意"); }, Icon: AlertTriangle },
  error: { get label() { return tr("异常"); }, Icon: XCircle },
};

function pacHost(url: string | null) {
  try { return new URL(url || "").hostname || tr("已开启"); } catch { return tr("已开启"); }
}

function Service({ service: s, hideIp }: { service: NetworkServiceProxy; hideIp: boolean }) {
  const active = [s.http_enabled && "HTTP", s.https_enabled && "HTTPS", s.socks_enabled && "SOCKS", s.pac_enabled && "PAC"].filter(Boolean);
  return <details className="act-service">
    <summary>
      <strong>{s.service_name}{s.interface_name && " · " + s.interface_name}</strong>
      <span className="act-muted">{s.is_active ? tr("使用中") : tr("未使用")} · {active.join("、") || tr("未启用代理")}</span>
    </summary>
    <dl className="act-facts">
      {(["http", "https", "socks"] as const).map(key =>
        <div key={key}><dt>{key.toUpperCase()}</dt><dd>{s[`${key}_enabled`]
          ? endpoint(s[`${key}_host`], s[`${key}_port`], hideIp) : tr("关闭")}</dd></div>)}
      <div><dt>PAC</dt><dd>{s.pac_enabled ? endpoint(pacHost(s.pac_url), null, hideIp) : tr("关闭")}</dd></div>
    </dl>
  </details>;
}

interface Props {
  visible: boolean;
  hideIp: boolean;
  onLeaks: () => void;
  onReset: (afterReset: () => void) => void;
}

export function Doctor({ visible, hideIp, onLeaks, onReset }: Props) {
  const [refresh, setRefresh] = useState(0);
  const [report, setReport] = useState<DoctorReport>();
  const [services, setServices] = useState<NetworkServiceProxy[]>();
  const [errors, setErrors] = useState<string[]>([]);
  const [busy, setBusy] = useState(true);
  const reload = () => setRefresh(n => n + 1);

  useEffect(() => {
    if (!visible) return;
    let cancelled = false;
    setBusy(true);
    Promise.allSettled([api.runDoctor(), api.listNetworkServices()]).then(([doctor, network]) => {
      if (cancelled) return;
      setReport(doctor.status === "fulfilled" ? doctor.value : undefined);
      setServices(network.status === "fulfilled" ? network.value : undefined);
      setErrors([
        doctor.status === "rejected" ? tr("检查失败 · ") + formatError(doctor.reason) : "",
        network.status === "rejected" ? tr("无法读取网络服务 · ") + formatError(network.reason) : "",
      ].filter(Boolean));
      setBusy(false);
    });
    return () => { cancelled = true; };
  }, [visible, refresh]);

  return <>
    <div className="act-tools">
      <span className="act-count" role="status">{busy ? tr("检查中…") : report ?
        report.checks.length + tr(" 项检查 · ") + status[report.overall].label : tr("检查未完成")}</span>
      <button className="act-button hig-bezel" onClick={onLeaks}><ShieldAlert size={14} />{tr("检测 DNS 与 UDP")}</button>
      <button className="act-button hig-bezel" disabled={busy} onClick={reload}><RefreshCw size={13} />{tr("重新检查")}</button>
      <button className="act-button hig-bezel" onClick={() => onReset(reload)}>{tr("还原网络…")}</button>
    </div>
    {busy ? <Empty>{tr("正在检查系统代理与网络服务…")}</Empty> :
      <div className="act-scroll">
        <div className="act-stack">
          {errors.map(error => <p key={error} className="act-danger" role="alert">{error}</p>)}
          {report && <section className="act-card hig-card">
            <h3>{tr("检查结果")}</h3>
            {report.checks.map(c => {
              const { label, Icon } = status[c.status];
              return <div key={c.id} className="act-check">
                <Icon size={16} className={"act-" + c.status} />
                <div>
                  <strong>{statusLabel(c.title)}</strong>
                  <dl className="act-facts">
                    <div><dt>{tr("实际")}</dt><dd>{statusLabel(c.actual)}</dd></div>
                    <div><dt>{tr("预期")}</dt><dd>{statusLabel(c.expected)}</dd></div>
                  </dl>
                  {c.fix_hint && <p className="mt-1">{statusLabel(c.fix_hint)}</p>}
                </div>
                <span className="act-muted">{label}</span>
              </div>;
            })}
            {!report.checks.length && <p>{tr("暂无检查结果")}</p>}
          </section>}
          {services && <section className="act-card hig-card">
            <h3>{tr("macOS 网络服务")}</h3>
            {services.map(s => <Service key={s.service_id} service={s} hideIp={hideIp} />)}
            {!services.length && <p>{tr("未找到网络服务")}</p>}
          </section>}
        </div>
      </div>}
  </>;
}
