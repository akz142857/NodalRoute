import { copyAI } from "../../components/LocalAI";
import { statusLabel, tr } from "../../interface";
import { useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, RefreshCw, ShieldAlert, XCircle } from "lucide-react";
import { api, formatError } from "../../api";
import type { DoctorReport, NetworkServiceProxy } from "../../types";
import { ConfirmSheet } from "../../components/ConfirmSheet";
import { Empty, endpoint, privateLabel } from "./common";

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
  const [confirm, setConfirm] = useState(false);
  const [repairing, setRepairing] = useState(false);
  const [notice, setNotice] = useState("");
  const reload = () => { setConfirm(false); setRefresh(n => n + 1); };
  const [expiredId, setExpiredId] = useState<string>();
  const repair = services?.length && !errors.length ? report?.repair : undefined;
  const expired = !!repair && expiredId === repair.id;
  useEffect(() => {
    if (!repair || !visible) return;
    const remaining = Date.parse(repair.expires_at) - Date.now();
    const timer = window.setTimeout(() => {
      setExpiredId(repair.id);
      setConfirm(false);
    }, Math.max(0, Math.min(60_000, remaining)));
    return () => window.clearTimeout(timer);
  }, [repair, visible]);
  const impact = repair ? tr("将恢复 {0} 项网络服务接管前的代理、自动配置和绕过列表。连接可能短暂中断。", repair.services) : "";
  async function restore() {
    if (!repair || repairing || !confirm) return;
    setConfirm(false);
    if (expired || !(Date.parse(repair.expires_at) > Date.now())) {
      setNotice(tr("恢复计划已过期，已重新检查。"));
      reload();
      return;
    }
    setRepairing(true);
    try {
      await api.applyDoctorRepair(repair.id);
      setNotice(tr("原代理设置已恢复并读回核对。"));
    } catch {
      setNotice(tr("无法确认恢复结果，请查看最新检查。"));
    } finally {
      setRepairing(false);
      reload();
    }
  }
  useEffect(() => { if (!visible) { setConfirm(false); setNotice(""); } }, [visible]);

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
      <button className="act-button hig-bezel" onClick={copyAI}>{tr("复制给 AI")}</button>
      <button className="act-button hig-bezel" onClick={onLeaks}><ShieldAlert size={14} />{tr("检测 DNS 与 UDP")}</button>
      <button className="act-button hig-bezel" disabled={busy || repairing} onClick={() => { setNotice(""); reload(); }}><RefreshCw size={13} />{tr("重新检查")}</button>
      <button className="act-button hig-bezel" disabled={repairing} onClick={() => onReset(reload)}>{tr("还原网络…")}</button>
    </div>
    {busy ? <Empty>{tr("正在检查系统代理与网络服务…")}</Empty> :
      <div className="act-scroll">
        <div className="act-stack">
          {notice && <p role="status">{notice}</p>}
          {repair && <section className="act-card hig-card space-y-2">
            <h3>{tr("代理仍指向已停止的内核")}</h3>
            <p className="act-muted" role="status">{expired ? tr("恢复计划已过期。请重新检查网络状态。") : impact}</p>
            <div className="act-buttons">
              {expired ? <button className="act-button hig-bezel" onClick={reload}>{tr("重新检查")}</button> :
                <button className="act-button hig-bezel" disabled={repairing} onClick={() => setConfirm(true)}>
                  {repairing ? tr("正在复核…") : tr("恢复原代理设置…")}
                </button>}
            </div>
            {confirm && !expired && <ConfirmSheet title={tr("恢复原代理设置…")} message={impact} action={tr("确认恢复")}
              destructive={false} onCancel={() => setConfirm(false)} onConfirm={restore} />}
          </section>}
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
                    <div><dt>{tr("实际")}</dt><dd>{privateLabel(statusLabel(c.actual), hideIp)}</dd></div>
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
