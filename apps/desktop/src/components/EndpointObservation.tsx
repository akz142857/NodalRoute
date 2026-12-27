import { tr } from "../interface";
import { scrubIpAddresses } from "../ipPrivacy";
import type { AiEndpointProbe, EndpointTrend } from "../types";

function responseLabel(ep: AiEndpointProbe) {
  if (!ep.reachable) return ep.error === "Redirect" ? tr("跳转失败") : tr("无响应");
  if (ep.cf_mitigated != null) return tr("WAF 挑战");
  if (ep.geo_blocked) return tr("拒访");
  if (ep.status_code === 429) return tr("请求受限");
  if (ep.status_code === 405) return tr("方法不支持");
  if (ep.status_code === 401) return tr("需要认证");
  return tr("有响应");
}

export function EndpointObservation({ ep, trend, samples, hideIp }: {
  ep: AiEndpointProbe;
  trend?: EndpointTrend;
  samples?: number;
  hideIp: boolean;
}) {
  const timing = ep.timing;
  const label = scrubIpAddresses(ep.name || ep.host, hideIp);
  const color = !ep.reachable || ep.geo_blocked ? "text-[var(--ds-red)]"
    : ep.cf_mitigated != null || (ep.status_code ?? 0) >= 400 || (ep.latency_ms ?? 0) > 800
      ? "text-[var(--ds-amber)]" : "text-[var(--ds-green)]";
  return (
    <div className="min-w-0 py-2">
      <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-1">
        <span className="truncate font-medium" title={scrubIpAddresses(ep.host, hideIp)}>{label}</span>
        <div className="flex flex-wrap items-center gap-2 tabular-nums">
          <span className={color} title={ep.error ? scrubIpAddresses(ep.error, hideIp) : undefined}>
            {timing?.first_redirect != null && <>{timing.first_redirect} → </>}
            {ep.status_code} {responseLabel(ep)}
          </span>
          {ep.reachable && ep.latency_ms != null && <span className="mono">{ep.latency_ms} ms</span>}
        </div>
      </div>
      {trend && samples != null && samples > 1 && (
        <div className="mt-1 text-[10.5px] text-[var(--ds-text-secondary)] tabular-nums">
          {tr("近 {0} 次 · 响应 {1} 次", samples, trend.responses)}
          {trend.responses > 0 && (
            <span className="whitespace-nowrap">
              {" · "}{tr("挑战率 {0}%（{1}/{2}）",
                Math.round(100 * trend.challenges / trend.responses), trend.challenges, trend.responses)}
            </span>
          )}
          {trend.p50_ms != null && trend.p95_ms != null && <> · <span className="whitespace-nowrap">P50 {trend.p50_ms} ms · P95 {trend.p95_ms} ms</span></>}
        </div>
      )}
      {timing && (
        <details className="mt-1 text-[10.5px] text-[var(--ds-text-secondary)] tabular-nums">
          <summary className="cursor-pointer">
            {timing.connection_ms == null ? tr("复用连接") : tr("建连 {0} ms", timing.connection_ms)}
            {" · "}{tr("收到响应头 {0} ms", timing.headers_ms)}
            {timing.wait_ms > 0 && <> · {tr("含等待共 {0} ms", timing.wait_ms + timing.headers_ms)}</>}
          </summary>
          <p className="mt-1">{tr("第 {0} 次尝试 · 请求前等待 {1} ms", timing.attempts, timing.wait_ms)}</p>
          {timing.same_trace_connection != null && <p>{timing.same_trace_connection
            ? tr("本次请求与出口检测共用同一条连接。")
            : tr("本次请求与出口检测使用不同连接，无法确认出口一致。")}</p>}
          {ep.cf_mitigated != null && timing.redirected != null && <p>{timing.redirected
            ? timing.login_page ? tr("跳转到登录页后收到挑战。") : tr("挑战来自跳转后的地址。")
            : tr("原请求地址返回了挑战，无法据此判定 IP 信誉。")}</p>}
          {timing.connection_ms != null && <p>{timing.dns_ms != null
            ? tr("建连包含本地 DNS {0} ms、TCP 和 TLS。", timing.dns_ms)
            : tr("建连包含 TCP、可能的代理隧道和 TLS。未单独测得 DNS。")}</p>}
          <p>{tr("响应头计时包含建连和重定向，不含请求前等待。挑战或拒访响应也计入统计。")}</p>
        </details>
      )}
    </div>
  );
}
