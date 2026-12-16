import { useState } from "react";
import { api } from "../api";
import { tr } from "../interface";

export function EmbeddedCheck() {
  const [pending, setPending] = useState(false);
  const [result, setResult] = useState<Awaited<ReturnType<typeof api.checkEmbeddedSupport>> | null>();
  async function check() {
    if (pending) return;
    setPending(true);
    setResult(undefined);
    try {
      setResult(await api.checkEmbeddedSupport());
    } catch {
      setResult(null);
    } finally {
      setPending(false);
    }
  }
  return <section className="hig-card rounded-2xl p-4 space-y-2">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h3 className="text-[13px] font-semibold">{tr("内嵌 Tailscale 兼容性")}</h3>
      <button type="button" className="hig-bezel rounded-lg px-3 py-1.5 text-[12px] disabled:opacity-50" disabled={pending} onClick={check}>
        {pending ? tr("检查中…") : tr("离线检查")}
      </button>
    </div>
    <p className="text-[12px] text-[var(--ds-text-secondary)]">{tr("仅检查当前内核能否读取组网配置。不会登录、加入网络或创建网卡。")}</p>
    <div role="status" className="text-[12px]">
      {result === null ? tr("检查未完成，请先确认内核已安装且完整。") :
        result && <>sing-box {result.version} · {result.accepted ?
          tr("配置检查通过，尚未验证登录或互通。") : tr("此内核未通过组网配置检查。")}</>}
    </div>
  </section>;
}
