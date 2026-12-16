import { isWindows } from "../../platform";
import { useState } from "react";
import { ConfirmSheet } from "../ConfirmSheet";
import { Plus } from "lucide-react";
import { tr } from "../../interface";
import type { DnsOverrideSettings, InternalDnsResolver, InternalDnsScene } from "../../types";
import { Group, Remove, Row, Toggle } from "./Controls";

type Settings = DnsOverrideSettings["internal"];

export function PrivateDns({ value, onChange }: { value: Settings; onChange: (next: Settings) => void }) {
  const { enabled, name = "", server, suffixes, additional = [], saved = [] } = value;
  const [removing, setRemoving] = useState<InternalDnsScene>();
  const current: InternalDnsScene = { name: name.trim(), server, suffixes, additional };
  const rows = [current, ...additional];
  const emptyDraft = !current.name && !server.trim() && !suffixes.trim() && !additional.length;
  const duplicate = !!current.name && saved.some(s => s.name.trim().toLowerCase() === current.name.toLowerCase());
  const canSaveScene = !!current.name && !duplicate && rows.every(r => r.server.trim() && r.suffixes.trim());
  const patch = (changes: Partial<Settings>) => onChange({ ...value, ...changes });
  function replace(i: number, change: Partial<InternalDnsResolver>) {
    if (i === 0) patch(change);
    else patch({ additional: additional.map((r, j) => j === i - 1 ? { ...r, ...change } : r) });
  }
  function select(index: number) {
    const next = saved[index] ?? { name: "", server: "", suffixes: "", additional: [] };
    const others = saved.filter((_, i) => i !== index);
    onChange({ ...next, enabled, saved: emptyDraft ? others : [...others, current] });
  }

  return <Group title={tr("内网域名")} note={enabled
    ? tr(isWindows ? "仅保护进入内核的查询。保存后重载内核，场景间隔离缓存。切换网络时请手动选择场景。" : "仅保护进入内核的查询。保存后重载内核或重新开启 TUN，场景间隔离缓存。切换网络时请手动选择场景。")
    : tr("可单独使用，其他域名沿用原来的解析方式。")}>
    <Toggle title={tr("内网域名分流")} hint={tr("指定域名及其子域名通过内网 DNS 解析并直连。其他场景独有的域名将被阻止。")}
      value={enabled} onChange={enabled => patch({ enabled })} />
    {enabled && <>
      <Row title={tr("场景名称")} hint={duplicate ? tr("请为每个 DNS 场景设置不同的名称。") : tr("管理多套配置时需要填写。")}>
        <input className="pref-field w-64" aria-label={tr("场景名称")} placeholder={tr("例如办公、家庭")}
          value={name} aria-invalid={duplicate} maxLength={48} onChange={e => patch({ name: e.target.value })} />
      </Row>
      {rows.map((r, i) => {
        const addressLabel = i ? tr("内网 DNS 地址 {0}", i + 1) : tr("内网 DNS 地址");
        const suffixLabel = i ? tr("域名后缀 {0}", i + 1) : tr("域名后缀");
        return <div key={i} className="border-t hig-hairline">
          <Row title={addressLabel} hint={tr("使用 IP 地址，默认端口为 UDP 53。")}>
            <div className="flex w-64 min-w-0 max-w-[55%] items-center gap-1">
              <input className="pref-field flex-1" aria-label={addressLabel} placeholder={tr("例如 192.168.1.1")}
                value={r.server} onChange={e => replace(i, { server: e.target.value })} />
              {i > 0 && <Remove label={tr("删除 {0}", addressLabel)}
                onClick={() => patch({ additional: additional.filter((_, j) => j !== i - 1) })} />}
            </div>
          </Row>
          <Row title={suffixLabel} hint={tr("多个后缀用逗号分隔。更具体的后缀优先。")}>
            <input className="pref-field w-64" aria-label={suffixLabel} placeholder={tr("例如 corp.example, home.arpa")}
              value={r.suffixes} onChange={e => replace(i, { suffixes: e.target.value })} />
          </Row>
        </div>;
      })}
      <div className="flex flex-wrap justify-between gap-2 border-t hig-hairline px-4 py-3">
        <button type="button" className="pref-button" onClick={() => patch({ additional: [...additional, { server: "", suffixes: "" }] })}>
          <Plus className="size-3.5" aria-hidden />{tr("添加解析器")}
        </button>
        <button type="button" className="pref-button" disabled={!canSaveScene} onClick={() => select(-1)}>
          {tr("保留当前配置并新建场景")}
        </button>
      </div>
      {saved.map((s, i) => <div key={i} className="pref-row" role="group" aria-label={s.name}>
        <div className="min-w-0 flex-1 wrap-anywhere">
          <div className="font-medium">{s.name}</div>
          {[s, ...(s.additional ?? [])].map((r, j) => <p key={j} className="pref-hint">{r.suffixes} → {r.server}</p>)}
        </div>
        <button type="button" className="pref-button" disabled={!canSaveScene && !emptyDraft}
          onClick={() => select(i)}>{tr("切换场景")}</button>
        <Remove label={tr("删除 {0}", s.name)} onClick={() => setRemoving(s)} />
      </div>)}
      {removing && saved.includes(removing) && <ConfirmSheet
        title={tr("删除 DNS 场景？")} action={tr("删除")}
        message={tr("保存并重载后，「{0}」独有的域名将不再受此场景保护，可能使用默认 DNS。", removing.name)}
        onCancel={() => setRemoving(undefined)}
        onConfirm={async () => patch({ saved: saved.filter(s => s !== removing) })} />}
    </>}
  </Group>;
}
