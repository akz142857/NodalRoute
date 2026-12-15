import { useState } from "react";
import { CloudUpload, Plus } from "lucide-react";
import { api, formatError } from "../../api";
import type { AppSettings, ProfileMeta, RoutingMode } from "../../types";
import { ConfirmAction, Group, Row, Remove, type SettingsEditor } from "./Controls";

export function BackupSettings({ settings, change, password, setPassword, dirty, busy, setBusy, onRestore, onNotify }: SettingsEditor & {
  password: string; setPassword: (value: string) => void; dirty: boolean;
  busy: boolean; setBusy: (value: boolean) => void; onRestore: () => Promise<void>; onNotify: (msg: string) => void;
}) {
  const [phrase, setPhrase] = useState("");
  const disabled = dirty || busy || !settings.webdav_url?.trim() || !phrase.trim();
  async function upload() {
    setBusy(true);
    try {
      await api.uploadEncryptedBackup(phrase.trim());
      setPhrase("");
      onNotify("已加密并上传备份");
    } catch (error) {
      onNotify(formatError(error));
    } finally {
      setBusy(false);
    }
  }
  return <>
    <Group title="WebDAV 服务器">
      <Row title="服务器地址">
        <input className="pref-field w-80" aria-label="WebDAV 地址" value={settings.webdav_url ?? ""} placeholder="https://dav.example.com/nodalroute"
          onChange={e => change({ webdav_url: e.target.value.trim() ? e.target.value : null })} />
      </Row>
      <Row title="用户名">
        <input className="pref-field w-64" autoComplete="off" aria-label="WebDAV 用户名" value={settings.webdav_username ?? ""}
          onChange={e => change({ webdav_username: e.target.value.trim() ? e.target.value : null })} />
      </Row>
      <Row title="密码" hint="留空保留已保存的密码。">
        <input type="password" autoComplete="new-password" className="pref-field w-64" aria-label="WebDAV 密码"
          value={password} onChange={e => setPassword(e.target.value)} />
      </Row>
    </Group>
    <Group title="端到端加密备份" note="备份使用 AES-256-GCM 加密，文件上限为 256 MiB。请妥善保管加密口令，恢复时需要使用同一口令。">
      <Row title="加密口令" hint="仅用于本次操作，不会上传至服务器。">
        <input type="password" autoComplete="off" className="pref-field w-64" aria-label="加密口令"
          value={phrase} onChange={e => setPhrase(e.target.value)} />
      </Row>
      <div className="pref-commands">
        <button className="pref-button" disabled={disabled} onClick={upload}><CloudUpload className="size-3.5" aria-hidden />加密上传备份</button>
        <ConfirmAction label="恢复配置" disabled={disabled} message="从 WebDAV 恢复后，本地配置会发生变化。请检查恢复的订阅和覆写规则。"
          onConfirm={async () => {
            setBusy(true);
            try {
              const [profiles, overrides] = await api.restoreEncryptedBackup(phrase.trim());
              setPhrase("");
              await onRestore();
              onNotify(`已恢复 ${profiles} 个订阅和 ${overrides} 个覆写层。请检查停用的脚本和规则。`);
            } finally {
              setBusy(false);
            }
          }} />
        {dirty && <span className="pref-hint">请先保存设置。</span>}
      </div>
    </Group>
  </>;
}

type ContextRule = AppSettings["context_rules"][number];
const actions = {
  switch_routing_mode: "切换路由模式",
  switch_profile: "切换配置",
  enable_system_proxy: "开启系统代理",
  disable_system_proxy: "关闭系统代理",
};
const modes = { rule: "规则分流", global: "全局代理", direct: "全局直连" };

export function WifiSettings({ settings: { context_rules: rules }, change, profiles }: SettingsEditor & { profiles: ProfileMeta[] }) {
  const [ssid, setSsid] = useState("");
  const [kind, setKind] = useState<ContextRule["action"]["type"]>("switch_routing_mode");
  const [mode, setMode] = useState<RoutingMode>("direct");
  const [profile, setProfile] = useState("");
  const profileId = profile || profiles[0]?.id || "";
  function add() {
    const action: ContextRule["action"] = kind === "switch_profile" ? { type: kind, profile_id: profileId }
      : kind === "switch_routing_mode" ? { type: kind, mode } : { type: kind };
    const rule = { id: `ctx-${Date.now()}`, name: `Wi-Fi: ${ssid.trim()}`, enabled: true, ssid_pattern: ssid.trim(), action };
    change({ context_rules: [...rules, rule] });
    setSsid("");
  }
  function describe(action: ContextRule["action"]) {
    if (action.type === "switch_routing_mode") return `切换至${modes[action.mode]}`;
    if (action.type === "switch_profile") return `使用配置 · ${profiles.find(p => p.id === action.profile_id)?.name ?? "配置不可用"}`;
    return actions[action.type];
  }
  return <>
    <Group title="添加场景" note="当连接的 Wi-Fi 名称包含指定关键词时，自动执行所选操作。">
      <Row title="Wi-Fi 名称包含">
        <input className="pref-field w-56" aria-label="Wi-Fi 名称" placeholder="输入 SSID 关键词" value={ssid} onChange={e => setSsid(e.target.value)} />
      </Row>
      <Row title="执行操作">
        <select className="pref-field" aria-label="执行操作" value={kind} onChange={e => setKind(e.target.value as typeof kind)}>
          {Object.entries(actions).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
        </select>
      </Row>
      {kind === "switch_routing_mode" && <Row title="路由模式">
        <select className="pref-field" aria-label="路由模式" value={mode} onChange={e => setMode(e.target.value as RoutingMode)}>
          {Object.entries(modes).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
        </select>
      </Row>}
      {kind === "switch_profile" && <Row title="订阅配置">
        <select className="pref-field" aria-label="订阅配置" value={profileId} onChange={e => setProfile(e.target.value)}>
          {!profiles.length && <option value="">请先导入配置</option>}
          {profiles.map(p => <option key={p.id} value={p.id}>{p.name}</option>)}
        </select>
      </Row>}
      <div className="pref-commands justify-end">
        <button className="pref-button" disabled={!ssid.trim() || (kind === "switch_profile" && !profiles.some(p => p.id === profileId))} onClick={add}>
          <Plus className="size-3.5" />添加场景
        </button>
      </div>
    </Group>
    {rules.length > 0 && <Group title="已添加的场景">
      {rules.map(rule => <Row key={rule.id} title={rule.ssid_pattern} hint={describe(rule.action)}>
        <button role="switch" className="hig-switch" aria-label={`启用 ${rule.ssid_pattern}`} aria-checked={rule.enabled}
          onClick={() => change({ context_rules: rules.map(r => r === rule ? { ...r, enabled: !r.enabled } : r) })}>
          <span className="hig-switch-thumb" />
        </button>
        <Remove label={`删除 ${rule.ssid_pattern}`} onClick={() => change({ context_rules: rules.filter(r => r !== rule) })} />
      </Row>)}
    </Group>}
  </>;
}
