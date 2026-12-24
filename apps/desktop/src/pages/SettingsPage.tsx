import { isWindows, modifier, primaryKey, shortcut } from "../platform";
import { experiences } from "../experience";
import { ensureEnglishLoaded, getEnglishDict, tr, useLanguage } from "../interface";
import React, { Suspense, lazy, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import {
  Activity, ArrowDownCircle, ArrowLeft, Cloud, Cpu, Globe, LoaderCircle, Network, Radar,
  Route, Search, Settings2, ShieldCheck, Sparkles, Wifi, X,
} from "lucide-react";
import { api, formatError } from "../api";
import type { AppSettings, IntelApiKeysStatus, ProfileMeta, RuntimeSnapshot } from "../types";
import { AppleSheet } from "../components/AppleSheet";
import { SidebarVersion } from "../components/SidebarVersion";
import { EvaluationSettings, GeneralSettings, KernelSettings, type KernelProps } from "../components/settings/Application";
import { BackupSettings, WifiSettings } from "../components/settings/Data";
import { AppUpdates } from "../components/settings/AppUpdates";
import type { AppUpdateController } from "../hooks/useAppUpdate";
import { BypassSettings, ConnectionSettings, DnsSettings, SniffSettings, TunSettings } from "../components/settings/Network";
import { useRouteBuddy } from "../buddies";
import "../components/settings/settings.css";

const BuddiesPage = lazy(() => import("./BuddiesPage"));
const BuddyIcon = lazy(() => import("../components/BuddyIcon"));

export type SettingsEntry = "general" | "connection" | "kernel" | "manual" | "updates" | "buddies";
type Props = KernelProps & {
  update: AppUpdateController; snapshot: RuntimeSnapshot; appBusy: boolean; hideIp: boolean;
  entry: SettingsEntry; profiles: ProfileMeta[];
  onProxyOptions: () => void; onOverview: () => void; onClose: () => void;
};

const categories = ([
  { group: "应用", id: "general", title: "通用设置", icon: Settings2, keywords: "偏好设置 外观 主题 浅色 明亮 深色 黑暗 语言 中英文 简体中文 启动与退出 登录 自动运行内核 还原系统代理 日志级别 诊断报告 general log" },
  { group: "应用", id: "updates", title: "应用更新", icon: ArrowDownCircle, keywords: "NodalRoute 升级 版本 关于 下载 检查更新 自动更新 安装 重启 GitHub" },
  { group: "应用", id: "kernel", title: "内核管理", icon: Cpu, keywords: "sing-box singbox 版本 下载 检查更新 自动更新 回退 注册 手动指定 本地路径 kernel" },
  { group: "应用", id: "evaluation", title: "网络评估", icon: Activity, keywords: "连接健康监测 圆环 AI 自动评估周期 测速地址 URL 超时时间 IP 威胁情报 密钥 API Key ipapi.is AbuseIPDB" },
  { group: "应用", id: "buddies", title: "路由伙伴", icon: Sparkles, keywords: "路由伙伴 忍者 炼金师 法师 伙伴 吉祥物 route buddies ninja alchemist wizard" },
  { group: "网络", id: "connection", title: "连接选项", icon: Network, keywords: "混合端口 允许局域网连接 LAN HTTP SOCKS IPv6 QUIC TCP Fast Open AI 策略组 广告 遥测" },
  { group: "网络", id: "tun", title: "虚拟网卡 TUN", icon: ShieldCheck, keywords: "协议栈 路由 MTU 网卡名称 排除网段 CIDR Tailscale 辅助程序 卸载 断线保护 防漂移 Kill Switch 区域锁定" },
  { group: "网络", id: "dns", title: "DNS 设置", icon: Globe, keywords: "域名解析 加密 防泄漏 覆写 Bootstrap 引导 DoH 直连 代理 FakeIP Fake-IP 例外 缓存 自定义 Hosts 内网 办公 家庭 域名后缀 分流 场景" },
  { group: "网络", id: "sniff", title: "域名嗅探", icon: Radar, keywords: "流量识别 排除网段 域名 SNI sniff TLS QUIC CIDR" },
  { group: "网络", id: "bypass", title: "代理绕过", icon: Route, keywords: "绕过系统代理 直连 Bypass 例外 域名 网段" },
  { group: "数据与自动化", id: "backup", title: "同步与备份", icon: Cloud, keywords: "WebDAV 服务器 用户名 密码 端到端 加密口令 上传 恢复配置" },
  { group: "数据与自动化", id: "wifi", title: "Wi-Fi 场景", icon: Wifi, keywords: "WiFi 网络名称 SSID 切换路由 切换配置 系统代理 自动化" },
] as const).filter(c => !isWindows || (c.id !== "tun" && c.id !== "wifi"));
type Category = typeof categories[number]["id"];
const groups = [...new Set(categories.map(item => item.group))];
const accessKeywords = "AI 接入 本地接入 本地AI AI接入 复制给 AI HTTP MCP 客户端 配对 登记 授权 撤销 Codex Claude Code Antigravity local access pair client register revoke assistant".toLowerCase();
// Keep the active search valid when the language changes without statically bundling en.ts into the initial chunk.
function buildSearchText() {
  const dict = getEnglishDict();
  return new Map(categories.map(c => [
    c.id,
    [c.title, c.group, c.keywords, ...(c.id === "general" ? ["体验模式" as const, ...experiences.map(p => p.label)] : [])]
      .flatMap(key => dict ? [key, dict[key]] : [key])
      .join(" ")
      .toLowerCase() + (c.id === "general" ? " " + accessKeywords : ""),
  ]));
}

function validate(s: AppSettings): { page: Category; message: string } | null {
  if (!Number.isInteger(s.mixed_port) || s.mixed_port < 1 || s.mixed_port > 65535)
    return { page: "connection", message: tr("混合端口应为 1 到 65535 之间的整数。") };
  if (!Number.isSafeInteger(s.test_timeout_ms) || s.test_timeout_ms < 500)
    return { page: "evaluation", message: tr("测速超时应为不小于 500 的整数。") };
  if (!Number.isInteger(s.tun.mtu) || s.tun.mtu < 1280 || s.tun.mtu > 9000)
    return { page: "tun", message: tr("MTU 应为 1280 到 9000 之间的整数。") };
  const internal = s.dns_override.internal;
  if (internal.enabled && [internal, ...(internal.additional ?? [])].some(r => !r.server.trim() || !r.suffixes.trim()))
    return { page: "dns", message: tr("请填写内网 DNS 地址和域名后缀，或关闭内网域名分流。") };
  if (internal.enabled && internal.saved?.length) {
    const names = [internal.name ?? "", ...internal.saved.map(s => s.name)].map(n => n.trim().toLowerCase());
    if (names.includes("") || new Set(names).size !== names.length)
      return { page: "dns", message: tr("请为每个 DNS 场景设置不同的名称。") };
  }
  return null;
}

function SettingsPage({ hideIp, entry, onClose, profiles, snapshot, update, onProxyOptions, onOverview, appBusy, ...kernelProps }: Props) {
  useLanguage();
  const { buddy, choose } = useRouteBuddy();
  const tunActive = snapshot.tun.status === "active";
  const proxyActive = snapshot.system_proxy.status === "active";
  const { onNotify, onRefreshData } = kernelProps;
  const [tab, setTab] = useState<Category>(entry === "manual" ? "kernel" : entry);
  const [query, setQuery] = useState("");
  const [initial, setInitial] = useState<AppSettings | null>(null);
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [initialLogin, setInitialLogin] = useState<boolean | null>(null);
  const [login, setLogin] = useState<boolean | null>(null);
  const [keys, setKeys] = useState<[string, string]>(["", ""]);
  const [intel, setIntel] = useState<IntelApiKeysStatus | null>(null);
  const [password, setPassword] = useState("");
  const [saving, setSaving] = useState(false);
  const [syncBusy, setSyncBusy] = useState(false);
  const [confirmExit, setConfirmExit] = useState(false);
  const [error, setError] = useState("");
  const [retry, setRetry] = useState(0);
  const search = useRef<HTMLInputElement>(null);
  const panel = useRef<HTMLDivElement>(null);
  const title = useRef<HTMLHeadingElement>(null);
  const busy = saving || syncBusy || update.status?.phase === "installing" || update.status?.phase === "restoring";

  const [dictLoaded, setDictLoaded] = useState(() => getEnglishDict() !== null);
  useEffect(() => {
    if (dictLoaded) return;
    let alive = true;
    void ensureEnglishLoaded().then(() => { if (alive) setDictLoaded(true); });
    return () => { alive = false; };
  }, [dictLoaded]);
  const searchText = useMemo(() => buildSearchText(), [dictLoaded]);
  const terms = query.trim().toLowerCase().split(/\s+/);
  const matches = categories.filter(c => terms.every(term => searchText.get(c.id)?.includes(term)));
  const current = matches.find(item => item.id === tab) ?? matches[0];
  const active = current?.id;
  const revealAccess = active === "general" && query.trim().length >= 2 && terms.every(term => accessKeywords.includes(term));
  const patch = useMemo(() => {
    if (!initial || !settings) return {};
    // Keep backend fields not edited here, including new guard and scoring options.
    return Object.fromEntries(Object.entries(settings).filter(([key, value]) => {
      const previous = initial[key as keyof AppSettings];
      return previous !== value && JSON.stringify(value) !== JSON.stringify(previous);
    }));
  }, [settings, initial]);
  const dirty = Object.keys(patch).length > 0 || login !== initialLogin || !!password.trim() || keys.some(key => !!key.trim());

  useEffect(() => {
    let live = true;
    setError("");
    api.getSettings().then(data => {
      if (!live) return;
      setInitial(data);
      setSettings(data);
    }).catch(reason => { if (live) setError(formatError(reason)); });
    api.getIntelApiKeysStatus().then(value => { if (live) setIntel(value); }).catch(() => {});
    return () => { live = false; };
  }, [retry]);

  useEffect(() => {
    let live = true;
    let menuChanged = false;
    const update = (enabled: boolean) => {
      if (!live) return;
      setInitialLogin(enabled);
      setLogin(enabled);
    };
    const listening = api.onLaunchAtLogin(enabled => {
      menuChanged = true;
      update(enabled);
    }).catch(() => undefined);
    // Subscribe before reading so a delayed response cannot undo a menu click.
    void listening.then(async () => {
      if (!live) return;
      const current = await api.getLaunchAtLogin();
      if (!menuChanged) update(current);
    }).catch(() => {});
    return () => {
      live = false;
      void listening.then(unlisten => unlisten?.());
    };
  }, []);

  useLayoutEffect(() => { title.current?.focus({ preventScroll: true }); }, []);
  useLayoutEffect(() => { if (panel.current) panel.current.scrollTop = 0; }, [active]);

  function select(id: Category) {
    setTab(id);
    setQuery("");
  }

  function back() {
    if (busy) return;
    if (dirty) setConfirmExit(true);
    else onClose();
  }

  async function save(exit = false) {
    if (busy || !settings || !dirty) return;
    const invalid = validate(settings);
    if (invalid) {
      select(invalid.page);
      setConfirmExit(false);
      setError(invalid.message);
      return;
    }
    setSaving(true);
    setError("");
    try {
      if (Object.keys(patch).length) {
        const latest = await api.getSettings();
        const next = { ...latest, ...patch };
        const saved = await api.updateSettings({ ...next, tun_stack: next.tun.stack });
        setInitial(saved);
        setSettings(saved);
      }
      if (login !== null && login !== initialLogin) {
        const applied = await api.setLaunchAtLogin(login);
        setInitialLogin(applied);
        setLogin(applied);
      }
      if (password.trim()) {
        await api.setWebdavPassword(password.trim());
        setPassword("");
      }
      if (keys.some(key => key.trim())) {
        setIntel(await api.setIntelApiKeys(keys[0].trim() || null, keys[1].trim() || null));
        setKeys(["", ""]);
      }
      await onRefreshData();
      const networkChanged = ["dns_override", "store_fakeip", "sniff", "chain_proxies", "log_level", "mixed_port",
        "allow_lan", "enable_ipv6", "block_quic", "tcp_fast_open", "block_ads_telemetry", "ai_core_stability"]
        .some(key => key in patch);
      const nextStep = "tun" in patch || (tunActive && networkChanged)
        ? (tunActive ? tr("请重新开启 TUN 以应用新参数。") : tr("网卡参数将在下次开启 TUN 时生效。"))
        : networkChanged ? tr("内核参数将在下次启动或重载时生效。") : "";
      onNotify(tr("已保存偏好设置。") + nextStep);
      if (exit) onClose();
    } catch (reason) {
      setError(formatError(reason));
      setConfirmExit(false);
    } finally {
      setSaving(false);
    }
  }

  function undo() {
    setSettings(initial);
    setLogin(initialLogin);
    setPassword("");
    setKeys(["", ""]);
    setError("");
  }

  const handleKey = React.useEffectEvent((event: KeyboardEvent) => {
    if (event.defaultPrevented || event.isComposing || event.keyCode === 229 || event.repeat || document.querySelector("dialog:modal")) return;
    if (event.key === "Escape") {
      event.preventDefault();
      if (query) setQuery("");
      else back();
    } else if (primaryKey(event) && !event.altKey && !event.shiftKey) {
      switch (event.key.toLowerCase()) {
        case "f": case "k": event.preventDefault(); search.current?.focus(); search.current?.select(); break;
        case "s": event.preventDefault(); void save(); break;
        case ",": case "[": event.preventDefault(); back(); break;
      }
    }
  });
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => handleKey(event);
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const editor = settings && {
    settings,
    change: (fields: Partial<AppSettings>) => {
      setSettings(prev => prev && { ...prev, ...fields });
      setError("");
    },
  };
  const pages: Record<Category, React.ReactNode> | null = editor && {
    general: <GeneralSettings {...editor} revealAccess={revealAccess} snapshot={snapshot} onNotify={onNotify} login={login} setLogin={setLogin} />,
    updates: <AppUpdates {...editor} update={update} dirty={dirty} snapshot={snapshot} appBusy={appBusy}
      onProxyOptions={onProxyOptions} onOverview={onOverview} />,
    kernel: <KernelSettings {...editor} {...kernelProps} showRegistration={entry === "manual"} />,
    evaluation: <EvaluationSettings {...editor} keys={keys} setKeys={setKeys} status={intel} setStatus={setIntel} />,
    buddies: (
      <div className="py-6">
        <Suspense fallback={null}>
          <BuddiesPage buddy={buddy.id} pats={buddy.pats} onChoose={choose} />
        </Suspense>
      </div>
    ),
    connection: <ConnectionSettings {...editor} />,
    tun: <TunSettings hideIp={hideIp} {...editor} active={tunActive} />,
    dns: <DnsSettings {...editor} />,
    sniff: <SniffSettings {...editor} />,
    bypass: <BypassSettings {...editor} active={proxyActive} />,
    backup: <BackupSettings {...editor} password={password} setPassword={setPassword} dirty={dirty}
      busy={busy} setBusy={setSyncBusy} onNotify={onNotify} onRestore={async () => {
        const fresh = await api.getSettings();
        setInitial(fresh);
        setSettings(fresh);
        await onRefreshData();
      }} />,
    wifi: <WifiSettings {...editor} profiles={profiles} />,
  };

  return (
    <div className="preferences flex size-full min-w-0">
      <aside className="hig-sidebar flex shrink-0 flex-col border-r hig-hairline">
        <SidebarVersion update={update} onOpen={() => select("updates")} />
        <div className="px-3">
          <button className="pref-nav-item font-medium disabled:opacity-50" disabled={busy} onClick={back} aria-keyshortcuts={modifier + "+["}>
            <ArrowLeft className="size-[17px]" aria-hidden />{tr("返回应用")}
          </button>
          <div className="hig-input mx-0.5 mt-3 flex h-8 items-center gap-2 rounded-full px-2.5 text-[var(--ds-text-secondary)] focus-within:ring-2 focus-within:ring-[var(--ds-accent)]">
            <Search className="size-[15px] shrink-0" aria-hidden />
            <input ref={search} type="text" role="searchbox" aria-label={tr("搜索设置")} aria-keyshortcuts={modifier + "+F"} value={query}
              onChange={event => setQuery(event.target.value)} placeholder={tr("搜索设置")}
              onKeyDown={e => {
                if (e.nativeEvent.isComposing || e.keyCode === 229 || !current) return;
                if (e.key === "Enter") {
                  e.preventDefault();
                  select(current.id);
                  title.current?.focus();
                } else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
                  e.preventDefault();
                  setTab(matches[(matches.indexOf(current) + (e.key === "ArrowDown" ? 1 : -1) + matches.length) % matches.length].id);
                }
              }}
              className="min-w-0 flex-1 bg-transparent text-[var(--ds-text-primary)] outline-none placeholder:text-[var(--ds-text-secondary)]" />
            {query ? <button aria-label={tr("清除搜索")} onClick={() => { setQuery(""); search.current?.focus(); }}><X className="size-3.5" /></button>
              : <span className="text-[11px]" aria-hidden>{shortcut("⌘F")}</span>}
          </div>
        </div>
        <nav aria-label={tr("偏好设置")} className="min-h-0 flex-1 space-y-4 overflow-x-hidden overflow-y-auto px-3 pb-2 pt-4">
          {groups.map(group => {
            const items = matches.filter(item => item.group === group);
            if (!items.length) return null;
            return <div key={group}>
              <div className="mb-1 px-[11px] text-xs font-medium text-[var(--ds-text-secondary)]">{tr(group)}</div>
              {items.map(({ id, title: label, icon: Icon }) => (
                <button key={id} type="button" className="pref-nav-item" aria-current={active === id ? "page" : undefined}
                  onClick={() => {
                    if (id === "buddies" && active === "buddies") choose(buddy.id);
                    else select(id);
                  }}>
                  {id === "buddies" ? (
                    <span className="grid size-[16px] shrink-0 place-content-center" aria-hidden>
                      <Suspense fallback={<Icon className="size-[16px] shrink-0" strokeWidth={1.75} aria-hidden />}>
                        <BuddyIcon key={buddy.id + buddy.pats} buddy={buddy.id} variant="nav" />
                      </Suspense>
                    </span>
                  ) : (
                    <Icon className="size-[16px] shrink-0" strokeWidth={1.75} aria-hidden />
                  )}
                  {tr(label)}
                </button>
              ))}
            </div>;
          })}
        </nav>
      </aside>

      <main aria-label={tr("偏好设置内容")} className="@container flex min-w-0 flex-1 flex-col">
        <header data-tauri-drag-region className="shrink-0 px-6 pb-5 pt-10">
          <h1 tabIndex={-1} ref={title} className="pointer-events-none text-[23px] font-semibold tracking-tight outline-none">
            {tr(current?.title ?? "搜索设置")}
          </h1>
        </header>
        {error && <div role="alert" className="mx-6 mb-3 flex items-center justify-between gap-3 rounded-xl bg-[var(--ds-red)]/10 p-3 text-xs">
          <span className="max-h-24 min-w-0 overflow-y-auto wrap-anywhere">{error}</span>
          {!settings && <button className="pref-button" onClick={() => setRetry(retry + 1)}>{tr("重试")}</button>}
        </div>}
        <div ref={panel} className="min-h-0 flex-1 overflow-x-hidden overflow-y-auto workspace-scroll pb-8">
          {!current && <div role="status" className="flex flex-col items-center gap-3 py-20 text-[var(--ds-text-secondary)]">
            <Search className="size-7" aria-hidden />{tr("没有找到匹配的设置")}
            <button className="pref-button" onClick={() => { setQuery(""); search.current?.focus(); }}>{tr("清除搜索")}</button>
          </div>}
          {!pages && active === "buddies" && (
            <div className="py-6">
              <Suspense fallback={null}>
                <BuddiesPage buddy={buddy.id} pats={buddy.pats} onChoose={choose} />
              </Suspense>
            </div>
          )}
          {!pages && active !== "buddies" && !error && <div role="status" className="inline-flex items-center gap-2 text-[var(--ds-text-secondary)]">
            <LoaderCircle className="size-4 motion-safe:animate-spin" />{tr("正在读取偏好设置…")}
          </div>}
          {pages && <fieldset disabled={busy} className="min-w-0">
            {categories.map(({ id }) => (
              <React.Activity key={id} mode={active === id ? "visible" : "hidden"}>
                <div className="space-y-6">{pages[id]}</div>
              </React.Activity>
            ))}
          </fieldset>}
        </div>
        {(dirty || saving) && <footer className="shrink-0 border-t hig-hairline px-6 py-3">
          <div className="flex items-center gap-2">
            <span role="status" className="mr-auto text-xs text-[var(--ds-text-secondary)]">{saving ? tr("正在保存…") : tr("有未保存的更改")}</span>
            <button className="pref-button" disabled={busy} onClick={undo}>{tr("撤销更改")}</button>
            <button className="pref-button pref-primary" disabled={busy} onClick={() => void save()} aria-keyshortcuts={modifier + "+S"}>{tr("保存设置")}</button>
          </div>
        </footer>}
      </main>
      <AppleSheet open={confirmExit} title={tr("要保存对偏好设置的更改吗？")} dismissOnBackdrop={false}
        onClose={() => { if (!saving) setConfirmExit(false); }}
        maxWidthClass="w-[min(430px,calc(100vw-2rem))]"
        footer={<>
          <button className="pref-button pref-danger mr-auto" disabled={saving} onClick={onClose}>{tr("放弃更改")}</button>
          <button className="pref-button" data-initial-focus autoFocus disabled={saving} onClick={() => setConfirmExit(false)}>{tr("取消")}</button>
          <button className="pref-button pref-primary" disabled={saving} onClick={() => void save(true)}>{tr("保存并返回")}</button>
        </>}>
        <p>{tr("放弃后，本次尚未保存的修改将丢失。")}</p>
      </AppleSheet>
    </div>
  );
}

export default React.memo(SettingsPage);
