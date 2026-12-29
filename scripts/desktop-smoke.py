"""Run after pnpm --dir apps/desktop build. Requires Python Playwright and Chromium.

All network requests are fulfilled from dist or denied. IPC uses synthetic fixtures.
Pass a directory to retain screenshots for manual review. Set BROWSER=webkit for WebKit.
NODALROUTE_SMOKE=critical runs the CI subset without the full workspace tour.
For B5 experiments, set B5_DESKTOP_VARIANT to A, B or C after running compare.mjs.
"""
import os
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright
from activity_smoke import ACTIVITY, check_activity

ROOT = Path(__file__).resolve().parents[1]
DESKTOP = ROOT / "apps/desktop"
DIST = (DESKTOP / "dist").resolve()
VARIANT = os.environ.get("B5_DESKTOP_VARIANT")
if VARIANT is not None:
    if VARIANT not in ("A", "B", "C"):
        raise ValueError("Expected B5_DESKTOP_VARIANT=A, B or C")
    DIST = (ROOT / "target/b5-compare" / VARIANT).resolve()
MOCK = r"""
const profiles = Array.from({length: 12}, (_, i) => ({
  id: "p"+i, name: i ? "线路 "+i : "日常网络 · 上海 / Singapore · Long profile name for a small window",
  requires_certificate_probe: i === 1,
  has_remote_url: i === 0, source_kind: "clash_yaml", proxy_count: 18, rule_count: 8,
}));
if (location.search === "?subscriptions") {
  Object.assign(profiles[1], {has_remote_url:true, update_interval_secs:3600, download_via_proxy:false,
    remote_url_display:"https://profile.example.org/***"});
}
const overrides = [{
  id:"a", name:"自定义", enabled:true, kind:"yaml_patch", scope:"global", order:1,
  content:'route:\n  +rules:\n    - domain: ["test.example"]\n      port: 443\n      outbound: "direct"'
}, {id:"b", name:"远程 JS", kind:"js_script", enabled:false, scope:"global", order:2,
  content:"function main(config) {return config;}" }];
window.snap = {telemetry_id:"fixture",revision: 1, kernel: {status: "stopped"}, system_proxy:{status:"disabled"},
  tun:{status:"disabled"}, active_profile_id:"p0", kernel_ready:false, traffic_routed:false,
  routing_mode:"rule", active_kernel_id:null, last_error:null, updated_at:new Date().toISOString()};
if (location.search === "?setup") snap.active_profile_id = null;
if (location.search === "?pins") snap.active_kernel_id = "fixture";
const coreSource = new URLSearchParams(location.search).get("core");
if (coreSource) snap.active_kernel_id = "fixture";
window.calls = [];
window.linkSample = (latency_ms, variation_ms, extra={}) => ({
  link_monitor_enabled:true,
  link_health:{mode:"global",port:7891,source:{kind:"kernel",pid:6,started_at:"t"},
    condition:"healthy",checked_at:new Date().toISOString(),
    host:"www.gstatic.com",samples:[{latency_ms,variation_ms,partial:false}],...extra}
});
window.exitPolicy = {mode:"notify", services:["claude","openai","gemini","antigravity"]};
window.exitState = () => ({
  domains:{openai:["openai.com"],claude:["anthropic.com"],gemini:["gemini.google.com"],antigravity:["antigravity.google"]},
  policy:exitPolicy, applied:snap.kernel_ready || snap.tun_proxy_ready ? exitPolicy : null,
  revision:snap.revision, route:snap.revision, routing_mode:snap.routing_mode, tun:snap.tun.status==="active",
  tun_live_policy:!!snap.liveGuard,
  uncertain:snap.tun.status==="active" && !snap.tun_proxy_ready, lease:window.exitLease || null,
  paths:snap.kernel_ready || snap.tun_proxy_ready ? ["claude","openai","gemini","antigravity"].map((service,i)=>({
    service, host:["api.anthropic.com","api.openai.com","generativelanguage.googleapis.com","cloudcode-pa.googleapis.com"][i],
    path:snap.routing_mode==="direct"?"direct":"proxy"
  })):[],
});
window.isTauri = true;
window.appUpdate = {revision:0, current:"1.0.0", phase:"idle", version:null, notes:null,
  checked_at:null, error:null, downloaded:0, total:null};
window.setUpdate = changes => {
  appUpdate = {...appUpdate, error:null, ...changes, revision:appUpdate.revision+1};
  publish("app-update", appUpdate);
};
window.settings = {
  check_app_updates_on_startup:true,
  mixed_port:7890, allow_lan:false, auto_start_kernel:false, resume_traffic_on_launch:false, auto_restore_on_exit:true,
  auto_update_kernel:true, enable_ipv6:false, block_quic:false, tcp_fast_open:false,
  block_ads_telemetry:false, ai_core_stability:true, store_fakeip:true, log_level:"info",
  default_test_url:"https://www.gstatic.com/generate_204", test_timeout_ms:5000, auto_eval_interval_mins:5, link_monitor_enabled:true,
  tun_stack:"mixed", tun:{stack:"mixed", mtu:1500, interface_name:null, auto_route:true, strict_route:true,
    route_exclude_address:["10.0.0.0/8","100.64.0.0/10","192.168.0.0/16"]},
  dns_override:{enabled:true, mode:"real_ip", bootstrap_dns:"223.5.5.5",
    internal:{enabled:false,server:"",suffixes:""},
    direct_dns:"https://dns.alidns.com/dns-query", remote_dns:"https://1.1.1.1/dns-query",
    fakeip_inet4_range:"198.18.0.0/15", fakeip_inet6_range:"fc00::/18", fakeip_exclude_domains:[], custom_hosts:[]},
  sniff:{enabled:true, override_destination:false, exclude_cidrs:[], exclude_domains:["push.apple.com"]},
  system_proxy_bypass:["localhost","*.local","127.0.0.1","192.168.0.0/16"], chain_proxies:[],
  app_route_rules:[], context_rules:[], webdav_url:null, webdav_username:null, tailscale:{enabled:false}
};
window.addEventListener("contextmenu", e => window.pageMenuBlocked = e.defaultPrevented);
window.proxyConflict = {status:"conflict",conflicts:[
  {service_name:"Wi-Fi",field:"http_proxy",current_value:"on:127.0.0.1:7890",written_value:"on:127.0.0.1:7891",original_value:"off"},
  {service_name:"Wi-Fi",field:"bypass_domains",current_value:"private.example",written_value:"localhost",original_value:""},
]};
const listeners = {};
let rates = [], rateSequence = 0, rateSource = snap.telemetry_id;
window.publish = (name, payload) => {
  if (name === "snapshot" && rateSource !== payload.telemetry_id) {
    rates = []; rateSequence = 0; rateSource = payload.telemetry_id;
  }
  if (name === "telemetry" && payload.kind === "traffic" && !payload.window) {
    rates = [...rates.slice(-47), [Date.now(), payload.up, payload.down]];
    payload = {...payload, window:{source:rateSource,sequence:++rateSequence,samples:rates}};
    if (window.pauseTrafficIPC) return;
  }
  listeners["nodalroute://"+name]?.({payload});
};
const callbacks = [];
window.__TAURI_EVENT_PLUGIN_INTERNALS__ = {
  unregisterListener(event, id) {
    if (listeners[event] === callbacks[id]) delete listeners[event];
    callbacks[id] = null;
  }
};
window.loginListening = () => !!listeners["nodalroute://launch-at-login"];
window.__TAURI_INTERNALS__ = {
  transformCallback(fn) { return callbacks.push(fn)-1; },
  unregisterCallback() {},
  async invoke(cmd, arg) {
    window.calls.push(cmd);
    switch(cmd) {
      case "local_ai_access": return {disabled:false, clients:[], sessions:[], pending:[], recent:[], executable:"/mock/NodalRoute"};
      case "set_interface_preferences": window.nativeUI = arg; return;
      case "plugin:event|listen": listeners[arg.event] = callbacks[arg.handler]; return arg.handler;
      case "plugin:event|unlisten": return;
      case "get_snapshot": return window.snap;
      case "protection_status": return {state:"off", mode:null, count:0};
      case "protection_preview":
        if (window.srScopeDenied) throw {code:"protection_conflict",message:"服务出口不在所选保护范围内。"};
        return {node:"Test A", count:1, service_count:snap.service_route_count, stamp:"fixture"};
      case "app_update_status": return structuredClone(appUpdate);
      case "check_app_update":
        return setUpdate({phase:"available", version:"1.1.0", checked_at:new Date().toISOString(),
          notes:"Improved reconnection after sleep.\n<em>Untrusted notes</em>"});
      case "download_app_update": return setUpdate({phase:"downloading",downloaded:512,total:1024});
      case "cancel_app_update": return setUpdate({phase:"available"});
      case "install_app_update": return setUpdate({phase:"ready",error:"install"});
      case "open_app_releases": return;
      case "exit_protection": return exitState();
      case "service_routes_status":
        return {store_revision:1, kernel_running:snap.kernel_ready, protection_blocked:!!window.srGuard,
          protection_reason:window.srGuard ? "当前保护下只能预览" : null, active_binding_count:window.srBound?1:0,
          services: Object.entries(exitState().domains).map(([service, domains])=>({
            service,domains,intent_kind:"inherit",execution_state:"inactive",observed_connections:0,
            ...(window.srBound===service?{intent_kind:"fixed_node",execution_state:"saved_pending_start",
              node_label:"Same",profile_name:"Sub B"}:{})
          }))};
      case "service_route_candidates":
        return {total:2,next_cursor:null,items:["A","B"].map(ref_id=>({
          ref_id,profile_id:ref_id, profile_name:"Sub "+ref_id, is_active_profile:ref_id==="A",
          tag:window.srLabel || "Same",protocol:"http",selectable:true
        })).filter(n=>!arg.query || n.profile_name.includes(arg.query))};
      case "preview_service_route":
        window.srSelection=arg;
        if (window.srLabel) return {
          service:arg.service,token:null,before_summary:window.srLabel,after_summary:window.srLabel,
          path_preview:window.srLabel,overridden_rules:[window.srLabel],
          blocker_code:window.srBlock || "identity_changed",
          blocker_message:window.srFallback ? null : "Source changed "+window.srLabel,
          conflicts:["Conflict "+window.srLabel]
        };
        return {service:arg.service,token:window.srGuard?null:"test",before_summary:"沿用原分流",
          after_summary:"Same · Sub B",path_preview:"本机 → Same → "+arg.service,
          overridden_rules:[],reload_required:snap.kernel_ready,offline_save_only:!snap.kernel_ready,
          blocker_code:window.srGuard?"protection_conflict":null,
          blocker_message:window.srGuard?"只能预览，原保护与线路保持不变。":null};
      case "apply_service_route":
        if (window.srGuard || arg.token!=="test") throw Error("invalid preview");
        window.srBound=window.srSelection.service;
        return {stage:"saved_pending_start",status:await window.__TAURI_INTERNALS__.invoke("service_routes_status")};
      case "set_exit_protection":
        if(snap.kernel_ready && !arg.reload) throw Error("reload required");
        window.exitPolicy = arg.policy; return exitState();
      case "allow_exit": window.exitLease = {service:arg.service,until:new Date(Date.now()+300000).toISOString()}; return exitState();
      case "revoke_exit": window.exitLease = null; return exitState();
      case "check_embedded_support": return {version:"1.14.9",accepted:true};
      case "inspect_local_network": return {hostname:"test",routes:[],dns_servers:[],interfaces:[],mitm_check:{status:"ok",summary:"ok"}};
      case "inspect_tailscale": return window.tsReport || {installed:false,running:false,conflict_warnings:[],peers:[],self_ips:[]};
      case "enable_tun":
        (window.tunAttempts ||= []).push(arg.allowUnverified);
        throw window.tunError || Error("unexpected TUN startup");
      case "managed_rule_status": return {sources:[{identity:"sample",tag:"geoip-cn",host:"example.org",proxy:false}],
        running:false,loaded:false,record:null,route:0,tun_busy:false};
      case "get_settings":
        if (window.failLoad) throw {message:"模拟读取失败"};
        return structuredClone(window.settings);
      case "update_settings":
        if (window.failSave) throw {message:"模拟保存失败"};
        window.settings = structuredClone(arg.settings);
        return arg.settings;
      case "tun_status": return {installed:false};
      case "get_launch_at_login": return !!window.login;
      case "set_launch_at_login": return window.login = arg.enabled;
      case "check_kernel_update": throw {stage:"KernelPreflight", message:"GitHub 暂时限制了更新请求。请在本地时间 09:10:11 后重试。"};
      case "get_intel_api_keys_status": return {has_ipapi_is_key:false, has_abuseipdb_key:false};
      case "set_intel_api_keys": return {has_ipapi_is_key:!!arg.ipapiIsKey, has_abuseipdb_key:!!arg.abuseipdbKey};
      case "set_webdav_password": return;
      case "get_eval_state": return window.latestEval || {running:false, interval_mins:0};
      case "probe_ai_readiness": throw {stage:"NetProbe", message:"模拟请求中断"};
      case "open_service_status": window.openedService = arg.id; return;
      case "probe_service_statuses":
        window.modelsOnly = arg.modelsOnly;
        if (window.deferStatus) {
          window.deferStatus=false;
          await new Promise(resolve=>window.finishStatus=resolve);
          throw {message:"旧路由结果"};
        }
        if (window.statusFailure) throw {message:"模拟状态查询失败"};
        return {degraded_count:1, via_proxy:false, generated_at:new Date().toISOString(),
          services:[
            {id:"openai",name:"OpenAI / ChatGPT",indicator:"minor",description:"Degraded performance",
              status_url:"https://status.openai.com",affected_components:["Responses"],
              active_incidents:[{name:"Elevated errors",status:"investigating"}]},
            {id:"claude",name:"Anthropic / Claude",indicator:"unknown",description:"HTTP 503"},
            {id:"gemini",name:"Gemini · Workspace",indicator:"none",description:"暂无进行中的官方事件"},
            {id:"vertex-gemini",name:"Gemini API · Vertex AI",indicator:"none",description:"暂无进行中的官方事件"},
            {id:"antigravity",name:"Antigravity · Enterprise",indicator:"maintenance",description:"Under maintenance"},
            {id:"github",name:"GitHub",category:"开发",indicator:"none",description:"All Systems Operational"}
          ].map(item=>({category:"AI", latency_ms:240, active_incidents:[], affected_components:[], ...item}))};
      case "probe_ai_service_detail": return {service_id:arg.serviceId, dnsbl:[], geo_sources:[]};
      case "get_eval_history": return window.historyFixture || {points:[], node_stats:[], guard_events:[]};
      case "list_profiles": return snap.active_profile_id ? [...profiles] : [];
      case "get_profile_raw": return {raw:"source A", version:"fixture-version"};
      case "save_profile_raw":
        window.attemptedEdit = arg;
        throw {code:"source_changed",message:"订阅源码已更新，草稿尚未保存。请复制草稿后重新打开编辑器。"};
      case "copy_subscription_url":
        if (window.failCopy) throw {stage:"StorageIo",message:"无法写入剪贴板，请检查权限后重新复制。"};
        window.copyRequest = arg;
        return;
      case "update_profile_info": {
        const p = profiles.find(p => p.id === arg.profileId);
        p.update_interval_secs = arg.intervalSecs;
        return p;
      }
      case "preview_import":
        if (arg.fetch) calls.push("fetch_fixture");
        return {origin:"https://profile.example.org/***", wrapped:true, credentialed:false,
          token:arg.fetch?"preview":null, nodes:arg.fetch?3:0, unsupported:arg.fetch?1:0,
          blocked:0, issues:arg.fetch?["Line 3: unsupported Hysteria v1", "Proxy TLS verification enforced for AnyTLS"]:[]};
      case "discard_import": return;
      case "import_profile_text":
        snap = {...snap, revision:snap.revision+1, active_profile_id:profiles[0].id};
        return profiles[0];
      case "download_latest_kernel":
        await new Promise((resolve, reject) => {
          window.failDownload = () => reject({message:"模拟下载失败"});
          window.finishDownload = resolve;
        });
        snap = {...snap, revision:snap.revision+1, active_kernel_id:"official"};
        return {id:"official",version:"1.14.9"};
      case "list_overrides": return [...overrides];
      case "list_kernels": if (coreSource) return [{id:"fixture", name:"sing-box", version:"1.14.9", source:coreSource, path:"/tmp/sing-box", sha256:"0".repeat(64)}];
        return location.search === "?pins" ? [{id:"fixture", version:"1.14.9"}] : [];
      case "get_recent_logs": return [];
      case "offline_ip_lookup": return arg.query === "AS13335" ? {asn:13335,owner:"Fixture Network",month:"2026-12"} : null;
      case "inspect_rule_sets": return [
        {tag:"geoip-cn",source_type:"remote",url:"https://example.org/private-path/list.srs?token=hidden",
          bundled:true,runtime:{source:"initial",updated:0,next:Math.floor(Date.now()/1000)+300,failure:"certificate",size:1024}},
        {tag:"geosite-cn",source_type:"remote",update_interval:"21600s",download_detour:"Manual-Exit",
          runtime:{source:"cache",updated:Math.floor(Date.now()/1000)-60,next:Math.floor(Date.now()/1000)+21540,failure:"",size:2048}}
      ];
      case "get_local_overview_bundle": return {};
      case "chain_preview":
        return {version:"fixture-v1", running:!window.chainRepair, repair_only:!!window.chainRepair,
          offline_removals:window.chainRepair?["US-01"]:[],recovery:window.chainRecovery, tun:false, selections:{AI:"A"},
          draft:window.chainDraft, outbounds:structuredClone(window.chainNodes ?? []),rules:window.chainRules ?? []};
      case "change_chain": {
        const c = arg.change;
        if(c.version !== "fixture-v1") throw Error("missing version");
        if(c.action === "draft"){ window.chainDraft=c; return {status:"draft",snapshot:snap}; }
        if(c.action === "remove" && window.chainRepair) {
          if(c.landing !== "US-01" || !["Asia","SG-02"].includes(c.transit)) throw Error("wrong repair");
          window.chainRules=[]; window.chainRepair=false;
          return {status:"removed", snapshot:snap};
        }
        if(c.group !== "AI") throw Error("wrong target");
        const cloneTag = `${c.transit} → ${c.landing}`;
        window.chainRules=[{
          id:"one", landing_tag:c.landing, transit_tag:c.transit, enabled:true,
          group:c.group, isolated:!!c.isolated, applied_tag:c.isolated ? cloneTag : c.landing,
          active_in_config:true, active_in_group:true,
        }];
        window.chainNodes.find(n=>n.tag===c.landing).detour=c.transit;
        window.chainDraft=null;
        return {status:"unverified", snapshot:snap};
      }
      case "preview_compile": {
        if (arg.profileId === "p0" && window.delayFirst) {
          await new Promise(resolve => window.finishFirst = resolve);
        }
        return {requires_certificate_probe:location.search === "?pins" && arg.profileId === "p1",
          compiled_json:{outbounds:window.chainNodes ?? []}, compiled_pretty:"{}", warnings:[], diff_from_previous:[],
          provenance:Array.from({length:window.largeList ? 10000 : 1}, (_,i) =>
            ({index:i,section:"route.rules",summary:i ? "item-"+i : "rule-"+arg.profileId,origin:{origin:"raw_profile"}}))};
      }
      case "get_connection_count": return snap.tun_proxy_ready ? 12 : 0;
      case "get_connections": return {connections:[], upload_total:0, download_total:0};
      case "get_traffic_app_detail": {
        const controller = arg.controllerId ?? null;
        const live = !window.trafficIdle;
        if (arg.refresh) await new Promise(resolve => window.finishRefresh = resolve);
        if (arg.includeConnections && window.liveFailure) {
          throw {code:"traffic_unavailable", message:"无法读取实时连接，请重试。"};
        }
        if (arg.includeConnections && !live) await new Promise(resolve => window.finishLive = resolve);
        const totals = {upload:700_000,download:3_000_000};
        return {
          controller_id:arg.includeConnections && window.staleLive ? "stale" : controller,
          target:arg.target, range:arg.range, ledger_revision:1, today_date:"2026-12-18",
          ...totals, today:totals, last_30d:totals, active_days_30d:1, bundle_path:null,
          proxy_bytes:3_700_000, direct_bytes:0, unattributed_bytes:0, tcp_bytes:3_700_000,
          udp_bytes:0, connections:12, period_total_bytes:5_000_000, rank:1,
          live_count:+live, live_proxy_count:+live, live_direct_count:0,
          live_down_bps:0, live_up_bps:0, live_series:[],
          daily_30d:[{key:"2026-12-18",...totals}], today_hourly:[],
          hosts:[], hosts_other:null, outbounds:[], outbounds_other:null,
          rules:[], rules_other:null, processes:[], processes_other:null,
          active_connections:arg.includeConnections && live ? [{
            id:"test", host:controller === "second" ? "new.example" : "traffic.example", destination_ip:"192.0.2.1", destination_port:"443",
            network:"tcp", process:"Safari", rule:"", rule_payload:"", chains:["Proxy"],
            direct:false, ...totals, up_bps:0, down_bps:0, start:"2026-12-18T01:00:00Z"
          }] : []
        };
      }
      case "get_traffic_stats": {
        const range = arg?.range || "today";
        if (!["today", "last_3d", "last_7d", "last_14d", "last_30d", "all"].includes(range)) {
          throw {stage:"SchemaGuard", message:`invalid range: ${range}`};
        }
        if (window.trafficCleared) {
          return {
            range, lifetime:{upload:0,download:0}, session:{upload:0,download:0},
            today_date:"2026-12-18", today:{upload:0,download:0},
            last_3d:{upload:0,download:0}, last_7d:{upload:0,download:0}, last_14d:{upload:0,download:0}, last_30d:{upload:0,download:0},
            first_recorded_at:null, updated_at:null,
            daily_30d:Array.from({length:30}, (_,i)=>({key:`2026-11-${String(i+1).padStart(2,"0")}`,upload:0,download:0})),
            monthly:[], apps:[]
          };
        }
        return {
          range,
          lifetime:{upload:5_000_000, download:20_000_000},
          session:{upload:500_000, download:2_000_000},
          today_date:"2026-12-18",
          today:{upload:1_000_000, download:4_000_000},
          last_3d:{upload:1_800_000, download:7_200_000},
          last_7d:{upload:2_500_000, download:10_000_000},
          last_14d:{upload:3_200_000, download:13_000_000},
          last_30d:{upload:4_000_000, download:16_000_000},
          first_recorded_at:"2026-12-01T00:00:00Z",
          updated_at:"2026-12-18T00:00:00Z",
          daily_30d:Array.from({length:30}, (_,i)=>({
            key:`2026-12-${String(i+1).padStart(2,"0")}`,
            upload:i===29?1_000_000:100_000, download:i===29?4_000_000:400_000
          })),
          monthly:[{key:"2026-12", upload:5_000_000, download:20_000_000}],
          apps:[
            {kind:{kind:"app",name:"Safari"}, upload:700_000, download:3_000_000, proxy_bytes:3_200_000, direct_bytes:500_000, connections:12},
            {kind:{kind:"app",name:"curl"}, upload:200_000, download:800_000, proxy_bytes:1_000_000, direct_bytes:0, connections:3},
            {kind:{kind:"unknown"}, upload:50_000, download:100_000, proxy_bytes:150_000, direct_bytes:0, connections:1},
            {kind:{kind:"unattributed"}, upload:50_000, download:100_000, proxy_bytes:0, direct_bytes:0, connections:0}
          ]
        };
      }
      case "reset_traffic_stats":
        if (window.resetUnavailable) throw {code:"traffic_unavailable", message:"无法读取实时连接，请重试。"};
        window.trafficCleared = true;
        return {
          range:arg?.range || "today",
          lifetime:{upload:0,download:0}, session:{upload:0,download:0},
          today_date:"2026-12-18", today:{upload:0,download:0},
          last_3d:{upload:0,download:0}, last_7d:{upload:0,download:0}, last_14d:{upload:0,download:0}, last_30d:{upload:0,download:0},
          first_recorded_at:null, updated_at:null,
          daily_30d:Array.from({length:30}, (_,i)=>({key:`2026-11-${String(i+1).padStart(2,"0")}`,upload:0,download:0})),
          monthly:[], apps:[]
        };
      case "get_app_icons": return {};
      case "get_proxies":
        if (window.planLost) throw {stage:"ApiProbe",message:"出口保护状态未确认，请重新启动 TUN 后再切换节点。"};
        return structuredClone(window.proxyData ?? {groups:[], nodes:{}});
      case "select_proxy": {
        window.selections.push(arg);
        if (window.failSwitch) throw {stage:"SelectorRejected",message:"HTTP 404",detail:"Resource not found"};
        if (window.holdSwitch) await new Promise(resolve => window.resumeSwitch = resolve);
        const group = window.proxyData.groups.find(g => g.name === arg.group);
        group.now = arg.node;
        if (group.automatic) group.effective = group.now === group.automatic ? "SG-Edison-01"
          : window.proxyData.groups.find(g => g.name === arg.node)?.now ?? arg.node;
        return;
      }
      case "test_proxy_delay": window.singleNode = arg.name; return 20;
      case "test_proxies_batch": window.batchNodes = arg.names; return {};
      case "overview_selection": return [{kind:"group",tag:"Proxy"},{kind:"proxy",tag:"Tokyo"}];
      case "probe_target_path": {
        const {target} = arg;
        if (window.failTarget) throw {message:"未收到目标站点的 HTTPS 响应，请重试。"};
        const host = {gpt:"chatgpt.com",claude:"claude.ai",gemini:"gemini.google.com",direct:"www.cloudflare.com"}[target];
        const country_code = {gpt:"US",claude:"JP",gemini:window.geminiRegion ?? null,direct:"SG"}[target];
        const steps = target === "direct" ? [] : [{kind:"group",tag:"AI"},{kind:"proxy",tag:target==="gpt"?"Seattle":"Tokyo"}];
        const data = {instance_id:snap.instance_id ?? "",route:window.latestEval?.route ?? 0,
          path:{host,country_code,steps},checked_at:new Date().toISOString(),
          http_status:target==="claude"?403:200,latency_ms:217,port:7891,tun_interface:null};
        if (window.deferTarget) return new Promise(resolve=>{window.finishTarget=()=>resolve(data);window.deferTarget=false});
        return data;
      }
      case "stop_kernel": throw {message:"模拟停止失败 " + "x".repeat(400)};
      case "show_main_window": window.openedTab=arg.tab; return;
      case "abandon_system_proxy_conflict":
        if (window.failKeep) throw {message:"failed",detail:"private.example"};
        return {...snap, revision:snap.revision+1, system_proxy:{status:"disabled"}};
      case "set_routing_mode":
        return window.snap = {...snap, revision:snap.revision+1, routing_mode:arg.mode};
      case "disable_system_proxy":
        return [window.snap = {...snap, revision:snap.revision+1, system_proxy:{status:"disabled"}}, {}];
      case "enable_system_proxy":
        if (snap.tun_proxy_ready) return window.snap = {...snap, revision:snap.revision+1,
          system_proxy:{status:"active",services:["Wi-Fi"],mixed_port:snap.tun.mixed_port}};
        return {...snap, revision:snap.revision+1, traffic_routed:true,
          system_proxy:{status:"active",services:["Wi-Fi"],mixed_port:7891}};
      case "delete_profile": {
        if (window.failDelete) throw {message:"无法写入索引"};
        profiles.splice(profiles.findIndex(p => p.id===arg.profileId),1);
        return;
      }
      case "panic_reset": throw {message:"模拟恢复失败"};
      default: throw new Error("Unavailable mock: "+cmd);
    }
  }
};
"""

def serve(route):
    url = urlsplit(route.request.url)
    path = (DIST / (url.path.lstrip("/") or "index.html")).resolve()
    if url.hostname == "app.test" and path.is_relative_to(DIST) and path.is_file():
        route.fulfill(path=path)
    else:
        route.abort()


def check_scroll(page, panel, *, expect_scroll=True):
    expect(panel).to_have_css("overflow-x", "hidden")
    expect(panel).to_have_css("overscroll-behavior-x", "none")
    expect(page.locator("html")).to_have_css("overscroll-behavior-x", "none")
    assert panel.evaluate("el => el.scrollWidth === el.clientWidth")
    if not expect_scroll:
        assert panel.evaluate("el => el.scrollHeight === el.clientHeight")
    box = panel.bounding_box()
    page.mouse.move(box["x"] + 10, box["y"] + 20)
    for dx, dy in [(300, 0), (-200, 120)]:
        page.mouse.wheel(dx, dy)
        page.evaluate("new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")
        assert panel.evaluate("el => !el.scrollLeft && !window.scrollX && !window.scrollY")
    if not expect_scroll:
        assert panel.evaluate("el => !el.scrollTop")
    else:
        page.wait_for_function("el => el.scrollTop > 0", arg=panel.element_handle())
        panel.evaluate("el => el.scrollTop = 0")


def check_setup_alignment(*buttons):
    for button in buttons:
        expect(button).to_be_in_viewport(ratio=1)
    boxes = [button.bounding_box() for button in buttons]
    centers = [box["y"] + box["height"] / 2 for box in boxes]
    assert max(centers) - min(centers) <= 0.5, boxes
    assert all(a["x"] + a["width"] < b["x"] for a, b in zip(boxes, boxes[1:])), boxes


def check_daily_signal(page, capture):
    signal = page.locator(".overview-signal")
    page.evaluate("""() => {
      const now = Date.now();
      window.dailySample = (route, i, ms, jitter, status="reachable") => {
        const generated_at = new Date(now - 15000 * (3-i)).toISOString();
        const samples = [{latency_ms:ms,variation_ms:jitter,partial:false}];
        if (i === 1) samples.push({latency_ms:1065,variation_ms:225,partial:false});
        const health = linkSample(ms,jitter,{mode:"rule",checked_at:generated_at,samples,
            condition:status==="port_unavailable" ? status : "healthy"});
        publish("eval-state", {route, ...health, running:false, interval_mins:5, link_check:{status,since:generated_at},
          report:{generated_at, via_proxy:true, avg_latency_ms:ms, jitter_ms:jitter, network_score:81,
            claude_score:82,gpt_score:87,gemini_score:81,antigravity_score:83,
            exit_geo:{ip:"203.0.113.99",country_code:"SG",org:"Example Network"},
            services:["claude","openai","gemini","antigravity"].map(id=>({
              id,region_supported:true,exit_country_code:"SG",ip_type:"机房 / Hosting",
              endpoints:[{reachable:true,status_code:200,latency_ms:ms}]}))}});
      };
      dailySample(5, 0, 1065, 225);
    }""")
    expect(signal).to_contain_text("正常")
    expect(signal).to_contain_text("分流代理 · 响应 1065 ms")
    expect(signal.locator(".signal-icon")).to_have_attribute("title", re.compile("响应 1065 ms · 响应波动 225 ms"))
    capture("daily-spike")
    page.evaluate("dailySample(5, 0, 1065, 225)")
    expect(signal).not_to_contain_text("加权平均")
    page.evaluate("dailySample(5, 1, 900, 175)")
    expect(signal).to_contain_text("有波动")
    expect(signal).to_contain_text("近期加权平均 966 ms")
    page.evaluate("dailySample(6, 2, 1065, 225)")
    expect(signal).to_contain_text("正常")
    expect(signal).not_to_contain_text("加权平均")
    page.evaluate("dailySample(6, 2, 1065, 225, 'port_unavailable')")
    expect(signal).to_contain_text("代理端口无响应")
    expect(signal).to_have_attribute("data-grade", "1")
    page.evaluate("dailySample(6, 3, 220, 5)")
    expect(signal).to_contain_text("畅快")


def check_eval_transition(page):
    signal = page.locator(".overview-signal")
    panel = page.locator('section[aria-labelledby="sec-ai-eval"]')
    page.evaluate("""() => {
      const report = window.lastReport;
      window.evalSample = (status, stale, running, condition="healthy", extra={}) => publish("eval-state", {
        running, interval_mins:5, report:stale ? null : report, previous_report:stale ? report : null,
        link_check:{status, since:new Date().toISOString()}, ...linkSample(130, 3, {condition}), ...extra
      });
      evalSample("proxy_failed", true, true, "failed");
    }""")
    expect(signal).to_contain_text("多个测试站点连续无响应")
    expect(signal).to_have_attribute("data-grade", "1")
    signal.get_by_role("button", name="打开网络医生").click()
    expect(page.locator(".act-tabs").get_by_role("button", name="网络医生", pressed=True)).to_be_visible()
    page.keyboard.press("Meta+1")
    expect(signal).to_be_visible()
    page.evaluate('evalSample("reachable", true, true, "checking")')
    expect(signal).to_contain_text("正在检测")
    page.evaluate('evalSample("reachable", false, false, "direct_only")')
    expect(signal).to_contain_text("仅确认直连")
    expect(signal).to_have_attribute("data-grade", "0")
    page.evaluate('evalSample("reachable", false, false, "healthy", {link_monitor_enabled:false})')
    expect(signal).to_contain_text("监测已关闭")
    page.evaluate('evalSample("reachable", false, false, "healthy", {interval_mins:0,last_error:"AI error"})')
    expect(signal).to_have_attribute("data-grade", "5")
    # An Apple comparison and a stale AI report cannot overrule verified proxy timings.
    page.evaluate('evalSample("proxy_failed", true, true)')
    expect(signal).to_have_attribute("data-grade", "5")
    expect(panel).to_contain_text("上次结果")
    expect(page.get_by_text("直连正常，经代理端口访问失败", exact=False)).to_be_visible()
    for score in ["85", "52", "66", "73", "76"]:
        expect(panel.get_by_text(score, exact=True)).to_be_visible()
    page.evaluate('evalSample("reachable", false, false)')
    expect(signal).to_have_attribute("data-grade", "5")
    expect(panel).not_to_contain_text("上次结果")
    expect(page.get_by_text("直连和代理端口均可访问 Apple 测试站点", exact=False)).to_be_visible()


def check_overview_signal(page, capture):
    signal = page.locator(".overview-signal")
    chart = page.locator(".traffic-chart")
    expect(signal).to_have_attribute("data-grade", "5")  # Healthy route despite unrelated service errors.
    page.evaluate("""() => {
      window.quality = (ms, jitter, extra={}) => publish("eval-state", {
        ...linkSample(ms,jitter,extra), running:false,interval_mins:0,report:null
      });
      for (let i=0; i<60; i++) publish("telemetry",{kind:"traffic",
        down:Math.round(1100000*(1+Math.sin(i*.41))**2),up:Math.round(430000*(1+Math.cos(i*.57))**2)});
    }""")
    path = page.locator(".overview-path")
    expect(page.locator(".overview-hero + .overview-path + section #sec-takeover")).to_be_visible()
    page.evaluate("""() => {
      window.testPath = steps => quality(180,5,{observed:{host:"www.cloudflare.com",country_code:"JP",steps}});
      testPath([{kind:"group",tag:"Proxy"},{kind:"proxy",tag:"Tokyo"}]);
    }""")
    summary = path.locator(".path-summary")
    def check_summary(node, label, region):
        expect(summary.locator(".path-node > *")).to_have_text(node)
        expect(summary.locator(".path-exit span")).to_have_text(label)
        expect(summary.locator(".path-exit b")).to_have_text(region)
    check_summary(["当前节点", "Tokyo"], "探测出口", "日本")
    summary.click()
    check_summary(["当前节点", "Tokyo"], "出口", "日本")
    expect(path.locator("li")).to_have_count(4)
    expect(path.locator(".path-track")).to_contain_text("Tokyo")
    expect(path.locator(".path-caption span").first).to_have_text("访问 Cloudflare 时，出口在日本。")
    expect(path.locator(".path-hint")).to_have_count(0)
    assert page.evaluate("!calls.includes('probe_target_path')")
    capture("observed-path")
    detail = path.locator("#path-detail")
    def target(name):
        detail.get_by_role("button", name=name, exact=True).click()
    target("GPT")
    check_summary(["GPT ·", "Seattle"], "出口", "美国")
    expect(detail.locator(".path-track")).to_contain_text("Seattle")
    expect(detail).to_contain_text("访问 chatgpt.com 时，出口在美国。")
    expect(detail).not_to_contain_text("日本")
    capture("target-gpt")
    target("Claude")
    check_summary(["Claude ·", "Tokyo"], "出口", "日本")
    expect(detail).to_contain_text("claude.ai")
    expect(detail).to_contain_text("HTTP 403")
    page.evaluate("window.deferTarget=true")
    target("GPT")
    expect(detail).to_contain_text("正在检测访问 GPT")
    check_summary(["GPT"], "出口", "检测中…")
    target("Gemini")
    page.evaluate("finishTarget()")
    expect(detail).to_contain_text("gemini.google.com 已响应，Google 识别的地区未知。")
    check_summary(["Gemini ·", "Tokyo"], "Google 识别地区", "待确认")
    expect(detail).not_to_contain_text("美国")
    expect(detail).not_to_contain_text("日本")
    page.evaluate('window.geminiRegion = "SG"')
    target("重新检测")
    expect(detail).to_contain_text("新加坡 · SG")
    check_summary(["Gemini ·", "Tokyo"], "Google 识别地区", "新加坡")
    expect(detail.locator(".path-caption span").first).to_have_text("gemini.google.com · Google 识别地区为新加坡。")
    expect(detail).not_to_contain_text("日本")
    capture("target-gemini")
    page.evaluate('window.geminiRegion = null')
    target("重新检测")
    expect(detail).to_contain_text("Google 识别的地区未知。")
    check_summary(["Gemini ·", "Tokyo"], "Google 识别地区", "待确认")
    expect(detail).not_to_contain_text("新加坡")
    target("直连")
    check_summary(["系统直连"], "出口", "新加坡")
    expect(detail).to_contain_text("系统路由")
    expect(detail).to_contain_text("访问 Cloudflare 时，出口在新加坡。")
    expect(detail.locator(".path-hint")).to_have_text("直连仍可能受 VPN 或 TUN 影响。")
    expect(detail).not_to_contain_text("Tokyo")
    summary.click()
    check_summary(["当前节点", "Tokyo"], "探测出口", "日本")
    summary.click()
    expect(detail.get_by_role("button", name="默认", exact=True)).to_have_attribute("aria-pressed", "true")
    check_summary(["当前节点", "Tokyo"], "出口", "日本")
    target("直连")
    check_summary(["系统直连"], "出口", "新加坡")
    page.evaluate("window.failTarget=true")
    target("重新检测")
    expect(detail).to_contain_text("未收到目标站点")
    check_summary(["直连"], "出口", "检测失败")
    expect(detail).not_to_contain_text("新加坡")
    page.evaluate("window.failTarget=false")
    page.evaluate("window.deferTarget=true")
    target("GPT")
    check_summary(["GPT"], "出口", "检测中…")
    summary.click()
    page.evaluate("finishTarget()")
    check_summary(["当前节点", "Tokyo"], "探测出口", "日本")
    summary.click()
    check_summary(["当前节点", "Tokyo"], "出口", "日本")
    target("GPT")
    check_summary(["GPT ·", "Seattle"], "出口", "美国")
    target("默认")
    check_summary(["当前节点", "Tokyo"], "出口", "日本")
    page.evaluate("""publish("eval-state", window.latestEval = {running:false,interval_mins:0,report:null,
      ...linkSample(180,5,{checked_at:new Date(Date.now()-95000).toISOString(),
      observed:{host:"www.cloudflare.com",country_code:"JP",steps:[{kind:"proxy",tag:"Tokyo"}]}})})""")
    expect(path).to_contain_text("上次出口")
    page.evaluate("""publish("eval-state", window.latestEval = {running:false,interval_mins:0,report:null,
      ...linkSample(180,5,{checked_at:new Date(Date.now()-95000).toISOString(),
      observed:{host:"www.gstatic.com",country_code:null,steps:[{kind:"proxy",tag:"Tokyo"}]}})})""")
    expect(path).not_to_contain_text("上次出口")
    page.evaluate("delete window.latestEval")
    page.evaluate("""quality(180,5,{source:{kind:"kernel",pid:6,started_at:"another-session"},
      observed:{host:"www.cloudflare.com",country_code:"JP",steps:[{kind:"proxy",tag:"Tokyo"}]}})""")
    expect(path).not_to_contain_text("日本")
    page.evaluate("""testPath([...Array.from({length:5}, (_,i)=>({kind:"proxy",tag:"proxy-"+i})),
      {kind:"proxy",tag:"US-West-".repeat(20)}])""")
    expect(path.locator("li")).to_have_count(9)
    expect(path).to_contain_text("配置路径")
    assert path.evaluate("el=>el.scrollWidth === el.clientWidth")
    page.evaluate('quality(180,5,{observed:{host:"www.gstatic.com",country_code:null,steps:[{kind:"direct",tag:"direct"}]}})')
    expect(path).not_to_contain_text("日本")
    expect(path).to_contain_text("www.gstatic.com 已响应，出口地区未知。")
    check_summary(["实测节点", "直连"], "出口", "待确认")
    page.evaluate("""() => {
      publish("snapshot", window.snap = {...snap, revision:snap.revision+1, routing_mode:"direct"});
      quality(180,5,{mode:"direct",observed:{host:"www.cloudflare.com",country_code:"JP",steps:[{kind:"direct",tag:"direct"}]}});
    }""")
    check_summary(["默认出站", "直连"], "出口", "日本")
    page.evaluate('publish("snapshot", window.snap = {...snap, revision:snap.revision+1, routing_mode:"global"})')
    path.locator(".path-summary").click()
    for ms, jitter, grade in [(180, 5, "5"), (460, 15, "4"), (510, 36, "3"), (910, 85, "2"), (1501, 8, "2")]:
        page.evaluate("([ms,j]) => quality(ms,j)", [ms, jitter])
        expect(signal).to_have_attribute("data-grade", grade)
        expect(signal.locator("circle.lit")).to_have_count(int(grade))
    for extra in [{"mode": "direct"}, {"samples": []},
                  {"source":{"kind":"kernel","pid":6,"started_at":"restarted"}}]:
        page.evaluate("extra => quality(120,4,extra)", extra)
        expect(signal).to_have_attribute("data-grade", "0")
    # Stale samples, including old failures, must not make a connectivity claim.
    for condition in ["healthy", "failed", "checking"]:
        reads = page.evaluate("calls.filter(c => c === 'get_eval_state').length")
        page.evaluate("""condition => {
          const checked_at = new Date(Date.now() - (condition === "checking" ? 21000 : 91000)).toISOString();
          window.latestEval = {...linkSample(120, 4, {condition, checked_at}), running:false, interval_mins:0, report:null};
          publish("eval-state", latestEval);
        }""", condition)
        expect(signal).to_have_attribute("data-state", "expired")
        expect(signal.locator("h1")).to_have_text("系统代理已接管")
        expect(signal.locator("p")).to_have_text("全局代理")
        expect(signal.locator(".signal-label")).to_have_count(0)
        expect(signal.locator("circle.lit")).to_have_count(0)
        page.wait_for_function("n => calls.filter(c => c === 'get_eval_state').length === n + 1", arg=reads)
    page.evaluate("delete window.latestEval")
    page.evaluate("quality(210,5)")
    expect(signal).to_have_attribute("data-grade", "5")
    expect(chart).to_be_enabled()
    expect(chart.locator("svg .traffic-up")).to_have_count(1)
    expect(chart.locator("svg .traffic-down")).to_have_count(1)
    assert page.locator(".overview-hero").evaluate("el=>el.getAnimations({subtree:true}).length") == 0
    page.set_viewport_size({"width":1080,"height":920})
    capture("quality-wave")
    def check_curve():
        # ResizeObserver commits the new SVG width after the viewport changes.
        page.wait_for_function("""() => {
          const paths = [...document.querySelectorAll(".traffic-chart svg defs path")];
          return paths.length===2 && paths.every(p => {
            const width = p.ownerSVGElement.getBoundingClientRect().width, length=p.getTotalLength();
            const positions = Array.from({length:100}, (_,i)=>p.getPointAtLength(i*length/99).x);
            return positions[0] >= 0 && Math.abs(positions[99] - (width - 7)) < 0.1
              && positions.every((x,i) => !i || x >= positions[i-1]);
          });
        }""")
    check_curve()
    signal.locator("button").click()
    expect(signal).to_contain_text("127.0.0.1:7891")
    signal.locator("button").click()
    chart.focus()
    page.keyboard.press("Enter")
    slider = page.get_by_role("slider", name="历史采样位置")
    expect(slider).to_have_attribute("max", "47")
    expect(slider).to_be_focused()
    page.keyboard.press("Home")
    expect(slider).to_have_value("0")
    old = page.locator(".traffic-values").inner_text()
    page.evaluate('publish("telemetry",{kind:"traffic",down:8192,up:2048})')
    assert page.locator(".traffic-values").inner_text() == old
    capture("quality-history")
    check_curve()
    page.keyboard.press("Escape")
    expect(chart).to_be_focused()
    expect(page.locator(".traffic-values")).to_contain_text("8.0 KB/s")
    page.mouse.move(0, 0)
    page.emulate_media(color_scheme="light", reduced_motion="no-preference")
    page.evaluate("quality(244,6)")
    page.wait_for_function("""() => document.querySelector(".signal-icon")
      .getAnimations({subtree:true}).some(a=>a.animationName==='signal-tide-front')""")
    # Two finite waves. All five lamps share one opacity animation, even after fresh samples.
    crystal = signal.locator(".signal-icon")
    assert crystal.evaluate("""el => {
        const animations = el.getAnimations({subtree:true});
        const loops = animations.filter(a=>a.effect.getTiming().iterations === Infinity);
        const tides = animations.filter(a=>a.animationName?.startsWith('signal-tide-'));
        return loops.length === 1 && loops[0].animationName === 'signal-breathe'
          && loops[0].effect.target === el.querySelector('.signal-lamps')
          && loops[0].effect.getKeyframes().every(f=>f.opacity != null && !f.transform)
          && tides.length === 2 && tides.every(a=>a.effect.getComputedTiming().endTime <= 2800);
    }""")
    page.evaluate("""() => {
      window.sameRate = () => publish('telemetry',{kind:'traffic',down:51200,up:10240});
      for(let i=0;i<47;i++) sameRate();
    }""")
    path = chart.locator("svg .traffic-down defs path")
    old_line = path.get_attribute("d")
    page.evaluate("sameRate()")
    expect(path).not_to_have_attribute("d", old_line)
    page.wait_for_function("""() => {
      const active = document.querySelector(".overview-hero").getAnimations({subtree:true});
      return active.length === 1 && active[0].animationName === "signal-breathe";
    }""")
    page.evaluate("""async () => {
      for(let i=0;i<60;i++) { sameRate(); await Promise.resolve(); }
      publish('telemetry',{kind:'memory',inuse:7684321});
    }""")
    assert chart.evaluate("el=>el.getAnimations({subtree:true}).length") == 0
    page.evaluate("publish('telemetry',{kind:'traffic',down:65536,up:8192})")
    expect(page.locator(".traffic-values")).to_contain_text("64.0 KB/s")
    page.evaluate("quality(460,15)")
    page.wait_for_function("""() => document.querySelector(".signal-icon")
      .getAnimations({subtree:true}).some(a=>a.animationName==='signal-tide-front')""")
    page.keyboard.press("Meta+2")
    expect(page.locator(".traffic-wave")).to_have_count(0)
    expect(signal).not_to_have_attribute("data-visible", "true")
    assert crystal.evaluate("el=>el.getAnimations({subtree:true}).every(a=>!a.animationName)")
    page.keyboard.press("Meta+1")
    expect(chart).to_be_visible()
    page.evaluate("quality(210,5)")
    page.evaluate("""() => {for(let i=0;i<48;i++) publish("telemetry",{kind:"traffic",down:0,up:0})}""")
    expect(chart).to_be_disabled()
    expect(signal).to_have_attribute("data-grade", "5")
    page.evaluate('publish("eval-state",{...linkSample(210,5),interval_mins:5,running:true,report:null})')
    expect(signal).to_have_attribute("data-grade", "5")
    page.emulate_media(color_scheme="dark", reduced_motion="reduce")


def check_tailscale_guard(page):
    page.set_viewport_size({"width": 1080, "height": 920})
    page.goto("https://app.test/")
    page.wait_for_function("calls.includes('get_snapshot')")
    page.evaluate("""() => {
      window.tunError = {stage:"TunStart",message:"重试后仍无法确认 Tailscale 出口状态，TUN 未启动。",
        detail:"查询 Tailscale 状态超时，请检查本机服务。"};
      window.tsReport = {installed:true,running:false,backend_state:"Stopped",conflict_warnings:[],
        self_ips:[],peers:[],online_peer_count:0,exit_node_candidates:[]};
    }""")
    tun = page.get_by_role("switch", name="TUN 虚拟网卡增强")
    tun.click()
    notice = page.get_by_role("region", name="系统通知")
    dialog = page.get_by_role("dialog", name="仍要启动 TUN？")
    expect(dialog).to_contain_text("重试后仍无法确认 Tailscale 出口状态，TUN 未启动。")
    expect(dialog).to_contain_text("查询 Tailscale 状态超时，请检查本机服务。")
    expect(dialog).not_to_contain_text("[TunStart]")
    dialog.get_by_role("button", name="取消").click()
    assert page.evaluate("tunAttempts") == [False]
    expect(tun).not_to_be_checked()
    page.evaluate("publish('tun-start-error', tunError)")
    expect(dialog).to_be_visible()
    page.evaluate("""window.tunError = {...tunError,
        message:'正在使用 Tailscale Exit Node。启用 TUN 前请先取消出口节点。'}""")
    dialog.get_by_role("button", name="仅本次继续").click()
    expect(dialog).not_to_be_visible()
    expect(notice).to_contain_text("正在使用 Tailscale Exit Node。启用 TUN 前请先取消出口节点。")
    tun.click()
    assert page.evaluate("tunAttempts") == [False, True, False]
    expect(dialog).not_to_be_visible()
    page.keyboard.press("Meta+6")
    page.get_by_text("Tailscale 组网", exact=True).first.click()
    stopped = page.get_by_text("Tailscale 已停止，当前未使用出口节点。", exact=True)
    expect(stopped).to_be_visible()
    page.evaluate("window.tsReport = {...tsReport,backend_state:'Unknown',error:tunError.detail}")
    page.get_by_role("button", name="刷新 Tailscale").click()
    expect(page.get_by_text("状态未知", exact=True)).to_be_visible()
    expect(stopped).to_have_count(0)


def check_tun_controls(page):
    page.set_viewport_size({"width": 1080, "height": 920})
    page.goto("https://app.test/")
    page.wait_for_function("calls.includes('get_snapshot')")
    page.evaluate("""() => {
      window.setTun = (ready, liveGuard=false, tun_issue=null) => {
        window.snap = {...snap,revision:snap.revision+1,traffic_routed:true,tun_proxy_ready:ready,
          tun_dns_ready:liveGuard, liveGuard, tun_issue,
          tun:{status:"active",interface_name:"utun8",pid:1024,mixed_port:7891,stack:"mixed",profile_id:"p0"}};
        publish("snapshot", snap);
      };
      setTun(false);
    }""")
    proxy = page.get_by_role("switch", name="接管 macOS 系统代理")
    tun = page.get_by_role("switch", name="TUN 虚拟网卡增强")
    expect(tun).to_be_checked()
    sidebar = page.locator("aside.hig-sidebar")
    expect(sidebar).to_have_css("width", "176px")
    status = sidebar.get_by_text("TUN 已启动", exact=True)
    expect(status).to_be_visible()
    assert status.evaluate("el => el.scrollWidth <= el.clientWidth")
    expect(page.get_by_text("默认 DNS 未指向 TUN", exact=True)).to_be_visible()
    expect(page.get_by_role("button", name="关闭 TUN", exact=True)).to_be_visible()
    expect(page.get_by_role("button", name="启动代理", exact=True)).to_have_count(0)
    expect(proxy).to_be_disabled()
    page.keyboard.press("Meta+9")
    expect(page.get_by_role("heading", name="保护状态待核实")).to_be_visible()
    expect(page.get_by_text("TUN 已启动，但无法核实当前的出口保护规则。", exact=False)).to_be_visible()
    page.evaluate("setTun(true)")
    expect(page.get_by_role("heading", name="仅提示，不拦截")).to_be_visible()
    page.evaluate("publish('telemetry',{kind:'memory',inuse:Math.round(26.6 * 1048576)})")
    expect(page.locator("header[data-tauri-drag-region]")).to_contain_text("26.6 MB")
    expect(sidebar).not_to_contain_text("26.6 MB")
    expect(page.get_by_role("button", name="确认", exact=True)).to_be_disabled()
    expect(page.get_by_text("代理路径", exact=True)).to_have_count(4)
    page.evaluate("setTun(true, true)")
    block = page.get_by_role("button", name="拦截", exact=True)
    expect(block).to_be_enabled()
    block.click()
    expect(page.get_by_role("dialog")).to_contain_text("现有连接保持不变")
    page.get_by_role("button", name="应用到 TUN").click()
    expect(block).to_have_attribute("aria-pressed", "true")
    expect(page.get_by_role("switch", name="Claude · Claude Code")).to_be_enabled()
    page.get_by_role("button", name="提示", exact=True).click()
    page.get_by_role("button", name="应用到 TUN").click()
    expect(page.get_by_role("heading", name="仅提示，不拦截")).to_be_visible()
    page.keyboard.press("Meta+1")
    expect(page.get_by_text("默认 DNS 指向 TUN", exact=True)).to_be_visible()
    signal = page.locator(".overview-signal")
    page.evaluate("""publish("eval-state", {...linkSample(110,3,{mode:"rule",
      source:{kind:"tun",pid:1024,interface_name:"utun8"}}),interval_mins:0,
      running:false, report:null,link_check:{status:"proxy_failed",since:new Date().toISOString()}})""")
    expect(signal).to_have_attribute("data-grade", "5")
    expect(signal).to_contain_text("TUN · 分流代理")
    expect(page.get_by_text("Apple 测试站点直连正常", exact=False)).to_have_count(0)
    expect(proxy).to_be_enabled()
    expect(page.locator(".traffic-values")).to_contain_text("12 个活跃连接")
    page.evaluate('publish("telemetry", {kind:"traffic", up:0, down:2048})')
    expect(page.locator(".traffic-values")).to_contain_text("2.0 KB/s")
    proxy.click()
    expect(proxy).to_be_checked()
    expect(page.get_by_text("系统代理 + TUN 双重接管中", exact=True)).to_be_visible()
    page.evaluate('for(let i=1;i<=8;i++) publish("telemetry", {kind:"traffic", up:i*500, down:i*1000})')
    line = page.locator(".traffic-down defs path")
    expect(line).to_have_count(1)
    segments = line.get_attribute("d").count("C")
    assert segments >= 7
    for issue in ("interface", "identity", "unresponsive"):
        page.evaluate("issue => setTun(issue === 'interface', true, issue)", issue)
        expect(signal).to_contain_text("TUN 连接异常")
        expect(signal).to_have_attribute("data-grade", "1")
        expect(page.get_by_text("系统代理 + TUN 双重接管中", exact=True)).to_have_count(0)
        expect(page.get_by_role("button", name="关闭 TUN", exact=True)).to_be_enabled()
        expect(proxy).to_be_enabled()
    page.evaluate("setTun(true, true)")
    expect(page.get_by_text("系统代理 + TUN 双重接管中", exact=True)).to_be_visible()
    expect(line).to_have_count(1)
    assert line.get_attribute("d").count("C") == segments
    for height in (890, 920, 840):
        page.set_viewport_size({"width":1080, "height":height})
        # An active TUN can add status rows. The toggles must stay visible
        # initially and the bottom gutter must be reachable by scrolling.
        expect(tun).to_be_in_viewport(ratio=1)
        expect(proxy).to_be_in_viewport(ratio=1)
        margins = page.locator(".overview-scroll").evaluate("""el => {
          const start = el.scrollTop;
          el.scrollTop = el.scrollHeight;
          const outer=el.getBoundingClientRect(), inner=el.querySelector(".overview-content").getBoundingClientRect();
          el.scrollTop = start;
          return [inner.left-outer.left, outer.right-inner.right, outer.bottom-inner.bottom];
        }""")
        assert all(abs(m - 24) < 1 for m in margins), (height, margins)
    for name in ["全局代理", "全局直连", "规则分流"]:
        button = page.get_by_role("button", name=name, exact=True)
        button.click()
        expect(button).to_have_attribute("aria-pressed", "true")
        expect(tun).to_be_checked()
        expect(proxy).to_be_checked()
    page.keyboard.press("Meta+9")
    expect(page.get_by_role("heading", name="仅提示，不拦截")).to_be_visible()
    expect(page.get_by_text("系统代理 + TUN 双重接管中", exact=True).last).to_be_visible()
    page.keyboard.press("Meta+1")
    proxy.click()
    expect(proxy).not_to_be_checked()
    expect(tun).to_be_checked()
    assert page.evaluate("!calls.includes('start_profile')")


def check_smooth_traffic(page):
    page.emulate_media(reduced_motion="no-preference")
    page.goto("https://app.test/")
    page.wait_for_function("calls.includes('get_snapshot')")
    page.evaluate("""() => {
      publish("snapshot", {...snap, revision:2, kernel_ready:true,
        kernel:{status:"running",pid:42,started_at:"now",kernel_version:"1.14",mixed_port:7891}});
      window.sampleRate = n => publish("telemetry",{kind:"traffic",up:n,down:2*n});
    }""")
    expect(page.get_by_role("button", name="停止", exact=True)).to_be_visible()
    page.evaluate("for (let i=1; i<=48; i++) sampleRate(i*1024)")
    expect(page.locator(".traffic-values")).to_contain_text("96.0 KB/s")
    positions = page.evaluate("""async () => {
      const frame = () => new Promise(requestAnimationFrame);
      await frame(); await frame();
      const chart = document.querySelector(".traffic-chart");
      const line = chart.querySelector(".traffic-down defs path");
      const dot = chart.querySelector(".traffic-down circle");
      const step = (chart.getBoundingClientRect().width - 14) / 47;
      const measure = () => [line.getPointAtLength(0).x / step, dot.getBoundingClientRect().x];
      const before = measure();
      sampleRate(500*1024*1024);
      const start = performance.now(), list = [];
      for (const ms of [100, 490, 870]) {
        while (performance.now()-start < ms) await frame();
        list.push(measure());
      }
      return [before, ...list];
    }""")
    # The old curve stopped after 420 ms, and moved its dot off the right edge.
    assert all(abs(x - positions[0][1]) < 0.5 for _, x in positions), positions
    a, b, c = (p[0] for p in positions[1:])
    assert 0.23 < a - b < 0.55 and 0.23 < b - c < 0.55, positions


def check_traffic_continuity(page):
    page.set_viewport_size({"width": 1080, "height": 920})
    page.clock.install()
    page.goto("https://app.test/")
    page.emulate_media(reduced_motion="reduce")
    page.wait_for_function("calls.includes('get_snapshot')")
    page.evaluate("""() => {
      window.runCore = id => publish("snapshot", {...snap, telemetry_id:String(id), revision:id, kernel_ready:true,
        kernel:{status:"running",pid:id,started_at:String(id),kernel_version:"1.14",mixed_port:7891}});
      window.sample = kb => publish("telemetry", {kind:"traffic",up:kb*512,down:kb*1024});
      window.hideView = hidden => {
        Object.defineProperty(document,"hidden",{value:hidden,configurable:true});
        document.dispatchEvent(new Event("visibilitychange"));
      };
      runCore(2);
    }""")
    chart = page.locator(".traffic-chart")
    values = page.locator(".traffic-values")
    line = chart.locator(".traffic-down defs path")
    expect(page.get_by_role("button", name="停止", exact=True)).to_be_visible()
    page.evaluate("sample(1); sample(2); hideView(true); window.pauseTrafficIPC=true")
    expect(chart.locator("svg")).to_have_count(0)
    for kb in range(3, 10):
        page.clock.fast_forward(1000)
        page.evaluate("kb => sample(kb)", kb)
    page.clock.fast_forward(1000)
    page.evaluate("hideView(false); window.pauseTrafficIPC=false; sample(10)")
    expect(values).to_contain_text("10.0 KB/s")
    assert line.get_attribute("d").count("C") == 9

    # Missing samples invalidate the speed without erasing or fabricating data.
    page.clock.fast_forward(6000)
    expect(values).to_contain_text("等待流量采样")
    # ResizeObserver can change SVG coordinates when the speed label changes.
    assert line.get_attribute("d").count("C") == 9
    expect(chart.locator("circle")).to_have_count(0)
    page.evaluate("sample(0); sample(11)")
    expect(values).to_contain_text("11.0 KB/s")
    assert line.get_attribute("d").count("M") == 2
    chart.click()
    slider = page.get_by_role("slider", name="历史采样位置")
    expect(slider).to_have_attribute("max", "11")
    page.keyboard.press("Home")
    expect(values).to_contain_text("1.0 KB/s")
    page.keyboard.press("Escape")
    page.evaluate("for(let i=0;i<48;i++) sample(0)")
    expect(chart).to_be_disabled()
    page.evaluate("sample(12)")
    expect(chart).to_be_enabled()
    assert line.get_attribute("d").count("C") == 47
    page.evaluate("runCore(3)")
    expect(line).to_have_count(0)
    expect(chart).to_be_disabled()


def check_service_guard(page, capture):
    page.set_viewport_size({"width": 960, "height": 780})
    page.goto("https://app.test/")
    page.wait_for_function("calls.includes('get_snapshot')")
    page.evaluate("""() => {
      window.snap = {...snap,revision:snap.revision+1,traffic_routed:true,tun_proxy_ready:true,
        liveGuard:true,tun_dns_ready:true,routing_mode:"global",service_route_count:1,
        tun:{status:"active",interface_name:"utun8",pid:1024,mixed_port:7891,stack:"mixed",profile_id:"p0"}};
      publish("snapshot", snap);
    }""")
    expect(page.get_by_text("TUN · 1 项服务策略，变更仅可预览").first).to_be_visible()
    page.get_by_role("switch", name="断线与防漂移保护").click()
    sheet = page.get_by_role("dialog")
    expect(sheet).to_contain_text("已核对 1 项服务策略，不新增防火墙放行项")
    capture("service-protection")
    sheet.get_by_role("button", name="取消", exact=True).click()
    expect(sheet).to_have_count(0)
    assert not page.evaluate('calls.includes("kill_switch")')
    page.evaluate("window.srScopeDenied=true")
    page.get_by_role("switch", name="断线与防漂移保护").click()
    expect(page.get_by_role("alert").filter(has_text="服务出口不在所选保护范围内")).to_be_visible()
    expect(sheet).to_have_count(0)
    assert not page.evaluate('calls.includes("kill_switch")')


def check_service_routing(page, capture):
    page.set_viewport_size({"width": 880, "height": 600})
    for protected, guard_changed in ((True, False), (False, True), (False, False)):
        page.goto("https://app.test/")
        page.evaluate("(guard) => window.srGuard=guard", protected)
        page.locator('aside nav button[aria-keyshortcuts="Meta+9"]').click()
        page.get_by_role("button", name="预览出口" if protected else "选择出口").first.click()
        sheet = page.get_by_role("dialog")
        if guard_changed:
            page.evaluate("window.srGuard=true")
        sheet.get_by_role("textbox").fill("Sub B")
        sheet.get_by_role("button", name=re.compile("Same.*Sub B")).click()
        expect(sheet).to_contain_text("Same · Sub B")
        assert page.evaluate("srSelection.action.ref_id") == "B"
        readonly = protected or guard_changed
        save = sheet.get_by_role("button", name="仅可预览" if readonly else "保存，下次启动时应用")
        capture("service-changed" if guard_changed else "service-protected" if protected else "service-pending")
        if readonly:
            expect(sheet).to_contain_text("只能预览，原保护与线路保持不变。" if guard_changed else "当前保护下只能预览")
            expect(save).to_be_disabled()
            sheet.get_by_role("button", name="取消", exact=True).click()
            assert not page.evaluate('calls.includes("apply_service_route")')
        else:
            save.click()
            expect(sheet).to_have_count(0)
            expect(page.get_by_text("已保存，尚未接管")).to_be_visible()
            assert page.evaluate('calls.filter(x=>x==="apply_service_route").length') == 1

    # A stale candidate can return its old tag in both the message and the
    # conflicts fallback. Re-render the same response after toggling privacy.
    for lang, button, warning in [
        ("zh", "选择出口", "节点来源或身份已变化"),
        ("en", "Select Exit", "The node source or identity has changed"),
    ]:
        page.evaluate("""lang => {
            localStorage.setItem("nodalroute.language", lang);
            localStorage.setItem("nodalroute_hide_ip", "1");
        }""", lang)
        page.goto("https://app.test/")
        page.evaluate('window.srLabel="node 192.0.2.8 [2001:db8::8]"')
        page.locator('aside nav button[aria-keyshortcuts="Meta+9"]').click()
        page.get_by_role("button", name=button).first.click()
        sheet = page.get_by_role("dialog")
        choice = sheet.get_by_role("button", name=re.compile("Sub B"))
        for code, fallback, expected in [
            ("identity_changed", False, warning),
            ("rule_conflict", False, "Source changed"),
            ("rule_conflict", True, "Conflict"),
        ]:
            page.evaluate("([code,fallback])=>{window.srBlock=code; window.srFallback=fallback}", [code, fallback])
            choice.click()
            expect(sheet.get_by_role("alert")).to_contain_text(expected)
            for address in ["192.0.2.8", "2001:db8::8"]:
                expect(sheet).not_to_contain_text(address)
        page.evaluate("localStorage.setItem('nodalroute_hide_ip','0'); dispatchEvent(new StorageEvent('storage'))")
        expect(sheet.get_by_role("alert")).to_contain_text("Conflict node 192.0.2.8 [2001:db8::8]")
    page.evaluate("""for (const key of ["nodalroute.language","nodalroute_hide_ip"]) localStorage.removeItem(key)""")


def check_exit_guard(page, capture):
    page.set_viewport_size({"width": 1080, "height": 840})
    page.goto("https://app.test/")
    entry = page.locator('aside nav button[aria-keyshortcuts="Meta+9"]')
    expect(entry).to_have_text("出口保护⌘9")
    entry.click()
    expect(page.get_by_role("button", name="提示", exact=True)).to_have_attribute("aria-pressed", "true")
    expect(page.get_by_role("switch")).to_have_count(4)
    capture("exit-idle")
    health = page.get_by_role("region", name="服务健康")
    assert page.evaluate('!calls.includes("probe_service_statuses")')
    toggle = health.get_by_role("button", name=re.compile("^服务健康"))
    toggle.click()
    expect(health).to_contain_text("正常 2 · 异常 1 · 维护 1 · 未知 1")
    assert page.evaluate("window.modelsOnly")
    expect(health).not_to_contain_text("GitHub")
    expect(health).to_contain_text("Antigravity · Enterprise")
    expect(health).to_contain_text("Gemini · Workspace")
    health.get_by_role("button", name="Gemini API · AI Studio").click()
    assert page.evaluate("window.openedService") == "ai-studio"
    expect(health).to_contain_text("Elevated errors")
    expect(health).to_contain_text("Responses")
    expect(health).to_contain_text("状态未知")
    health.get_by_role("button", name="打开 OpenAI / ChatGPT 官方状态页").click()
    assert page.evaluate("window.openedService") == "openai"
    capture("service-health")
    health.get_by_role("combobox").select_option("0")
    page.evaluate("window.statusFailure=true")
    health.get_by_role("button", name="刷新服务健康").click()
    expect(health).to_contain_text("刷新失败，仍显示上次检测结果")
    expect(health).to_contain_text("模拟状态查询失败")
    page.evaluate("window.statusFailure=false")
    health.get_by_role("button", name="刷新服务健康").click()
    expect(health).not_to_contain_text("模拟状态查询失败")
    toggle.click()
    assert page.evaluate('calls.filter(cmd => cmd==="probe_service_statuses").length') == 3
    page.evaluate("""snap = {...snap, revision:2, kernel_ready:true, traffic_routed:true,
        kernel:{status:"running", pid:42, mixed_port:7890, kernel_version:"v1", started_at:"now"},
        routing_mode:"direct",system_proxy:{status:"active",services:["Wi-Fi"],mixed_port:7890}};
        publish("snapshot",snap)""")
    expect(page.get_by_role("heading", name="存在直连风险 · 仅提示")).to_be_visible()
    # A webpage sample is independent of the API prediction and generic exit.
    page.evaluate("""() => {
      window.exitSample = (ip, revision, route=2) => {
        const at = new Date(Date.UTC(2026,11,17,0,0,revision)).toISOString();
        const sample = {id:"claude", exit_ip:ip, exit_country_code:ip?"US":null,
          exit_trace:{host:"claude.ai",checked_at:at,error:ip?null:"timeout"},
          ip_type:"ISP", endpoints:[]};
        publish("eval-state", {route,revision,running:false,interval_mins:0,report:{
          generated_at:at,via_proxy:true,exit_geo:{ip:"203.0.113.99",country_code:"JP"},
          services:[sample,{id:"gemini",exit_ip:"203.0.113.99",exit_country_code:"JP",endpoints:[]}]}});
      };
      exitSample("203.0.113.8", 10);
    }""")
    observed = page.get_by_text("claude.ai · 出口实测 · US", exact=False)
    expect(observed).to_be_visible()
    expect(page.get_by_text("没有该服务的独立出口样本")).to_be_visible()
    page.evaluate("exitSample(null, 11)")
    expect(page.get_by_text("出口检测超时", exact=False)).to_be_visible()
    capture("exit-unconfirmed")
    page.evaluate('exitSample("203.0.113.8", 12)')
    expect(observed).to_be_visible()
    expect(page.get_by_text("检测到出口 IP 变化", exact=False)).to_have_count(0)
    page.evaluate('exitSample("203.0.113.9", 13)')
    expect(page.get_by_text("出口发生变化", exact=True)).to_be_visible()
    toggle.click()
    expect(health.get_by_role("combobox")).to_have_value("0")
    expect(health).not_to_contain_text("Elevated errors")
    health.get_by_role("combobox").select_option("5")
    expect(health).to_contain_text("Elevated errors")
    page.evaluate("window.deferStatus=true")
    health.get_by_role("button", name="刷新服务健康").click()
    page.wait_for_function("typeof window.finishStatus === 'function'")
    page.evaluate('exitSample("203.0.113.10", 14, 3)')
    expect(health.get_by_role("button", name="刷新服务健康")).to_be_enabled()
    expect(health).to_contain_text("Elevated errors")
    page.evaluate("finishStatus()")
    expect(health).not_to_contain_text("旧路由结果")
    toggle.click()
    expect(page.get_by_text("出口发生变化", exact=True)).to_have_count(0)
    expect(observed).to_have_count(0)
    page.evaluate('snap={...snap,revision:3}; publish("snapshot",snap)')
    expect(observed).to_be_visible()
    page.evaluate('exitSample("203.0.113.11", 15, 3)')
    expect(page.get_by_text("出口发生变化", exact=True)).to_be_visible()
    page.get_by_role("button", name="确认", exact=True).click()
    page.keyboard.press("Escape")
    expect(page.get_by_role("dialog")).to_have_count(0)
    assert page.evaluate("exitPolicy.mode") == "notify"
    page.get_by_role("button", name="确认", exact=True).click()
    page.get_by_role("button", name="应用并重载").click()
    page.get_by_role("button", name="临时放行 OpenAI", exact=False).click()
    page.get_by_role("button", name="允许 5 分钟").click()
    expect(page.get_by_text("已临时放行",exact=True)).to_have_count(1)
    assert page.evaluate("exitLease.service") == "openai"
    page.get_by_role("button", name="结束放行").click()
    expect(page.get_by_role("button", name="临时放行 OpenAI")).to_be_visible()
    page.emulate_media(color_scheme="dark")
    page.wait_for_timeout(400)
    page.evaluate("""publish("exit-denied",{service:"openai",mode:"confirm",at:new Date().toISOString()})""")
    expect(page.get_by_text("已拦截 OpenAI 连接",exact=False)).to_be_visible()
    capture("exit-confirm")
    page.get_by_role("button", name="拦截", exact=True).click()
    page.get_by_role("button", name="应用并重载").click()
    expect(page.get_by_role("button", name="临时放行 OpenAI")).to_have_count(0)
    page.get_by_role("switch", name="Gemini · AI Studio").click()
    page.get_by_role("button", name="应用并重载").click()
    expect(page.get_by_role("switch", name="Gemini · AI Studio")).to_have_attribute("aria-checked","false")
    page.evaluate("localStorage.setItem('nodalroute.language','en')")
    page.set_viewport_size({"width":880,"height":600})
    page.reload()
    expect(entry).to_have_text("Exit Guard⌘9")
    page.keyboard.press("Meta+9")
    expect(page.get_by_role("heading", name="Waiting for the core")).to_be_visible()
    page.evaluate("""publish("eval-state", {revision:5,route:5,running:false,interval_mins:0,
      report:{via_proxy:true,generated_at:new Date().toISOString(),services:[
        {id:"claude",exit_trace:{host:"claude.ai",checked_at:new Date().toISOString(),error:"timeout"},endpoints:[]}]}})""")
    expect(page.get_by_text("Exit check timed out.",exact=False)).to_have_count(0)
    page.evaluate("""snap = {...snap, revision:5, kernel_ready:true, traffic_routed:true,
        kernel:{status:"running",pid:42,mixed_port:7890,kernel_version:"v1",started_at:"now"}};
        publish("snapshot",snap)""")
    expect(page.get_by_text("Exit check timed out.",exact=False)).to_be_visible()
    capture("exit-en")
    assert page.locator("main > div:visible").last.evaluate("el=>el.scrollWidth <= el.clientWidth")
    page.evaluate("localStorage.removeItem('nodalroute.language')")


def check_buddies(page, capture):
    page.emulate_media(color_scheme="light", reduced_motion="no-preference")
    page.goto("https://app.test/")
    # Route Buddies lives in Preferences (directly visible, no hidden reveal, no Meta+8).
    # The shell loads lazily, so a shortcut sent right after goto can be lost.
    expect(page.locator('aside nav button[aria-current="page"]')).to_be_visible()
    page.keyboard.press("Meta+8")
    current_main = page.locator('aside nav button[aria-current="page"]')
    expect(current_main).to_contain_text("流量统计")
    page.get_by_role("button", name=re.compile("^偏好设置")).click()
    pref_nav = page.get_by_role("navigation", name="偏好设置")
    entry = pref_nav.get_by_role("button", name="路由伙伴")
    expect(entry).to_be_visible()
    entry.click()
    expect(entry).to_have_attribute("aria-current", "page")
    expect(page.get_by_role("button", name="摸摸法师")).to_be_visible()
    for name, part in [("炼金师", "goggles"), ("忍者", "glance")]:
        choice = page.get_by_role("button", name=name, exact=True)
        choice.click()
        expect(choice).to_have_attribute("aria-pressed", "true")
        expect(entry.locator(".buddy-" + part)).to_have_count(1)
        expect(page.locator(".buddy-hero .buddy-" + part)).to_be_visible()
    page.get_by_role("button", name="摸摸忍者").click()
    expect(page.get_by_text("……你是怎么看见我的？", exact=True)).to_be_visible()
    capture("buddies-zh-light")
    page.get_by_role("button", name="返回应用").click()
    page.keyboard.press("Meta+k")
    page.get_by_label("搜索命令").fill("路由伙伴")
    page.get_by_role("option", name=re.compile("路由伙伴")).click()
    expect(pref_nav.get_by_role("button", name="路由伙伴")).to_have_attribute("aria-current", "page")

    page.emulate_media(color_scheme="dark", reduced_motion="reduce")
    page.evaluate("localStorage.setItem('nodalroute.language', 'en')")
    page.reload()
    page.get_by_role("button", name=re.compile("^Settings")).click()
    en_entry = page.get_by_role("navigation", name="Settings").get_by_role("button", name="Route Buddies")
    expect(en_entry).to_be_visible()
    en_entry.click()
    expect(page.get_by_role("button", name="Pet the Ninja")).to_be_visible()
    expect(page.locator(".buddy-hero .buddy-glance")).to_have_css("animation-name", "none")
    capture("buddies-en-dark")
    page.evaluate("localStorage.removeItem('nodalroute.language'); localStorage.removeItem('nodalroute.buddy')")


def check_interface(page, capture):
    page.set_viewport_size({"width": 1080, "height": 920})
    page.emulate_media(color_scheme="dark", reduced_motion="reduce")
    page.goto("https://app.test/")
    page.get_by_role("button", name=re.compile("^偏好设置")).click()
    root = page.locator("html")
    theme = page.get_by_role("combobox", name="外观", exact=True)
    expect(theme).to_have_value("system")
    expect(page.get_by_role("radio", name="日常模式")).to_be_checked()
    expect(root).to_have_css("color-scheme", "dark")
    theme.select_option("light")
    expect(root).to_have_css("color-scheme", "light")
    expect(page.get_by_role("heading", level=1)).to_have_css("color", "rgb(29, 29, 31)")
    expect(page.get_by_text("外观", exact=True)).to_have_css("color", "rgb(29, 29, 31)")
    capture("settings-zh-light")
    resume = page.get_by_role("switch", name="启动时恢复流量接管")
    expect(resume).to_be_disabled()
    auto_start = page.get_by_role("switch", name="启动时自动运行内核")
    auto_start.click()
    expect(resume).not_to_be_checked()
    resume.click()
    expect(resume).to_be_checked()
    auto_start.click()
    expect(resume).to_be_disabled()
    auto_start.click()
    expect(resume).not_to_be_checked()
    resume.click()
    page.get_by_role("combobox", name="语言", exact=True).select_option("en")
    expect(root).to_have_attribute("lang", "en")
    expect(page.get_by_role("switch", name="Start core on launch")).to_have_attribute("aria-checked", "true")
    expect(page.get_by_role("switch", name="Resume traffic routing on launch")).to_be_checked()
    page.get_by_role("button", name="Revert", exact=True).click()
    expect(page.get_by_role("switch", name="Start core on launch")).to_have_attribute("aria-checked", "false")
    theme = page.get_by_role("combobox", name="Appearance", exact=True)
    expect(theme).to_have_value("light")
    page.emulate_media(color_scheme="light")
    theme.select_option("dark")
    expect(root).to_have_css("color-scheme", "dark")
    assert page.evaluate("window.nativeUI.english && window.nativeUI.appearance === 'dark'")
    assert page.evaluate("!calls.includes('update_settings') && !calls.includes('restart_kernel')")
    expect(page.get_by_role("heading", level=1)).to_have_css("color", "rgb(245, 245, 247)")
    expect(page.get_by_text("Appearance", exact=True)).to_have_css("color", "rgb(245, 245, 247)")
    capture("settings-en-dark")
    page.get_by_role("navigation",name="Settings").get_by_role("button",name="General Settings").click()
    search = page.get_by_role("searchbox", name="Search Settings")
    search.fill("语言")
    expect(theme).to_be_visible()
    search.fill("language")
    expect(page.get_by_role("navigation", name="Settings").get_by_role("button")).to_have_count(1)
    search.fill("")
    page.get_by_role("button", name="Back to App").click()
    expect(page.get_by_role("button", name="Start Proxy", exact=True)).to_be_visible()
    page.evaluate("""window.chainNodes=[
        {type:"selector",tag:"AI",outbounds:["Exit-1"]},
        {type:"urltest",tag:"Auto",outbounds:["Relay-1"]},
        {type:"socks",tag:"Relay-1"},{type:"http",tag:"Exit-1"}]""")
    page.locator("aside nav").get_by_role("button", name="Proxy Chains").click()
    page.get_by_role("combobox",name="Relay",exact=True).select_option("Auto")
    page.get_by_role("combobox",name="Exit",exact=True).select_option("Exit-1")
    page.get_by_role("combobox",name="Target group").select_option("AI")
    page.get_by_role("button",name="Apply Proxy Chain").press("Enter")
    expect(page.get_by_role("dialog")).to_contain_text("Applying reloads the core")
    capture("chain-en-dark")
    page.keyboard.press("Escape")
    expect(page.get_by_role("dialog")).to_have_count(0)
    page.keyboard.press("Meta+1")
    expect(page.get_by_text(re.compile("^Profile · 日常网络"))).to_be_visible()
    capture("overview-en-dark")
    page.reload()
    expect(page.get_by_role("button", name="Start Proxy", exact=True)).to_be_visible()
    expect(root).to_have_css("color-scheme", "dark")
    page.goto("https://app.test/?setup")
    actions = [page.get_by_role("button", name=label, exact=True)
               for label in ("Download Core", "Import Profile", "Start Proxy")]
    check_setup_alignment(*actions)
    capture("setup-en-dark")
    page.set_viewport_size({"width": 880, "height": 600})
    check_setup_alignment(*actions)
    assert page.locator(".overview-hero h1").evaluate(
        "el => el.clientHeight <= Math.ceil(parseFloat(getComputedStyle(el).lineHeight))")
    capture("setup-en-narrow")
    page.goto("https://app.test/")
    expect(page.get_by_role("button", name="Start Proxy", exact=True)).to_be_visible()
    for key, title in enumerate(["Overview", "Proxies", "Subscriptions", "Route Overrides",
                                 "Network Tests", "Local Network", "Activity"], 1):
        page.keyboard.press(f"Meta+{key}")
        expect(page.locator("header:visible").get_by_text(title, exact=True).first).to_be_visible()
    tabs = page.get_by_role("group", name="Activity views")
    expect(tabs.get_by_role("button")).to_have_count(6)
    assert tabs.evaluate("el => el.scrollWidth <= el.clientWidth")
    tabs.get_by_role("button", name="Route Lab").click()
    expect(page.get_by_role("button", name="Simulate Route and DNS")).to_be_visible()
    capture("activity-en-dark")
    page.keyboard.press("Meta+,")
    expect(theme).to_have_value("dark")
    # Existing popovers use the same origin. Exercise cross-window changes without reloading.
    tray = page.context.new_page()
    try:
        tray.route("**/*", serve)
        tray.add_init_script(MOCK + ACTIVITY)
        tray.set_viewport_size({"width": 342, "height": 452})
        tray.goto("https://app.test/?window=tray")
        expect(tray.get_by_role("button", name="Open Window", exact=True)).to_be_visible()
        expect(tray.locator("html")).to_have_css("color-scheme", "dark")
        if len(sys.argv) > 1:
            tray.screenshot(path=Path(sys.argv[1]) / "tray-en-dark.png")
        tray.evaluate("""() => {
          publish("snapshot",{...snap,revision:2,kernel_ready:true,kernel:{status:"running",pid:6,started_at:"t",mixed_port:7890}});
          publish("eval-state",{...linkSample(1065,225,{port:7890,mode:"rule"}),running:false,interval_mins:5,report:{
            generated_at:new Date().toISOString(),via_proxy:true,network_score:80,
            avg_latency_ms:1065,jitter_ms:225,services:[{id:"openai",endpoints:[{reachable:true,latency_ms:1065}]}]}});
        }""")
        expect(tray.locator(".signal-label")).to_have_text("OK")
        page.get_by_text("Professional", exact=True).click()
        expect(tray.locator(".signal-label")).to_have_text("Poor")
        expect(page.get_by_role("radio", name="Professional")).to_be_checked()
        page.get_by_text("Daily", exact=True).click()
        expect(tray.locator(".signal-label")).to_have_text("OK")
        theme.select_option("system")
        expect(root).to_have_css("color-scheme", "light")
        expect(tray.locator("html")).to_have_css("color-scheme", "light")
        page.emulate_media(color_scheme="dark")
        expect(root).to_have_css("color-scheme", "dark")
        # In a hidden macOS WebView, the media query can lag behind AppKit.
        page.evaluate("publish('system-dark', false)")
        expect(root).to_have_css("color-scheme", "light")
        page.evaluate("publish('system-dark', true)")
        expect(root).to_have_css("color-scheme", "dark")
        page.get_by_role("combobox", name="Language", exact=True).select_option("zh-CN")
        expect(tray.get_by_role("button", name="打开主窗口", exact=True)).to_be_visible()
        expect(page.get_by_role("heading", name="通用设置")).to_be_visible()
    finally:
        tray.close()


def check_app_updates(page, capture):
    page.goto("https://app.test/")
    expect(page.get_by_role("button", name=re.compile("^当前版本 · 1[.]0[.]0"))).to_be_visible()
    page.evaluate("""publish("snapshot", {...snap, revision:2, last_error:{
        stage:"system_proxy_restore",message:"未能确认系统代理已还原。",detail:"Wi-Fi",rolled_back:true}})""")
    banner = page.get_by_role("alert").filter(has_text="已自动恢复原设置")
    expect(banner).to_be_visible()
    expect(banner).not_to_contain_text("Panic Reset")
    expect(banner.locator("pre")).to_be_hidden()
    banner.get_by_text("技术详情").click()
    expect(banner.locator("pre")).to_contain_text("Wi-Fi")
    page.evaluate("""publish("snapshot", {...snap, revision:3, last_error:{
        stage:"system_proxy_write",message:"系统代理写入后未通过验证。",rolled_back:false}})""")
    expect(page.get_by_role("alert").get_by_role("button", name="打开网络医生")).to_be_visible()
    for revision, stage in enumerate(("SystemProxyAuth", "system_proxy_auth"), start=4):
        page.evaluate("""([revision,stage]) => publish("snapshot", {...snap, revision, last_error:{
            stage,message:"Denied",rolled_back:true}})""", [revision, stage])
        expect(page.get_by_role("alert")).to_contain_text("未获得系统代理授权，已恢复原设置")
    page.evaluate("""publish("snapshot", {...snap,revision:6,last_error:{
        stage:"TunStart",message:"Denied",code:"authorization_cancelled",rolled_back:true}})""")
    expect(page.get_by_role("alert")).to_contain_text("已取消 TUN 授权，普通代理内核已恢复")
    page.reload()
    version = page.get_by_role("button", name=re.compile("^当前版本 · 1[.]0[.]0"))
    expect(version).to_have_text("v1.0.0")
    expect(version.locator('[aria-hidden="true"]')).to_have_count(0)
    version.click()
    expect(page.get_by_role("heading", name="应用更新", exact=True)).to_be_visible()
    page.get_by_role("button", name="返回应用").click()
    page.get_by_role("button", name=re.compile("^偏好设置")).click()
    search = page.get_by_role("searchbox", name="搜索设置")
    search.fill("upgrade")
    page.get_by_role("button", name="应用更新", exact=True).click()
    panel = page.get_by_role("main", name="偏好设置内容")
    check = panel.get_by_role("button", name="检查更新")
    expect(check).to_be_enabled()
    page.evaluate("setUpdate({error:'missing'})")
    expect(panel.get_by_role("alert")).to_contain_text("GitHub")
    check.click()
    expect(panel.get_by_text("<em>Untrusted notes</em>", exact=False)).to_be_visible()
    assert not page.evaluate("calls.includes('download_app_update')")
    capture("app-update-available")
    panel.get_by_role("button", name="更新并重启").click()
    expect(panel.get_by_role("progressbar")).to_have_attribute("value", "512")
    page.get_by_role("button", name="返回应用").click()
    expect(version).to_have_text("v1.0.0")
    expect(version).to_have_accessible_name(re.compile("可更新至 1[.]1[.]0"))
    expect(version.locator('[aria-hidden="true"]')).to_be_visible()
    assert version.locator("span").first.evaluate("el => el.scrollWidth <= el.clientWidth")
    page.get_by_role("button", name="更新 1.1.0", exact=True).click()
    panel.get_by_role("button", name="取消下载").click()
    panel.get_by_role("button", name="更新并重启").click()
    page.evaluate("setUpdate({phase:'available',error:'verification'})")
    expect(panel.get_by_role("alert")).to_contain_text("校验失败")
    panel.get_by_role("button", name="仅下载").click()
    page.evaluate("setUpdate({phase:'ready'}); publish('app-update',{...appUpdate,revision:0,phase:'idle'})")
    install = panel.get_by_role("button", name="安装并重启")
    expect(install).to_be_enabled()
    page.evaluate("publish('snapshot',{...snap,revision:2,tun:{status:'active'},tun_proxy_ready:true,system_proxy:{status:'active',services:['Wi-Fi'],mixed_port:7890}})")
    expect(panel.get_by_text(re.compile("TUN 可能需要管理员授权"))).to_be_visible()
    expect(install).to_be_enabled()
    page.evaluate("publish('snapshot',{...snap,revision:3,kernel:{status:'running',pid:42,kernel_version:'1.14.9',started_at:'now',mixed_port:7890},kernel_ready:true})")
    expect(install).to_be_enabled()
    page.evaluate("publish('snapshot',{...snap,revision:4,tun:{status:'residual_detected'}})")
    expect(install).to_be_disabled()
    expect(panel.get_by_role("button", name="前往全局概览")).to_be_visible()
    page.evaluate("publish('snapshot',{...snap,revision:5})")
    expect(install).to_be_enabled()
    panel.get_by_role("switch", name="自动检查应用更新").click()
    expect(install).to_be_disabled()
    panel.get_by_role("button", name="保存设置").click()
    expect(install).to_be_enabled()
    assert page.evaluate("!settings.check_app_updates_on_startup && settings.auto_update_kernel")
    dialog = page.get_by_role("dialog")
    assert not page.evaluate("calls.includes('install_app_update')")

    # Standby with another proxy is a pending recovery decision, not a running core.
    page.evaluate("""snap={...snap,revision:6,system_proxy:proxyConflict}; publish("snapshot",snap)""")
    expect(install).to_be_disabled()
    expect(panel.get_by_text(re.compile("Wi-Fi 已切换到其他代理"))).to_be_visible()
    expect(panel).not_to_contain_text("private.example")
    options = panel.get_by_role("button", name="代理选项…")
    capture("app-update-proxy-conflict")
    options.click()
    expect(dialog.get_by_role("radio", name="保留当前设置")).to_be_checked()
    expect(dialog.get_by_role("radio", name="改用 NodalRoute")).to_be_disabled()
    dialog.get_by_role("button", name="取消").click()
    expect(install).to_be_disabled()
    assert not page.evaluate("calls.includes('abandon_system_proxy_conflict')")
    options.click()
    page.evaluate("window.failKeep=true")
    dialog.get_by_role("button", name="保留设置").click()
    expect(dialog.get_by_role("alert")).to_contain_text("未能清除还原记录")
    expect(install).to_be_disabled()
    page.evaluate("window.failKeep=false")
    dialog.get_by_role("button", name="保留设置").click()
    expect(dialog).to_have_count(0)
    expect(options).to_have_count(0)
    expect(install).to_be_enabled()
    expect(panel.get_by_text("1.1.0 已通过签名验证")).to_be_visible()
    assert not page.evaluate("""calls.some(c => ['install_app_update','enable_system_proxy',
        'disable_system_proxy','stop_kernel','disable_tun','panic_reset'].includes(c))""")
    install.click()
    expect(panel.get_by_role("alert")).to_contain_text("安装失败")
    assert page.evaluate("calls.filter(c => c === 'install_app_update').length") == 1
    expect(panel.get_by_role("alert")).to_contain_text("已恢复更新前的网络状态")
    page.evaluate("setUpdate({phase:'restoring'})")
    expect(panel.get_by_text("正在恢复更新前的网络状态…")).to_be_visible()
    expect(install).to_have_count(0)
    for reason, text in [("proxy_auth", "未获得系统代理授权"), ("proxy_restored", "已恢复更新前的设置"), ("tun_stop", "允许管理员授权"),
                         ("session_storage", "未暂停代理"), ("install_recovery", "网络未完全恢复")]:
        page.evaluate("error => setUpdate({phase:'ready',error})", reason)
        expect(panel.get_by_role("alert")).to_contain_text(text)
    expect(panel.get_by_role("button", name="前往全局概览")).to_be_visible()
    expect(install).to_be_enabled()
    assert not page.evaluate("calls.includes('panic_reset')")
    page.evaluate("setUpdate({phase:'installed',error:'restart_recovery'})")
    expect(panel.get_by_role("alert")).to_contain_text("自动重启失败，网络未完全恢复")
    expect(install).to_have_count(0)
    page.evaluate("setUpdate({phase:'available'})")
    panel.get_by_role("button", name="更新并重启").click()
    expect(panel.get_by_role("button", name="取消下载")).to_be_visible()
    page.evaluate("setUpdate({phase:'verifying'}); setUpdate({phase:'ready'})")
    expect(panel.get_by_role("alert")).to_contain_text("安装失败")
    assert page.evaluate("calls.filter(c => c === 'install_app_update').length") == 2
    page.get_by_role("button", name="通用设置", exact=True).click()
    panel.get_by_label("语言", exact=True).select_option("en")
    expect(page.get_by_role("heading", name="General Settings", exact=True)).to_be_visible()
    check_sidebar_labels(page.locator("aside.hig-sidebar"))
    page.get_by_role("button", name="App Updates", exact=True).click()
    expect(page.get_by_role("main", name="Settings content").get_by_role("alert")).to_contain_text("Installation failed")
    capture("app-update-english")
    page.evaluate("localStorage.removeItem('nodalroute.language')")


def open_proxy_fixture(page, protocol="Trojan"):
    page.goto("https://app.test/")
    expect(page.get_by_text("NodalRoute 待机中", exact=True)).to_be_visible()
    page.evaluate("""protocol => {
      window.selections = [];
      const tags = ["SG-02","SG-Edison-01","US-Residential"];
      window.proxyData = {
        controller_id:"tun-1",global_outbound:"Manual-Exit",
        groups:[
          {name:"AI-Exit",type:"Selector",all:tags.slice(0,2),now:tags[0]},
          {name:"Auto",type:"URLTest",all:tags.slice(0,2),now:tags[0]},
          {name:"GLOBAL",type:"Fallback",all:["AI-Exit",...tags,"Manual-Exit"],now:"AI-Exit"},
          {name:"Manual-Exit",type:"Selector",all:tags.slice(0,2),now:tags[1]}
        ],nodes:Object.fromEntries(tags.map(name => [name,{name,type:protocol}]))
      };
      snap = {...snap, revision:2, routing_mode:"global", tun_proxy_ready:true,
        tun:{status:"active",pid:42,interface_name:"utunX",mixed_port:7891}};
      publish("snapshot",snap)
    }""", protocol)
    page.keyboard.press("Meta+2")


def check_app_rule_warning(page):
    # Only the bundled macOS core reliably matches rules per application.
    for source, warned in (("bundled", 0), ("managed_download", 1)):
        page.goto(f"https://app.test/?core={source}")
        page.evaluate("""settings.app_route_rules =
            [{id:"r",process_name:"Example",action:"block",enabled:true,note:null}]""")
        expect(page.locator("aside nav").first).to_be_visible()
        page.evaluate('publish("navigate","kernel-settings")')
        dialog = page.get_by_role("heading", level=1, name="内核管理")
        expect(dialog).to_be_visible()
        expect(page.get_by_role("alert").filter(has_text="可能无法识别应用")).to_have_count(warned)


def check_self_hosted(page):
    open_proxy_fixture(page, "Hysteria2")
    page.evaluate("""() => {
      const native = window.__TAURI_INTERNALS__;
      const invoke = native.invoke.bind(native);
      const endpoint = {protocol:"hysteria2",server:"192.0.2.5",server_port:24443,sni:null};
      const audit = {audited_at:new Date().toISOString(),findings:[],deployment:{},version:{},
        audit_id:"audit1",binding_id:"b1",isolation:{latest_backup_restored:false,
          latest_backup_id:"nr_20261219000102_new",restorable_backup_id:"nr_20261219000102_new"},firewall:{},listeners:{},auth:{},tls:{},permissions:[]};
      let binding, policy = {enabled:false,interval_mins:60};
      window.serverCalls = [];
      native.invoke = async (cmd, arg) => {
        if (!cmd.includes("self_hosted")) return invoke(cmd,arg);
        serverCalls.push(cmd);
        if (cmd === "monitor_self_hosted_node" || cmd === "diagnose_self_hosted_llm")
          return new Promise((_, reject) => { window.failProbe = () => reject("Mock probe stopped"); });
        if (cmd === "connect_self_hosted_node") binding = {
          id:"b1",profile_id:arg.profileId,last_node_tag:arg.nodeTag,endpoint,ssh:arg.ssh,last_backup_id:"old"
        };
        if (cmd === "connect_self_hosted_node" || cmd === "get_self_hosted_node_status")
          return {endpoint,binding,cached_audit:binding ? audit : null,protocol_supported_for_audit:true,tls_pin_supported:true};
        if (cmd === "list_self_hosted_nodes") return binding ? [binding] : [];
        if (cmd === "set_self_hosted_patrol_policy") {
          policy = {enabled:arg.enabled,interval_mins:arg.intervalMins};
          return {};
        }
        if (cmd === "get_self_hosted_fleet_overview") return {items:binding ? [{
          binding,profile_name:"test",is_active_profile:true,current_node_tag:"SG-02",
          endpoint_present_in_profile:true,protocol_supported_for_audit:true,patrol_policy:policy,
          patrol_state:{health:"healthy",active_anomalies:[],history:[],alert_state:{}}
        }] : []};
        if (cmd === "preview_self_hosted_hardening") return {audit_id:"audit1",binding_id:"b1",
          expires_at:new Date(Date.now()+120000).toISOString(),plan_id:"p",rollback_window_secs:90,
          eligible:true,actions:[],explicit_exclusions:[]};
        if (cmd === "patrol_all_self_hosted_nodes") throw "Mock SSH 192.0.2.5 refused";
        throw "Mock service unavailable";
      };
    }""")
    page.get_by_text("自建服务器", exact=True).first.click()
    sheet = page.get_by_role("dialog").last
    def hit(label):
        sheet.get_by_text(label, exact=True).last.click()
    hit("添加服务器")
    hit("SG-02")
    expect(sheet.get_by_role("tab")).to_have_count(0)
    direct = sheet.get_by_role("checkbox", name="仅 SSH 直连此节点")
    if direct.count():
        expect(direct).not_to_be_checked()
        direct.check()
    hit("连接并进行安全体检")
    toggle = sheet.get_by_role("checkbox", name="定期只读安全巡检")
    toggle.check()
    expect(toggle).to_be_checked()
    hit("实时监控")
    assert not page.evaluate("serverCalls.includes('monitor_self_hosted_node')")
    hit("手动刷新")
    expect(sheet.get_by_text("采集中", exact=True)).to_be_visible()
    expect(sheet).not_to_contain_text("尚未开始采集")
    expect(sheet).not_to_contain_text("已停止采集")
    page.evaluate("window.failProbe()")
    expect(sheet).to_contain_text("Mock probe stopped")
    hit("连接诊断")
    assert not page.evaluate("serverCalls.includes('diagnose_self_hosted_llm')")
    hit("执行联合诊断")
    expect(sheet.get_by_text("联合诊断中…", exact=True)).to_be_visible()
    expect(sheet).not_to_contain_text("尚未执行诊断")
    page.evaluate("window.failProbe()")
    expect(sheet).to_contain_text("Mock probe stopped")
    hit("维护")
    hit("预览加固方案")
    sheet.get_by_role("checkbox").last.check()
    sheet.locator("summary").filter(has_text="自动回滚窗口").click()
    sheet.locator('input[inputmode="numeric"]').last.fill("120")
    expect(sheet.get_by_text("确认加固并复测")).to_have_count(0)
    hit("设置")
    if direct.count():
        expect(direct).to_be_checked()
    sheet.get_by_label("SSH 主机").fill("192.0.2.77")
    expect(direct).to_have_count(0)
    expect(sheet.get_by_text("手动恢复此备份")).to_have_count(0)
    hit("返回")
    hit("放弃修改")
    hit("手动恢复此备份")
    expect(sheet).to_contain_text("nr_20261219000102_new")
    hit("取消")
    assert page.evaluate("serverCalls.filter(c => /^(rollback|apply|monitor|diagnose)_/.test(c))") == [
        "monitor_self_hosted_node", "diagnose_self_hosted_llm"
    ]
    sheet.get_by_label("关闭窗口").click()
    expect(sheet.get_by_role("checkbox", name="定期只读安全巡检")).to_be_checked()
    sheet.get_by_label("关闭窗口").click()
    page.get_by_title("隐藏公网 IP（截图保护）").click()
    page.get_by_text("自建服务器", exact=True).first.click()
    hit("巡检全部")
    expect(sheet).to_contain_text("Mock SSH 192.0.*.* refused")
    expect(sheet).not_to_contain_text("192.0.2.5")
    sheet.get_by_label("关闭窗口").click()
    page.get_by_title("公网 IP 已脱敏（点击恢复显示）").click()


def check_proxy_switching(page, capture):
    open_proxy_fixture(page)
    manual = page.get_by_role("region", name="Manual-Exit", exact=True)
    auto = page.get_by_role("region", name="Auto", exact=True)
    inventory = page.get_by_role("region", name="全部节点", exact=True)
    expect(manual.get_by_text("全局出口", exact=True)).to_be_visible()
    expect(page.locator('section[id^="proxy-group-"]').first).to_have_attribute("aria-label", "Manual-Exit")
    expect(auto).to_contain_text("自动选择 · 延迟优先")
    expect(inventory).to_contain_text("仅测速")
    expect(inventory.get_by_title("US-Residential · 未加入手动组")).to_be_visible()
    expect(inventory.get_by_role("button", name=re.compile("切换全局出口"))).to_have_count(0)
    expect(inventory.locator(".hig-node-grid > div")).to_have_count(3)
    for group in (auto, inventory):
        expect(group.get_by_text("SG-02", exact=True).last).to_be_visible()
        expect(group.locator("[aria-pressed]")).to_have_count(0)
        row = group.get_by_text("SG-02", exact=True).last
        row.click()
        row.click(button="right")
        expect(page.get_by_role("menuitem", name="切换到此节点")).to_have_count(0)
        expect(page.get_by_role("menuitem", name="复制节点名称")).to_be_visible()
        page.keyboard.press("Escape")
    capture("proxy-readonly")
    inventory.get_by_title("点击单独测速").last.press("Enter")
    page.wait_for_function('window.singleNode === "US-Residential"')
    inventory.get_by_role("button", name="测速", exact=True).first.click()
    page.wait_for_function("window.batchNodes?.length === 3")
    assert page.evaluate("selections.length") == 0
    inventory.get_by_text("SG-02", exact=True).click(button="right")
    page.get_by_role("menuitem", name="在「Manual-Exit」中显示").click()
    target = manual.get_by_role("button", name="SG-02", exact=True)
    expect(target).to_be_focused()
    expect(target).to_be_in_viewport()
    assert page.evaluate("selections.length") == 0
    page.evaluate("window.holdSwitch = true")
    target.press("Space")
    expect(manual.get_by_role("status")).to_contain_text("切换中")
    expect(target).to_be_disabled()
    page.evaluate("window.holdSwitch = false; resumeSwitch()")
    expect(target).to_have_attribute("aria-pressed", "true")
    assert page.evaluate("selections") == [{"controllerId":"tun-1","group":"Manual-Exit","node":"SG-02"}]
    previous = manual.get_by_role("button", name="SG-Edison-01", exact=True)
    previous.click(button="right")
    page.get_by_role("menuitem", name="切换到此节点").click()
    expect(previous).to_have_attribute("aria-pressed", "true")
    page.evaluate("""proxyData.groups[3].now = "SG-02";
      publish("eval-state", {route:22, running:false, interval_mins:5, report:null})""")
    expect(target).to_have_attribute("aria-pressed", "true")
    page.evaluate("""proxyData.groups[2] = {name:"GLOBAL",type:"Selector",all:["SG-02","SG-Edison-01"],now:"SG-02"};
        proxyData.global_outbound = "GLOBAL" """)
    page.get_by_title("刷新全部策略组状态").click()
    real = page.get_by_role("region", name="GLOBAL", exact=True)
    expect(real).to_contain_text("全局出口")
    expect(inventory).to_have_count(0)
    node = real.get_by_role("button", name="SG-Edison-01", exact=True)
    node.click()
    expect(node).to_have_attribute("aria-pressed", "true")
    page.evaluate("""() => {
      const nodes = Object.keys(proxyData.nodes);
      nodes.forEach((name, i) => { proxyData.nodes[name].delay_ms = [61, 32, 171][i] });
      proxyData.groups[1] = {name:"Auto",type:"Selector",all:["Auto · URLTest", ...nodes.slice(0,2)],
        automatic:"Auto · URLTest",now:"Auto · URLTest",effective:"SG-Edison-01"};
      proxyData.groups[2] = {name:"GLOBAL",type:"Selector",all:["GLOBAL · Auto","Manual-Exit",...nodes],
        follow:"Manual-Exit",automatic:"GLOBAL · Auto",now:"Manual-Exit",effective:"SG-02"};
    }""")
    page.get_by_title("刷新全部策略组状态").click()
    generated = page.get_by_role("region", name="全局代理", exact=True)
    expect(generated).to_be_visible()
    expect(manual).to_have_count(0)
    expect(inventory).to_have_count(0)
    expect(page.get_by_text(re.compile("URLTest|GLOBAL · Auto"))).to_have_count(0)
    expect(generated.get_by_role("button", name="跟随 Manual-Exit", exact=True)).to_have_attribute("aria-pressed", "true")
    global_node = generated.get_by_role("button", name="US-Residential", exact=True)
    global_node.click()
    expect(global_node).to_have_attribute("aria-pressed", "true")
    expect(generated).to_contain_text("已固定")
    auto_node = auto.get_by_role("button", name="SG-02", exact=True)
    auto_node.press("Enter")
    expect(auto).to_contain_text("已固定")
    expect(auto_node).to_have_attribute("aria-pressed", "true")
    auto_button = auto.get_by_role("button", name="自动选择", exact=True)
    auto_button.press("Space")
    expect(auto_button).to_have_attribute("aria-pressed", "true")
    assert page.evaluate("selections.at(-1).node") == "Auto · URLTest"
    expect(auto).not_to_contain_text("已固定")
    expect(auto).to_contain_text("2 个节点")
    page.set_viewport_size({"width": 1080, "height": 780})
    page.mouse.move(0, 0)
    page.evaluate('document.activeElement.blur(); document.querySelectorAll("*").forEach(e => { if(e.scrollTop) e.scrollTop = 0 })')
    capture("proxy-selection")
    page.emulate_media(color_scheme="dark", reduced_motion="reduce")
    capture("proxy-selection-dark")
    page.emulate_media(color_scheme="light", reduced_motion="no-preference")
    generated.get_by_role("button", name="自动选择", exact=True).click()
    expect(generated.get_by_role("button", name="自动选择", exact=True)).to_have_attribute("aria-pressed", "true")
    assert page.evaluate("selections.at(-1).node") == "GLOBAL · Auto"
    page.evaluate("window.batchNodes = null")
    generated.get_by_role("button", name="测速", exact=True).first.click()
    page.wait_for_function("window.batchNodes?.length === 3")
    assert page.evaluate("batchNodes") == ["SG-02","SG-Edison-01","US-Residential"]
    page.evaluate('snap = {...snap, revision:3, routing_mode:"rule"}; publish("snapshot",snap)')
    expect(generated).to_have_count(0)
    other = page.get_by_role("region", name="其他节点", exact=True)
    expect(other).to_contain_text("全局模式下可选")
    expect(other.locator("[aria-pressed]")).to_have_count(0)
    expect(other.get_by_text("US-Residential", exact=True)).to_be_visible()
    expect(other.get_by_text("SG-02", exact=True)).to_have_count(0)
    other.get_by_title("点击单独测速").click()
    page.wait_for_function('window.singleNode === "US-Residential"')
    expect(target).to_have_attribute("aria-pressed", "true")
    expect(auto_button).to_have_attribute("aria-pressed", "true")
    page.set_viewport_size({"width": 880, "height": 600})
    page.evaluate("window.failSwitch = true")
    previous.press("Enter")
    notice = page.get_by_role("region", name="系统通知")
    expect(notice).to_contain_text("节点切换被拒绝，请刷新策略组后重新选择。")
    expect(target).to_have_attribute("aria-pressed", "true")
    expect(page.get_by_text("Resource not found")).to_have_count(0)
    page.evaluate("window.planLost = true")
    page.get_by_title("刷新全部策略组状态").click()
    expect(notice).to_contain_text("出口保护状态未确认，请重新启动 TUN 后再切换节点。")
    expect(target).to_have_count(0)
    page.evaluate("window.planLost = false")
    page.get_by_title("刷新全部策略组状态").click()
    expect(target).to_have_attribute("aria-pressed", "true")


def check_proxy_info_mode(page):
    def open_options():
        page.goto("https://app.test/")
        expect(page.get_by_text("NodalRoute 待机中", exact=True)).to_be_visible()
        page.evaluate('window.chainNodes = [{type:"trojan", tag:"Sample"}]')
        page.keyboard.press("Meta+2")
        expect(page.get_by_text("Sample", exact=True)).to_be_visible()
        page.get_by_role("button", name="显示与排序选项").click()

    compact = page.get_by_role("menuitemradio", name="简洁信息")
    detailed = page.get_by_role("menuitemradio", name="详细信息")
    protocol = page.get_by_text("Trojan", exact=True)
    open_options()
    expect(compact).to_be_checked()
    expect(protocol).to_have_count(0)
    detailed.click()
    expect(protocol).to_be_visible()
    open_options()
    expect(detailed).to_be_checked()
    expect(protocol).to_be_visible()
    compact.click()
    expect(protocol).to_have_count(0)


def check_sidebar_labels(sidebar):
    overflow = sidebar.locator("nav button").evaluate_all("""buttons => buttons
        .filter(el => el.scrollWidth > el.clientWidth || el.scrollHeight > el.clientHeight)
        .map(el => el.innerText)""")
    assert not overflow, overflow


def check_workspace_layout(page):
    page.set_viewport_size({"width": 1500, "height": 820})
    page.goto("https://app.test/")
    divider = page.get_by_role("separator", name="调整侧栏宽度")
    sidebar = page.locator("aside.hig-sidebar")
    expect(sidebar).to_have_css("width", "176px")
    check_sidebar_labels(sidebar)
    for current, available in [("1.0.10", "1.0.11"), ("1.10.10", "1.10.11")]:
        page.evaluate("([current, version]) => setUpdate({current, version, phase:'available'})", [current, available])
        version = sidebar.get_by_role("button", name=f"当前版本 · {current} · 可更新至 {available}")
        expect(version.locator('[aria-hidden="true"]')).to_be_visible()
        for label in (f"v{current}", f"更新 {available}"):
            text = sidebar.get_by_text(label, exact=True)
            expect(text).to_be_visible()
            assert text.evaluate("el => el.scrollWidth <= el.clientWidth"), label
    page.mouse.move(sidebar.bounding_box()["width"], 240)
    page.mouse.down()
    page.mouse.move(280, 240, steps=4)
    page.mouse.up()
    expect(sidebar).to_have_css("width", "280px")
    page.reload()
    expect(sidebar).to_have_css("width", "280px")
    for width, height, expected in [(880, 600, 216), (1500, 820, 280)]:
        page.set_viewport_size({"width": width, "height": height})
        expect(sidebar).to_have_css("width", f"{expected}px")
        if width == 880:
            # Clicking a temporarily clamped divider must preserve the wider preference.
            divider.click()
            page.reload()
            expect(sidebar).to_have_css("width", "216px")
        for key in "12345679":
            page.keyboard.press("Meta+" + key)
            expect(sidebar.locator('nav button[aria-current="page"]')).to_have_attribute("aria-keyshortcuts", "Meta+" + key)
            content = page.locator("main > div:visible > :first-child:visible").first
            expect(content).to_be_visible()
            box = content.bounding_box()
            assert box["x"] == expected + 24 and box["width"] == width - expected - 48, (key, box)
            assert content.evaluate("el => el.parentElement.scrollWidth <= el.parentElement.clientWidth"), key
    page.keyboard.press("Meta+,")
    panel = page.locator(".preferences fieldset")
    expect(panel).to_be_visible()
    expect(sidebar).to_have_css("width", "280px")
    assert panel.bounding_box()["width"] == 1500 - 280 - 48
    divider.press("ArrowLeft")
    expect(sidebar).to_have_css("width", "272px")
    divider.press("Home")
    expect(sidebar).to_have_css("width", "176px")
    divider.press("End")
    expect(sidebar).to_have_css("width", "320px")
    divider.dblclick()
    expect(sidebar).to_have_css("width", "176px")
    page.set_viewport_size({"width": 880, "height": 600})
    expect(sidebar.get_by_role("button", name="通用设置", exact=True)).to_be_visible()
    sidebar.get_by_role("button", name="虚拟网卡 TUN", exact=True).click()
    check_sidebar_labels(sidebar)
    sidebar.get_by_role("button", name="通用设置", exact=True).click()
    expect(page.get_by_role("heading", name="通用设置", exact=True)).to_be_visible()
    check_sidebar_labels(sidebar)


def check_subscriptions(page, capture):
    page.goto("https://app.test/?subscriptions")
    for english in (False, True):
        page.set_viewport_size({"width": 1280, "height": 840} if english else {"width": 880, "height": 600})
        page.emulate_media(color_scheme="dark" if english else "light")
        page.evaluate("lang => localStorage.setItem('nodalroute.language',lang)", "en" if english else "zh")
        page.reload()
        expect(page.get_by_role("button", name=re.compile("Claude")).first).to_be_visible()
        page.keyboard.press("Meta+3")
        cards = page.get_by_role("article")
        remote = cards.nth(1)
        copy_label = "Copy Subscription URL" if english else "复制订阅链接"
        copy = page.get_by_role("menuitem", name=copy_label)
        cards.nth(2).click(button="right")
        expect(page.get_by_role("menu")).to_be_visible()
        expect(copy).to_have_count(0)
        page.keyboard.press("Escape")
        more = remote.get_by_role("button", name=re.compile("More actions" if english else "更多操作"))
        more.focus()
        page.keyboard.press("Enter")
        page.keyboard.press("ArrowDown")
        expect(copy).to_be_focused()
        capture("subscription-actions-en" if english else "subscription-actions")
        page.keyboard.press("Enter")
        expect(page.get_by_text("Subscription URL copied. Keep it private." if english else "订阅链接已复制，请勿分享给他人。")).to_be_visible()
        assert page.evaluate("window.copyRequest") == {"profileId":"p1"}
        more.click()
        page.get_by_role("menuitem", name="Edit Source" if english else "编辑源码", exact=True).click()
        sheet = page.get_by_role("dialog")
        draft = sheet.locator("textarea")
        expect(draft).to_have_value("source A")
        draft.fill("local draft")
        sheet.get_by_role("button", name="Validate and Save" if english else "校验并保存").click()
        expect(sheet.get_by_role("alert")).to_contain_text("Your draft is unsaved" if english else "草稿尚未保存")
        expect(draft).to_have_value("local draft")
        assert page.evaluate("window.attemptedEdit") == {
            "profileId":"p1", "rawContent":"local draft", "expectedVersion":"fixture-version"
        }
        sheet.get_by_role("button", name="Cancel" if english else "取消", exact=True).click()
        remote.get_by_role("button", name=re.compile("Refresh every" if english else "订阅每")).click()
        editor = page.get_by_role("dialog")
        interval = editor.get_by_role("combobox", name="Automatic refresh" if english else "定时自动刷新")
        expect(interval).to_have_value("3600")
        page.evaluate("window.failCopy = true")
        editor.get_by_role("button", name=copy_label).click()
        expect(editor.get_by_role("status")).to_contain_text("Unable to write to the clipboard" if english else "无法写入剪贴板")
        expect(editor.get_by_role("status")).to_be_in_viewport()
        capture("subscription-error-en" if english else "subscription-error")
        replacement = editor.locator('input[type="password"]')
        replacement.fill("sub://example")
        expect(editor.get_by_role("button", name=copy_label)).to_have_count(0)
        expect(interval).to_have_value("")
        replacement.fill("")
        expect(interval).to_have_value("3600")
        interval.select_option("custom")
        minutes = editor.get_by_role("spinbutton")
        save = editor.get_by_role("button", name="Save Changes" if english else "保存更改")
        for value in ("", "4", "5.5"):
            minutes.fill(value)
            expect(save).to_be_disabled()
            expect(editor.get_by_role("alert")).to_be_visible()
        minutes.fill("17")
        expect(save).to_be_enabled()
        capture("subscription-custom-en" if english else "subscription-custom")
        save.click()
        expect(editor).to_have_count(0)
        remote.get_by_role("button", name=re.compile("17")).click()
        expect(interval).to_have_value("custom")
        expect(minutes).to_have_value("17")
        interval.select_option("")
        save.click()
        expect(remote.get_by_role("button", name="Manual refresh only" if english else "订阅仅手动刷新")).to_be_visible()
        assert page.evaluate("!calls.includes('start_profile') && !calls.includes('refresh_subscription')")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.evaluate("localStorage.removeItem('nodalroute.language')")
    page.set_viewport_size({"width": 880, "height": 600})
    page.emulate_media(color_scheme="light")


def check_rule_updates(page, capture):
    page.goto("https://app.test/?rule-updates")
    for english in (False, True):
        page.set_viewport_size({"width": 1280, "height": 840} if english else {"width": 880, "height": 600})
        page.emulate_media(color_scheme="dark" if english else "light")
        page.evaluate("lang => localStorage.setItem('nodalroute.language',lang)", "en" if english else "zh")
        page.reload()
        expect(page.get_by_role("button", name=re.compile("Claude")).first).to_be_visible()
        page.keyboard.press("Meta+4")
        tab = page.get_by_role("button", name="Rule Sets (2)" if english else "规则集 (2)", exact=True)
        tab.focus()
        page.keyboard.press("Enter")
        expect(page.get_by_text("Using bundled rules" if english else "正在使用内置规则", exact=True)).to_be_visible()
        expect(page.get_by_text("Certificate verification failed" if english else "证书校验失败", exact=False)).to_be_visible()
        expect(page.get_by_text("Retry at" if english else "下次重试", exact=False)).to_be_visible()
        expect(page.get_by_text("Using cache" if english else "正在使用缓存", exact=False)).to_be_visible()
        expect(page.get_by_text("private-path", exact=False)).to_have_count(0)
        page.get_by_text("Certificate verification failed" if english else "证书校验失败", exact=False).scroll_into_view_if_needed()
        capture("rule-updates-en" if english else "rule-updates")
        page.keyboard.press("Meta+5")
        page.get_by_role("tab", name="IP & Blocklists" if english else "IP 情报与黑名单").click()
        input_box = page.get_by_label("Look up IP, domain or ASN" if english else "查询 IP、域名或 ASN", exact=True)
        input_box.fill("AS13335")
        expect(page.get_by_text("DB-IP Lite",exact=False)).to_be_visible()
        assert page.evaluate("!calls.includes('probe_ip_intel') && !calls.includes('probe_rdap')")
        capture("offline-ip-en" if english else "offline-ip")
        input_box.fill("127.0.0.1")
        expect(page.get_by_text("DB-IP Lite",exact=False)).to_have_count(0)
        expect(page.get_by_text("Address or ASN not found" if english else "本地库未收录",exact=False)).to_be_visible()
    page.evaluate("localStorage.removeItem('nodalroute.language')")
    page.set_viewport_size({"width": 880, "height": 600})
    page.emulate_media(color_scheme="light")


def smoke(page):
    def capture(name):
        if len(sys.argv) > 1:
            # Let WebKit composite the new theme, dimensions and selection first.
            page.evaluate("new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))")
            page.screenshot(path=Path(sys.argv[1]) / (name + ".png"))
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")

    def count(cmd):
        return page.evaluate("cmd => calls.filter(s => s === cmd).length", cmd)

    def nav(key):
        page.keyboard.press("Meta+" + key)

    check_rule_updates(page, capture)
    check_subscriptions(page, capture)
    check_self_hosted(page)
    check_app_rule_warning(page)
    check_proxy_switching(page, capture)
    check_proxy_info_mode(page)
    check_workspace_layout(page)
    check_app_updates(page, capture)
    check_service_guard(page, capture)
    check_service_routing(page, capture)
    check_exit_guard(page, capture)
    check_buddies(page, capture)
    check_interface(page, capture)
    check_activity(page, capture)
    page.set_viewport_size({"width": 880, "height": 600})
    page.emulate_media(color_scheme="light", reduced_motion="no-preference")

    download = page.get_by_role("button", name="下载官方内核", exact=True)
    importing = page.get_by_role("button", name="导入配置", exact=True)
    start = page.get_by_role("button", name="启动代理", exact=True)
    page.goto("https://app.test/?pins")
    expect(page.get_by_text("NodalRoute 待机中", exact=True)).to_be_visible()
    nav("3")
    page.get_by_text("线路 1", exact=True).click()
    activation = page.get_by_role("dialog", name="启用此配置")
    expect(activation).to_contain_text("直连带指纹的节点验证证书")
    expect(activation).to_contain_text("验证失败的节点会被隔离")
    activation.get_by_role("button", name="取消").click()
    expect(activation).to_have_count(0)
    nav("4")
    picker = page.get_by_label("选择生效预览配置")
    picker.select_option("p1")
    expect(page.get_by_text("这里显示的是离线模板", exact=False)).to_be_visible()
    expect(page.get_by_role("button", name="复制 JSON", exact=True)).to_have_count(0)
    picker.select_option("p0")
    expect(page.get_by_role("button", name="复制 JSON", exact=True)).to_be_visible()

    page.goto("https://app.test/?setup")
    expect(download).to_be_enabled()
    expect(importing).to_be_enabled()
    expect(start).to_be_disabled()
    check_setup_alignment(download, importing, start)
    capture("setup")
    page.get_by_text("NodalRoute 待机中", exact=True).click(button="right")
    assert page.evaluate("pageMenuBlocked")
    page.set_viewport_size({"width": 1060, "height": 720})
    page.emulate_media(color_scheme="dark", reduced_motion="reduce")
    check_setup_alignment(download, importing, start)
    capture("setup-dark")
    download.click()
    expect(page.get_by_role("button", name="正在下载…")).to_be_disabled()
    expect(importing).to_be_enabled()
    page.evaluate("window.failDownload()")
    expect(download).to_be_enabled()
    download.click()
    page.evaluate("window.finishDownload()")
    expect(download).to_have_count(0)
    expect(importing).to_be_enabled()
    expect(start).to_be_disabled()
    check_setup_alignment(importing, start)
    importing.click()
    page.get_by_role("button", name="示例配置", exact=True).click()
    expect(page.get_by_role("button", name="线路 1的更多操作")).to_be_visible()
    nav("1")
    expect(start).to_be_enabled()
    expect(download).to_have_count(0)
    expect(importing).to_have_count(0)
    assert count("download_latest_kernel") == 2 and count("start_profile") == 0

    page.set_viewport_size({"width": 880, "height": 600})
    page.emulate_media(color_scheme="light", reduced_motion="no-preference")
    page.goto("https://app.test/")
    expect(page.get_by_text("NodalRoute 待机中", exact=True)).to_be_visible()
    expect(page.get_by_text("sing-box 自适配模式", exact=False)).to_have_count(0)
    expect(page.get_by_role("button", name=re.compile("^高级设置"))).to_have_count(0)
    expect(download).to_be_visible()
    expect(importing).to_have_count(0)
    expect(start).to_be_disabled()
    check_setup_alignment(download, start)
    privacy = page.get_by_role("button", name="隐藏公网 IP")
    privacy.click()
    expect(privacy).to_have_attribute("aria-pressed", "true")
    assert page.evaluate("localStorage.getItem('nodalroute_hide_ip')") == "1"
    page.evaluate("localStorage.setItem('nodalroute_hide_ip','0'); dispatchEvent(new StorageEvent('storage'))")
    expect(privacy).to_have_attribute("aria-pressed", "false")
    capture("overview")
    # The local network card extends below the minimum window. Check it is
    # reachable without horizontal drift and still fits at desktop height.
    panel = page.locator("main > div.overflow-y-auto:visible")
    check_scroll(page, panel)
    panel.evaluate("el => el.scrollTop = el.scrollHeight")
    expect(panel.get_by_text("本机隐身", exact=True)).to_be_in_viewport()
    page.set_viewport_size({"width": 1200, "height": 980})
    expect(panel).to_have_js_property("scrollTop", 0)
    check_scroll(page, panel, expect_scroll=False)
    page.set_viewport_size({"width": 880, "height": 600})
    # Automatic kernel selection arrives before the installed-kernel list.
    page.evaluate("publish('snapshot', {...snap, revision:2, active_kernel_id:'background'})")
    expect(download).to_have_count(0)
    expect(start).to_be_enabled()
    nav("3")
    url = page.get_by_label("订阅网址", exact=True)
    url.fill("https://example.org/demo")
    url.dispatch_event("contextmenu", {"cancelable": True, "bubbles": True})
    assert page.evaluate("pageMenuBlocked === false")
    page.get_by_text("线路 1", exact=True).click(button="right")
    expect(page.get_by_role("menuitem", name="删除配置")).to_be_visible()
    page.keyboard.press("Escape")
    url.dispatch_event("keydown", {"key": "Enter", "isComposing": True, "bubbles": True})
    assert count("preview_import") == 0
    capture("profiles")
    url.fill("sub://private-fixture")
    url.press("Enter")
    preview = page.get_by_role("dialog", name="预览导入")
    expect(preview).to_be_visible()
    expect(preview).not_to_contain_text("private-fixture")
    assert count("fetch_fixture") == 0
    preview.get_by_role("button", name="拉取并预览").click()
    expect(preview.get_by_role("button", name="跳过不支持项并保存")).to_be_visible()
    expect(preview).to_contain_text("已保留全部 AnyTLS 节点并强制校验证书")
    assert count("fetch_fixture") == 1
    capture("subscription-preview")
    page.keyboard.press("Escape")
    expect(preview).to_have_count(0)
    assert count("discard_import") == 1 and count("save_import") == 0
    expect(url).to_have_value("sub://private-fixture")
    url.fill("https://example.org/demo")
    more = page.get_by_role("button", name="线路 1的更多操作")
    more.click()
    page.get_by_role("menuitem", name="编辑信息与自动刷新").click()
    editor = page.get_by_role("dialog", name="编辑订阅信息")
    interval = editor.get_by_role("combobox", name="定时自动刷新")
    expect(interval).to_have_value("")
    fields = editor.locator("input, select").evaluate_all("""els => els.map(el => {
      const css = getComputedStyle(el);
      return [el.getBoundingClientRect().height, css.borderRadius, css.paddingLeft, css.backgroundColor, css.color];
    })""")
    assert len(fields) == 3 and all(f == fields[0] for f in fields), fields
    assert fields[0][:3] == [36, "12px", "12px"], fields
    capture("subscription-editor")
    interval.select_option("21600")
    expect(interval).to_have_value("21600")
    editor.get_by_role("button", name="取消").click()
    more.focus()
    page.keyboard.press("Enter")
    page.keyboard.press("End")
    expect(page.get_by_role("menuitem", name="删除配置")).to_be_focused()
    page.keyboard.press("Enter")
    dialog = page.get_by_role("dialog")
    expect(dialog).to_be_visible()
    capture("delete")
    nav("7")
    page.keyboard.press("Escape")
    expect(dialog).to_have_count(0)
    expect(more).to_be_visible()
    assert count("delete_profile") == count("start_profile") == 0
    more.click()
    page.get_by_role("menuitem", name="删除配置").click()
    page.evaluate("window.failDelete = true")
    dialog.get_by_role("button", name="删除配置").click()
    expect(dialog.get_by_role("alert")).to_contain_text("无法写入索引")
    page.evaluate("window.failDelete = false")
    dialog.get_by_role("button", name="删除配置").click()
    expect(more).to_have_count(0)
    assert count("delete_profile") == 2
    page.evaluate("window.delayFirst = true")
    nav("4")
    page.wait_for_function("!!window.finishFirst")
    page.get_by_label("选择生效预览配置").select_option("p2")
    expect(page.get_by_text("rule-p2", exact=True)).to_be_visible()
    page.get_by_role("button", name="规则集 (2)", exact=True).click()
    expect(page.get_by_text("默认每 24 小时检查", exact=False)).to_be_visible()
    expect(page.get_by_text("每 6 小时检查", exact=False)).to_be_visible()
    expect(page.get_by_text("example.org", exact=True)).to_be_visible()
    expect(page.get_by_text("private-path", exact=False)).to_have_count(0)
    page.get_by_text("管理一个 HTTPS 来源",exact=False).click()
    trust = page.get_by_role("button", name="信任来源并验证")
    expect(trust).to_be_disabled()
    page.get_by_label("应命中的域名或 IP",exact=True).fill("control.invalid")
    expect(trust).to_be_disabled()
    page.get_by_label("应命中的域名或 IP",exact=True).fill("CONTROL.INVALID")
    expect(trust).to_be_disabled()
    expect(page.get_by_text("两个样例不能相同。")).to_be_visible()
    page.get_by_label("应命中的域名或 IP",exact=True).fill("hit.invalid")
    expect(trust).to_be_enabled()
    assert count("stage_managed_rule") == 0
    capture("rules-sources")
    page.get_by_role("button", name=re.compile("^规则清单")).click()
    page.evaluate("window.finishFirst(); window.delayFirst=false")
    page.get_by_role("button", name="开发依赖", exact=True).click()
    expect(page.get_by_role("button", name="保存规则", exact=True)).to_be_disabled()
    expect(page.get_by_text("当前预览中没有对应的出口策略组",exact=False)).to_be_visible()
    page.get_by_title("编辑规则", exact=True).first.click()
    expect(page.locator("textarea:visible").first).to_have_value(re.compile("port: 443"))
    expect(page.get_by_text("rule-p2", exact=True)).to_be_visible()
    page.get_by_role("switch", name="启用 远程 JS").click()
    expect(dialog).to_contain_text("节点凭据")
    page.keyboard.press("Escape")
    assert count("save_override") == 0
    nav("7")
    page.get_by_role("button", name="配置规则").click()
    expect(page.get_by_text("rule-p0", exact=True)).to_have_count(1)
    expect(page.get_by_role("button", name="重新编译刷新")).to_have_count(1)
    expect(page.locator('[title="原始配置"]:visible')).to_be_visible()
    capture("rules")
    page.evaluate("window.largeList=true")
    page.get_by_role("button", name="重新编译刷新").click()
    expect(page.locator('[title="原始配置"]:visible')).to_have_count(100)
    page.get_by_role("button", name="下一页").click()
    expect(page.get_by_text("item-100", exact=True)).to_be_visible()
    expect(page.get_by_text("item-200", exact=True)).to_have_count(0)
    page.evaluate("window.largeList=false")
    nav("k")
    search = page.get_by_label("搜索命令")
    search.fill("订阅")
    expect(dialog.get_by_text("前往 订阅服务", exact=True)).to_be_visible()
    search.dispatch_event("keydown", {"key": "Enter", "isComposing": True, "bubbles": True})
    expect(dialog).to_be_visible()
    page.keyboard.press("Enter")
    expect(url).to_have_value("https://example.org/demo")
    page.get_by_role("button", name="还原系统网络").click()
    expect(dialog).to_be_visible()
    assert count("panic_reset") == 0
    dialog.get_by_role("button", name="还原网络").click()
    expect(dialog).to_contain_text("模拟恢复失败")
    page.keyboard.press("Escape")
    nav("1")
    page.evaluate("""publish("snapshot",{...snap,revision:3,
        isolated_nodes:["Hysteria2 #35 · 证书指纹与订阅不符，请更新订阅或联系服务商。"],
        kernel:{status:"running",pid:6,
        started_at:"t",kernel_version:"1.13",mixed_port:7891},kernel_ready:true});
        publish("snapshot",{...snap,revision:2})""")
    expect(page.locator(".overview-signal h1")).to_have_attribute("title", "内核就绪 · 未接管")
    page.emulate_media(color_scheme="dark", reduced_motion="reduce")
    page.evaluate("""Promise.all(document.getAnimations()
      .filter(a=>a.effect?.getTiming().iterations !== Infinity).map(a=>a.finished.catch(()=>{})))""")
    isolated = page.get_by_text("内核已隔离 1 个节点", exact=True)
    isolated.click()
    expect(page.get_by_text("Hysteria2 #35 · 证书指纹与订阅不符", exact=False)).to_be_visible()
    isolated.click()
    capture("running-dark")
    page.get_by_role("button", name="关闭通知", exact=True).evaluate_all("buttons => buttons.forEach(el => el.click())")
    check_daily_signal(page, capture)
    page.evaluate("""() => {
      publish("snapshot", window.snap = {...snap,revision:4,kernel:{status:"running",pid:6,
        started_at:"t",kernel_version:"1.14.9",mixed_port:7891},kernel_ready:true,
        routing_mode:"global",traffic_routed:true,system_proxy:{status:"active",services:["Wi-Fi"]}});
      publish("telemetry",{kind:"traffic",up:11542,down:51200});
      publish("eval-state", {...linkSample(777,214),running:false,interval_mins:5,report:window.lastReport={
        generated_at:new Date().toISOString(), network_score:85, claude_score:52, via_proxy:true,
        gpt_score:66, gemini_score:73, antigravity_score:76, avg_latency_ms:777, jitter_ms:214,
        cloudflare_colo:"SIN", proxycheck_risk:33,
        exit_geo:{ip:"203.0.113.99",country_code:"SG",org:"Example Network Holdings, LLC"},
        services:["claude","openai","gemini","antigravity"].map((id,i)=>({
          id, region_supported:i===1?null:true, cf_challenged:i===0, exit_country_code:"SG",
          ip_type:"机房 / Hosting", endpoints:[{host:["api.anthropic.com","api.openai.com",
            "generativelanguage.googleapis.com","antigravity.google"][i], reachable:i!==2,
            status_code:[403,401,null,429][i], latency_ms:777}]
        }))}});
    }""")
    expect(page.get_by_text("需要验证", exact=True)).to_be_visible()
    expect(isolated).to_have_count(0)
    expect(page.get_by_text("有响应", exact=True)).to_be_visible()
    expect(page.get_by_text("无响应", exact=True)).to_be_visible()
    expect(page.get_by_text("请求受限", exact=True)).to_be_visible()
    signal = page.locator(".overview-signal")
    expect(signal).to_have_attribute("data-grade", "3")
    expect(signal).to_contain_text("全局代理 · 响应 777 ms")
    expect(signal.locator(".signal-label")).to_have_attribute("title", re.compile("响应波动 214 ms"))
    expect(page.get_by_text("边缘响应波动较大", exact=False)).to_have_count(0)
    capture("daily")
    before = {cmd: count(cmd) for cmd in ("probe_ai_readiness", "update_settings", "restart_kernel", "set_scoring_profile_mode")}
    nav(",")
    page.get_by_text("专业模式", exact=True).click()
    page.get_by_role("button", name="返回应用", exact=True).click()
    expect(signal).to_have_attribute("data-grade", "2")
    expect(signal).to_contain_text("响应 777 ms")
    assert page.evaluate("localStorage.getItem('nodalroute.experience')") == "professional"
    assert before == {cmd: count(cmd) for cmd in before}
    expect(page.get_by_text("本次 3/4 个 AI 端点", exact=False)).to_be_visible()
    expect(page.get_by_role("button", name="全局代理", pressed=True)).to_be_visible()
    expect(page.locator("#proxy-status")).to_contain_text("全局代理仅覆盖使用系统代理或代理端口的连接")
    expect(page.get_by_text("边缘响应波动较大", exact=False)).to_be_visible()
    page.get_by_role("button", name="关闭通知", exact=True).evaluate_all("buttons => buttons.forEach(el => el.click())")
    page.mouse.move(0, 0)
    check_eval_transition(page)
    for w, h in [(1080,890), (1080,920), (1080,1050), (1060,720), (1024,680), (880,600)]:
        page.set_viewport_size({"width":w,"height":h})
        capture(f"overview-{w}-{h}" if h == 890 else f"overview-{w}")
        bounds = page.locator(".overview-scroll").evaluate("""el => [
          el.scrollWidth-el.clientWidth, el.scrollHeight-el.clientHeight]""")
        # Only the final local network section may extend below a short viewport.
        # Keep assessment and protection controls in view at every supported size.
        local = page.locator('section[aria-labelledby="sec-local-net"]')
        expect(local).to_be_visible()
        assert bounds[0] == 0 and bounds[1] <= local.bounding_box()["height"], (w, h, bounds)
        if h == 1050:
            assert bounds[1] == 0, (w, h, bounds)
        summary = page.locator(".path-summary")
        top = summary.bounding_box()["y"]
        for expanded in ("true", "false"):
            summary.click()
            expect(summary).to_have_attribute("aria-expanded", expanded)
            after = summary.bounding_box()["y"]
            assert abs(after - top) < 1, (w, h, expanded, top, after)
    check_overview_signal(page, capture)
    # An older IPC reply, a restart, then a delayed event from the retired process.
    page.evaluate("""() => {
      const send = (instance_id, revision, running) => {
        const s = {instance_id, revision, running, interval_mins:5, report:window.lastReport};
        publish("eval-state", s);
        return s;
      };
      send("A", 10, true);
      window.latestEval = send("B", 0, false);
      send("A", 11, true);
      send("B", 0, true);
    }""")
    panel = page.locator('section[aria-labelledby="sec-ai-eval"]')
    refresh = panel.get_by_role("button", name="刷新", exact=True)
    expect(refresh).to_be_enabled()
    refresh.click()
    expect(page.get_by_role("region", name="系统通知").get_by_text("模拟请求中断", exact=False)).to_be_visible()
    expect(refresh).to_be_enabled()
    expect(panel.get_by_text("85", exact=True)).to_be_visible()
    page.set_viewport_size({"width":880,"height":600})
    page.goto("https://app.test/")
    expect(start).to_be_visible()
    page.evaluate("""snap={...snap, revision:2, active_kernel_id:"installed", system_proxy:proxyConflict};
        publish("snapshot",snap)""")
    options = page.get_by_role("button", name="代理选项…", exact=True)
    expect(options).to_be_enabled()
    expect(page.locator("#proxy-status")).to_contain_text("Wi-Fi 已切换到其他代理")
    expect(page.get_by_text(re.compile("private.example|http_proxy|bypass_domains|写入="))).to_have_count(0)
    expect(page.get_by_role("button", name="强制还原网络")).to_have_count(0)
    expect(dialog).to_have_count(0)
    capture("proxy-compact")
    page.set_viewport_size({"width": 1060, "height": 720})
    capture("proxy-dark")
    options.focus()
    page.keyboard.press("Enter")
    keep = dialog.get_by_role("radio", name=re.compile("保留当前设置"))
    takeover = dialog.get_by_role("radio", name=re.compile("改用 NodalRoute"))
    expect(keep).to_be_checked()
    expect(takeover).to_be_disabled()
    expect(dialog).not_to_contain_text("private.example")
    capture("proxy-options")
    page.keyboard.press("Escape")
    expect(options).to_be_focused()
    assert count("enable_system_proxy") == count("abandon_system_proxy_conflict") == count("panic_reset") == 0
    page.emulate_media(color_scheme="light", reduced_motion="reduce")
    page.evaluate("""snap={...snap,revision:3,system_proxy:{status:"conflict",conflicts:[proxyConflict.conflicts[1]]}};
        publish("snapshot",snap)""")
    expect(page.locator("#proxy-status")).not_to_contain_text("其他代理")
    capture("proxy-light")
    page.evaluate('publish("navigate","proxy-options"); window.failKeep=true')
    dialog.get_by_role("button", name="保留设置").click()
    expect(dialog.get_by_role("alert")).to_contain_text("请重试")
    expect(dialog).not_to_contain_text("private.example")
    page.evaluate("window.failKeep=false")
    dialog.get_by_role("button", name="保留设置").click()
    expect(dialog).to_have_count(0)
    expect(options).to_have_count(0)
    assert count("abandon_system_proxy_conflict") == 2 and count("enable_system_proxy") == 0
    page.evaluate("""snap={...snap,revision:5,system_proxy:proxyConflict,kernel_ready:true,
        kernel:{status:"running",pid:6,started_at:"t",kernel_version:"1.14",mixed_port:7891}};
        publish("snapshot",snap)""")
    page.get_by_role("button", name="接管系统代理", exact=True).click()
    takeover.check()
    expect(dialog).to_contain_text("连接可能会中断")
    assert count("enable_system_proxy") == 0
    dialog.get_by_role("button", name="切换代理").click()
    expect(dialog).to_have_count(0)
    expect(page.get_by_role("switch", name="接管 macOS 系统代理")).to_be_checked()
    assert count("enable_system_proxy") == 1 and count("panic_reset") == 0
    page.evaluate("""() => {
      const ip = '203.0.113.99';
      const report = {services:[], network_reasons:[], env_consistency:{notes:[]},
        generated_at:new Date().toISOString(), network_score:66, claude_score:66,
        gpt_score:81, gemini_score:84, antigravity_score:84};
      window.historyFixture = {guard_events:[], node_stats:[{node_name:ip,exit_ip:null,
        sample_count:55,avg_ai_score:78,avg_network_score:66,waf_trigger_rate:0}],
        points:Array.from({length:55},(_,i)=>({...report,exit_ip:ip,active_ai_node:null,
          timestamp:new Date(Date.now()-(i===0 ? 120 : 54-i)*60000).toISOString()}))};
      publish("eval-state", {running:false,interval_mins:0,report});
    }""")
    page.evaluate("""window.chainNodes = [
      {type:"selector",tag:"Asia",outbounds:["Auto"]},{type:"urltest",tag:"Auto",outbounds:["SG-02"]},
      {type:"socks",tag:"SG-02"},{type:"vless",tag:"US-01"},{type:"selector",tag:"AI",outbounds:["US-01"]}]""")
    nav("5")
    chart = page.get_by_role("img", name="24 小时网络与核心 AI 评分趋势图")
    dots = chart.locator("circle")
    expect(dots).to_have_count(55)
    expect(dots.first.locator("title")).to_contain_text("AI 均值 78")
    xs = dots.evaluate_all("dots => dots.map(dot => +dot.getAttribute('cx'))")
    assert xs[1] - xs[0] > (xs[-1] - xs[0]) / 2
    expect(page.get_by_text("203.0.113.99", exact=True)).to_be_visible()
    privacy.click()
    expect(page.get_by_text("203.0.*.*", exact=True)).to_be_visible()
    expect(page.get_by_text("203.0.113.99", exact=True)).to_have_count(0)
    chart.evaluate("el => el.scrollIntoView({block:'center'})")
    capture("trend")
    probe_relay = page.get_by_role("combobox", name="中转节点")
    probe_exit = page.get_by_role("combobox", name="落地节点")
    probe_relay.select_option("Asia")
    probe_exit.select_option("US-01")
    page.get_by_role("combobox", name="目标策略组").select_option("AI")
    expect(page.get_by_role("button", name="应用链式代理")).to_be_enabled()
    # WebKit occludes a covered native window. Returning must not lose edits
    # or trigger a chain write. Wait for separate renders of both transitions.
    for hidden in (True, False):
        page.evaluate("""hidden => {
          if (hidden) Object.defineProperty(document,"hidden",{value:true,configurable:true});
          else delete document.hidden;
          document.dispatchEvent(new Event("visibilitychange"));
          return new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
        }""", hidden)
    expect(probe_relay).to_have_value("Asia")
    expect(probe_exit).to_have_value("US-01")
    expect(page.get_by_role("combobox", name="目标策略组")).to_have_value("AI")
    probe_relay.evaluate("el => el.scrollIntoView({block:'center'})")
    expect(page.locator("body")).not_to_contain_text("undefined ms")
    expect(page.locator("body")).not_to_contain_text("Risk undefined")
    capture("chain-probe")
    assert not count("change_chain")
    privacy.click()
    page.emulate_media(color_scheme="dark", reduced_motion="reduce")
    page.set_viewport_size({"width": 1060, "height": 720})
    page.goto("https://app.test/")
    expect(start).to_be_visible()
    nav("3")
    url.fill("https://example.org/unsaved")
    page.get_by_role("button", name=re.compile("^偏好设置")).click()
    sidebar = page.get_by_role("navigation", name="偏好设置")
    settings = page.get_by_role("main", name="偏好设置内容")
    search = page.get_by_role("searchbox", name="搜索设置")
    back = page.get_by_role("button", name="返回应用")
    panel = settings.locator("> div.overflow-y-auto")
    login = settings.get_by_role("switch", name="登录时打开 NodalRoute")
    expect(login).to_be_enabled()
    for value in [True, False]:
        page.evaluate("v => {window.login=v; publish('launch-at-login',v)}", value)
        expect(login).to_have_attribute("aria-checked", str(value).lower())
        expect(settings.get_by_role("button", name="保存设置")).to_have_count(0)
    expect(dialog).to_have_count(0)
    expect(url).to_be_hidden()
    assert count("tun_status") == 0
    capture("settings-dark")
    page.set_viewport_size({"width": 880, "height": 600})
    page.emulate_media(color_scheme="light", reduced_motion="reduce")
    expect(settings.get_by_role("heading", level=1)).to_have_css("color", "rgb(29, 29, 31)")
    expect(settings.get_by_text("登录时打开 NodalRoute", exact=True)).to_have_css("color", "rgb(29, 29, 31)")
    capture("settings-light")
    expect(sidebar.get_by_role("button")).to_have_count(12)
    assert sidebar.evaluate("el => el.scrollHeight === el.clientHeight")
    for name in sidebar.get_by_role("button").all_text_contents():
        sidebar.get_by_role("button", name=name, exact=True).click()
        expect(settings.get_by_role("heading", level=1)).to_have_text(name)
        expect(settings.get_by_role("heading", level=2).first).to_be_visible()
        assert panel.evaluate("el => el.scrollWidth === el.clientWidth && !el.scrollTop"), name
        if name == "DNS 设置":
            capture("settings-dns")
            internal = settings.get_by_role("switch", name="内网域名分流")
            expect(internal).to_have_attribute("aria-checked", "false")
            internal.click()
            settings.get_by_role("button", name="保存设置").click()
            expect(settings.get_by_text("请填写内网 DNS 地址", exact=False)).to_be_visible()
            settings.get_by_label("内网 DNS 地址").fill("10.0.0.53")
            settings.get_by_label("域名后缀").fill("corp.example")
            capture("settings-internal")
            scene = settings.get_by_label("场景名称", exact=True)
            address = settings.get_by_label("内网 DNS 地址", exact=True)
            suffixes = settings.get_by_label("域名后缀", exact=True)
            scene.fill("办公")
            settings.get_by_role("button", name="添加解析器").click()
            settings.get_by_label("内网 DNS 地址 2", exact=True).fill("[fd00::53]:5353")
            settings.get_by_label("域名后缀 2", exact=True).fill("git.corp.example")
            settings.get_by_role("button", name="保留当前配置并新建场景").click()
            expect(address).to_have_value("")
            expect(suffixes).to_have_value("")
            scene.fill("办公")
            address.fill("192.168.0.53")
            suffixes.fill("corp.example, home.arpa")
            switch_scene = settings.get_by_role("button", name="切换场景")
            expect(switch_scene).to_be_disabled()
            expect(scene).to_have_attribute("aria-invalid", "true")
            scene.fill("家庭")
            switch_scene.click()
            expect(scene).to_have_value("办公")
            expect(address).to_have_value("10.0.0.53")
            expect(settings.get_by_label("域名后缀 2", exact=True)).to_have_value("git.corp.example")
            expect(settings.get_by_text("corp.example, home.arpa → 192.168.0.53")).to_be_visible()
            settings.get_by_role("button", name="删除 家庭").click()
            expect(dialog).to_contain_text("可能使用默认 DNS")
            page.keyboard.press("Escape")
            expect(settings.get_by_role("group", name="家庭", exact=True)).to_be_visible()
            capture("settings-dns-scenes")
            settings.get_by_role("button", name="删除 内网 DNS 地址 2").click()
            expect(settings.get_by_label("域名后缀 2", exact=True)).to_have_count(0)
            switch_scene.click()
            expect(address).to_have_value("192.168.0.53")
            settings.get_by_label("DNS 解析模式").select_option("fake_ip")
            check_scroll(page, panel)
            settings.get_by_role("button", name="撤销更改").click()
            expect(settings.get_by_label("DNS 解析模式")).to_have_value("real_ip")
            expect(internal).to_have_attribute("aria-checked", "false")
    nav("f")
    expect(search).to_be_focused()
    search.fill("找不到这个设置")
    expect(settings.get_by_text("没有找到匹配的设置")).to_be_visible()
    page.keyboard.press("Escape")
    expect(search).to_have_value("")
    search.fill("混合端口")
    expect(sidebar.get_by_role("button")).to_have_count(1)
    page.keyboard.press("Enter")
    port = settings.get_by_role("spinbutton", name="混合端口")
    port.fill("65536")
    sidebar.get_by_role("button", name="虚拟网卡 TUN").click()
    settings.get_by_label("TUN 协议栈").select_option("system")
    nav("s")
    expect(settings.get_by_role("alert")).to_contain_text("混合端口")
    expect(port).to_have_value("65536")
    port.fill("7893")
    capture("settings-connection")
    search.fill("圆环")
    sidebar.get_by_role("button", name="网络评估").click()
    monitor = settings.get_by_role("switch", name="连接健康监测")
    expect(monitor).to_be_checked()
    monitor.click()
    expect(monitor).not_to_be_checked()
    expect(settings.get_by_label("自动评估周期")).to_have_value("5")
    search.fill("webdav")
    settings.get_by_label("WebDAV 密码").fill("test-draft")
    sidebar.get_by_role("button", name="同步与备份").click()
    sidebar.get_by_role("button", name="通用设置").click()
    login.click()
    back.click()
    expect(dialog).to_be_visible()
    page.keyboard.press("Escape")
    expect(dialog).to_have_count(0)
    page.evaluate("window.failSave=true; window.settings.auto_eval_interval_mins=15")
    nav("s")
    expect(settings.get_by_role("alert")).to_contain_text("模拟保存失败")
    assert count("set_webdav_password") == count("set_launch_at_login") == 0
    page.evaluate("window.failSave=false")
    back.click()
    dialog.get_by_role("button", name="保存并返回").click()
    expect(url).to_have_value("https://example.org/unsaved")
    expect(url).to_be_visible()
    assert page.evaluate("""settings.mixed_port === 7893 && settings.tun.stack === 'system'
        && settings.tun_stack === 'system' && settings.auto_eval_interval_mins === 15 && settings.link_monitor_enabled === false
        && !JSON.stringify(settings).includes('test-draft') && window.login""")
    assert count("set_webdav_password") == count("set_launch_at_login") == 1
    page.get_by_role("button", name="关闭通知").first.click()
    page.evaluate("window.failLoad=true")
    url.focus()
    nav(",")
    expect(settings.get_by_role("alert")).to_contain_text("模拟读取失败")
    page.evaluate("window.failLoad=false")
    settings.get_by_role("button", name="重试").click()
    expect(login).to_have_attribute("aria-checked", "true")
    login.click()
    page.keyboard.press("Escape")
    dialog.get_by_role("button", name="放弃更改").click()
    expect(url).to_be_focused()
    page.wait_for_function("!window.loginListening()")
    assert count("set_launch_at_login") == 1
    nav("2")
    page.get_by_role("button", name="手动指定").click()
    expect(settings.get_by_label("内核路径")).to_be_visible()
    settings.get_by_label("内核路径").fill("/tmp/example/sing-box")
    sidebar.get_by_role("button", name="通用设置").click()
    sidebar.get_by_role("button", name="内核管理").click()
    expect(settings.get_by_label("内核路径")).to_have_value("/tmp/example/sing-box")
    back.click()
    page.evaluate('publish("navigate","kernel-settings")')
    expect(settings.get_by_role("heading", level=1)).to_have_text("内核管理")
    expect(settings.get_by_role("button", name="注册本地内核")).to_have_attribute("aria-expanded", "false")
    settings.get_by_role("button", name="检查更新").click()
    expect(settings.get_by_role("alert")).to_have_text("GitHub 暂时限制了更新请求。请在本地时间 09:10:11 后重试。")
    capture("settings-kernel")
    back.click()
    page.wait_for_function("!window.loginListening()")
    names = ["全局概览", "代理节点", "订阅服务", "分流覆写", "网络检测", "本地网络", "网络活动", "流量统计", "出口保护", "链式代理"]
    for i, name in enumerate(names, 1):
        key = str(i % 10)
        nav(key)
        current = page.locator('aside nav button[aria-current="page"]')
        expect(current).to_contain_text(name)
        expect(current).to_have_attribute("aria-keyshortcuts", f"Meta+{key}")
        expect(page.locator("header[data-tauri-drag-region]").get_by_text(name, exact=True)).to_be_visible()
    # Verify Chain Proxy in main menu
    page.evaluate("""window.chainNodes = [
      {type:"direct",tag:"DIRECT"},{type:"block",tag:"Block"},{type:"dns",tag:"DNS"},
      {type:"selector",tag:"Asia",outbounds:["Auto"]},{type:"urltest",tag:"Auto",outbounds:["SG-02"]},
      {type:"selector",tag:"AI",outbounds:["US-01"]},
      {type:"socks",tag:"SG-02"},{type:"vless",tag:"US-01"}]""")
    chain_main = page.locator("main")
    chain_main.get_by_role("button", name="刷新", exact=True).click()
    relay = chain_main.get_by_role("combobox", name="中转节点")
    exit_node = chain_main.get_by_role("combobox", name="落地节点")
    target = chain_main.get_by_role("combobox", name="目标策略组")
    relay.select_option("SG-02")
    expect(exit_node.locator('option[value="SG-02"]')).to_have_js_property("disabled", True)
    exit_node.select_option("US-01")
    target.select_option("AI")
    capture("chain-selected")
    chain_main.get_by_role("button", name="应用链式代理").click()
    expect(dialog).to_contain_text("独立链式节点")
    dialog.get_by_role("button", name="应用链式代理").click()
    expect(chain_main.get_by_text("链式代理已应用并切换到目标策略组", exact=False)).to_be_visible()
    assert page.evaluate("chainRules[0].transit_tag === 'SG-02' && chainRules[0].landing_tag === 'US-01'")
    page.evaluate("""Object.assign(window.chainRules[0], {isolated:true, enabled:true, active_in_config:true,
        active_in_group:true, fallback:{tag:"直连", proxy_only:false}})""")
    chain_main.get_by_role("button", name="刷新", exact=True).click()
    chain_main.get_by_role("button", name="停用", exact=True).click()
    sheet = page.get_by_role("dialog")
    expect(sheet).to_contain_text("策略组「AI」将改用「直连」。该出口可能直连，网站会看到本机 IP。")
    capture("chain-disable-direct")
    page.keyboard.press("Escape")
    expect(sheet).to_have_count(0)
    page.evaluate('window.chainRecovery = {profile:"other",profile_name:"Work",group:"AI",landing:"US-01",previous:"A",expected:"US-01",state:"after"}')
    chain_main.get_by_role("button", name="刷新", exact=True).click()
    expect(chain_main.get_by_text("请切换到订阅「Work」", exact=False)).to_be_visible()
    expect(chain_main.get_by_role("button", name="保留当前状态")).to_be_disabled()
    page.evaluate('window.chainRecovery=null; window.chainRepair=true')
    chain_main.get_by_role("button", name="刷新", exact=True).click()
    expect(chain_main.get_by_text("已保存的链式规则无法编译", exact=False)).to_be_visible()
    chain_main.get_by_role("button", name="删除", exact=True).click()
    expect(dialog).to_contain_text("SG-02 → US-01")
    dialog.get_by_role("button", name="删除链式代理", exact=True).click()
    expect(chain_main.get_by_text("已删除该链式代理规则", exact=False)).to_be_visible()
    assert page.evaluate("!window.chainRules.length")
    nav("6")
    page.get_by_text("Tailscale 组网", exact=True).first.click()
    expect(page.get_by_text("内嵌 Tailscale 兼容性", exact=True)).to_be_visible()
    assert count("check_embedded_support") == 0
    page.get_by_role("button", name="离线检查").click()
    expect(page.get_by_text("配置检查通过，尚未验证登录或互通。", exact=False)).to_be_visible()
    assert count("check_embedded_support") == 1
    capture("embedded-check")
    tray = (DESKTOP / "src-tauri/src/tray.rs").read_text()
    page.set_viewport_size({
        axis.lower(): int(re.search(rf"POPOVER_{axis}_LOGICAL: f64 = (\d+)\.0;", tray)[1])
        for axis in ("WIDTH", "HEIGHT")
    })
    page.goto("https://app.test/index.html?window=tray")
    expect(page.get_by_text("NodalRoute 待机", exact=True)).to_be_visible()
    page.get_by_role("button", name="设置内核").click()
    page.wait_for_function("window.openedTab === 'kernel-settings'")
    page.get_by_text("NodalRoute 待机", exact=True).click(button="right")
    assert page.evaluate("pageMenuBlocked")
    panel = page.locator("#root > div > .overflow-y-auto")
    check_scroll(page, panel, expect_scroll=False)
    page.evaluate('publish("snapshot",{...snap,revision:7,system_proxy:proxyConflict})')
    page.get_by_role("button", name="系统代理 查看选项…").click()
    assert page.evaluate("openedTab") == "proxy-options" and count("enable_system_proxy") == 0
    page.evaluate("""publish("snapshot",{...snap,revision:8,kernel:{status:"running",pid:7,
      started_at:"tray",kernel_version:"1.14",mixed_port:7892},kernel_ready:true});
      publish("snapshot",{...snap,revision:4})""")
    expect(page.get_by_text("内核就绪 · 未接管", exact=True)).to_be_visible()
    expect(page.get_by_role("button", name="停止", exact=True)).to_be_visible()
    page.evaluate("""publish("snapshot",{...snap,revision:9,kernel:{status:"running",pid:7,
      started_at:"tray",kernel_version:"1.14",mixed_port:7891},kernel_ready:true,
      routing_mode:"global",traffic_routed:true,system_proxy:{status:"active"}});
      publish("telemetry",{kind:"traffic",up:11542,down:51200});
      publish("eval-state",{running:false,interval_mins:5,report:{
        generated_at:new Date().toISOString(),via_proxy:true,avg_latency_ms:450,jitter_ms:18,
        network_score:80,gpt_score:65,claude_score:50,antigravity_score:75,gemini_score:72,
        exit_geo:{ip:"203.0.113.12",country_code:"SG"},cloudflare_colo:"SIN",
        services:["claude","openai","gemini","antigravity"].map(id=>({
          id,region_supported:true,cf_challenged:id==="claude",endpoints:[{reachable:true,status_code:200}]
        }))}})""")
    expect(page.get_by_role("button", name="系统代理 已接管")).to_be_visible()
    expect(page.get_by_text("↑ 11.3 KB/s", exact=True)).to_be_visible()
    expect(page.get_by_text("80分", exact=True)).to_be_visible()
    expect(page.get_by_text("快捷切换节点")).to_have_count(0)
    expect(page.locator("select")).to_have_count(0)
    assert count("get_proxies") == 0
    footer = page.get_by_role("button", name="打开主窗口", exact=True).last
    expect(footer).to_be_in_viewport(ratio=1)
    check_scroll(page, panel, expect_scroll=False)
    capture("tray")
    page.evaluate('publish("telemetry", {kind:"traffic", up:1073641824, down:1073641824})')
    speed = page.get_by_text("↑ 1023.9 MB/s", exact=True)
    expect(speed).to_be_visible()
    assert speed.evaluate("""el => {
        const strip = el.closest('.truncate');
        return strip.scrollWidth === strip.clientWidth &&
            el.getBoundingClientRect().right <= strip.getBoundingClientRect().right;
    }""")
    page.get_by_role("button", name="停止", exact=True).click()
    expect(page.get_by_role("alert")).to_contain_text("模拟停止失败")
    assert panel.evaluate("el => el.scrollWidth === el.clientWidth")
    expect(footer).to_be_in_viewport(ratio=1)


def check_endpoint_observations(page):
    page.goto("https://app.test/")
    for english in [False, True]:
        page.set_viewport_size({"width": 1280, "height": 840} if english else {"width": 880, "height": 600})
        page.emulate_media(color_scheme="dark" if english else "light")
        page.evaluate("lang => localStorage.setItem('nodalroute.language',lang)", "en" if english else "zh")
        page.reload()
        button = page.get_by_role("button", name=re.compile("Claude"))
        expect(button.first).to_be_visible()
        page.evaluate("""() => {
          const ep = (name, host, code, ms, conn) => ({name,host,reachable:true,status_code:code,
            latency_ms:ms,cf_mitigated:code===403?"challenge":null,
            timing:{same_trace_connection:conn===null?true:null,redirected:false,wait_ms:conn===null?510:0,dns_ms:null,connection_ms:conn,headers_ms:ms,attempts:1}});
          const endpoints = [ep("Claude Web","claude.ai",403,280,null),
            ep("Anthropic API / Claude Code","api.example",405,610,350),
            ep("Console","console.example",200,1400,830)];
          const trend = {service:"claude",samples:5,
            endpoints:endpoints.map((e,i)=>({responses:i===1?3:4,challenges:i?0:4,p50_ms:e.latency_ms,p95_ms:e.latency_ms+50}))};
          publish("eval-state",window.latestEval={route:6,revision:30,running:false,interval_mins:5,
            guard_advice:{samples:[],trends:[trend]},report:{
            generated_at:new Date().toISOString(),network_score:81,claude_score:59,via_proxy:true,
            risk_reasons:[],env_consistency:{notes:[]},services:[{id:"claude",name:"Claude",score:59,
              region_supported:true,ip_type:"Hosting",cf_challenged:true,score_reasons:[],endpoints}]}});
        }""")
        expect(button.first).to_contain_text("Web check challenged" if english else "网页探测需验证")
        button.first.click()
        summary = page.locator("summary").filter(has_text="Reused connection" if english else "复用连接")
        expect(summary).to_be_visible()
        summary.focus()
        summary.press("Enter")
        expect(page.get_by_text("510 ms", exact=False).first).to_be_visible()
        card = summary.locator("../../..")
        expect(card).to_contain_text("403 WAF")
        expect(card).to_contain_text("shared a connection" if english else "共用同一条连接")
        expect(card).to_contain_text("requested URL returned a challenge" if english else "原请求地址返回了挑战")
        expect(card).to_contain_text("405 Method not allowed" if english else "405 方法不支持")
        expect(card).to_contain_text("Challenges 100% (4/4)" if english else "挑战率 100%（4/4）")
        expect(card).to_contain_text("Challenges 0% (0/3)" if english else "挑战率 0%（0/3）")
        expect(card).to_contain_text("P50 280 ms · P95 330 ms")
        assert card.evaluate("el => el.scrollWidth <= el.clientWidth + 1")
        if len(sys.argv) > 1:
            card.screenshot(path=Path(sys.argv[1]) / ("timing-en.png" if english else "timing-zh.png"))
        page.evaluate("""() => {
          const next = structuredClone(latestEval);
          next.revision = 31;
          next.report.generated_at = new Date(Date.now() + 1000).toISOString();
          Object.assign(next.report.services[0].endpoints[0].timing,
            {first_redirect:302, redirected:true, login_page:true});
          Object.assign(next.report.services[0].endpoints[2],
            {reachable:false, status_code:null, timing:null, error:"Redirect"});
          publish("eval-state",next);
        }""")
        expect(card).to_contain_text("302 → 403 WAF")
        expect(card).to_contain_text("Redirect failed" if english else "跳转失败")
        summary.click()
        expect(card.get_by_text("sign-in page returned" if english else "跳转到登录页后", exact=False)).to_be_visible()
        assert card.evaluate("el => el.scrollWidth <= el.clientWidth + 1")
        if len(sys.argv) > 1:
            card.screenshot(path=Path(sys.argv[1]) / ("redirect-en.png" if english else "redirect-zh.png"))
        page.evaluate("""publish("eval-state",{...latestEval,revision:32,route:7,report:null,
            previous_report:latestEval.report,guard_advice:null})""")
        expect(summary).to_have_count(0)
        page.goto("https://app.test/")
    page.evaluate("localStorage.removeItem('nodalroute.language')")
    page.emulate_media(color_scheme="light")


def check_detail_refresh(page):
    page.set_viewport_size({"width": 880, "height": 600})
    page.goto("https://app.test/")
    page.get_by_role("button", name="流量统计").click()
    page.get_by_role("button", name="查看 Safari 的流量详情").click()
    page.evaluate("""publish("snapshot", {...snap, revision:2, kernel_ready:true,
        kernel:{status:"running",pid:6,started_at:"t",kernel_version:"1.14.9",mixed_port:7890}})""")
    live = page.get_by_role("tab", name=re.compile("^实时连接"))
    refresh = page.get_by_role("button", name="立即刷新应用详情")
    expect(live).to_contain_text("1")
    # T15: a newer automatic load must not strand an older manual refresh.
    refresh.click()
    page.wait_for_function("!!window.finishRefresh")
    expect(refresh).to_be_disabled()
    live.click()
    table = page.locator(".tstats-live-table")
    expect(table).to_contain_text("traffic.example")
    page.evaluate("finishRefresh()")
    expect(refresh).to_be_enabled()
    # Replace the controller without changing the displayed PID or running state.
    page.evaluate("window.finishRefresh = null")
    refresh.click()
    page.wait_for_function("!!window.finishRefresh")
    page.evaluate("""publish("snapshot", {...snap, revision:3, telemetry_id:"second", kernel_ready:true,
        kernel:{status:"running",pid:6,started_at:"t",kernel_version:"1.14.9",mixed_port:7890}})""")
    expect(table).to_contain_text("new.example")
    page.evaluate("finishRefresh()")
    expect(refresh).to_be_enabled()
    expect(table).not_to_contain_text("traffic.example")
    page.evaluate("window.liveFailure = true")
    live.press("ArrowLeft")
    expect(page.get_by_role("tab", name="流量分析")).to_be_focused()
    live.click()
    expect(page.get_by_role("alert").filter(has_text="无法读取实时连接")).to_be_visible()
    expect(page.get_by_text("该应用当前暂无活跃连接", exact=True)).to_have_count(0)
    page.evaluate("window.liveFailure = false")
    page.evaluate("window.staleLive = true")
    live.press("ArrowLeft")
    expect(page.get_by_role("tab", name="流量分析")).to_be_focused()
    live.click()
    expect(page.get_by_role("alert").filter(has_text="流量会话已变化")).to_be_visible()
    expect(table).to_have_count(0)
    page.evaluate("window.staleLive = false")
    # T16: keep the returning live request in flight while inspecting the DOM.
    page.evaluate("window.trafficIdle = true")
    live.press("ArrowLeft")
    expect(page.get_by_role("tab", name="流量分析")).to_be_focused()
    expect(live).to_contain_text("0")
    live.click()
    page.wait_for_function("!!window.finishLive")
    expect(table).to_be_visible()
    expect(table.locator("tbody tr")).to_have_count(0)
    page.evaluate("finishLive()")
    expect(page.get_by_text("该应用当前暂无活跃连接", exact=True)).to_be_visible()


def check_traffic_page(page):
    page.set_viewport_size({"width": 880, "height": 600})
    page.goto("https://app.test/index.html")
    page.get_by_role("button", name="流量统计").click()
    kpis = page.locator(".tstats-kpi")
    expect(kpis).to_have_count(5)
    assert kpis.first.evaluate("el => el.tagName") == "DIV"
    # Bar chart must stay strictly inside its card and above the toolbar (no CSS collision).
    card_box = page.locator(".tstats-card").bounding_box()
    bars_box = page.locator(".tstats-bars").bounding_box()
    tools_box = page.locator(".tstats-tools").bounding_box()
    assert card_box and bars_box and tools_box
    assert bars_box["y"] + bars_box["height"] <= card_box["y"] + card_box["height"] + 1
    assert card_box["y"] + card_box["height"] <= tools_box["y"] + 1
    expect(page.locator(".tstats-app-table")).to_contain_text("Safari")
    # `unknown` and `unattributed` merge into a single "系统" row in the UI,
    # preserving known proxy/direct bytes alongside unattributed bytes.
    expect(page.locator(".tstats-app-table tbody tr")).to_have_count(3)
    system_row = page.locator(".tstats-app-table tbody tr", has_text="系统")
    expect(system_row).to_have_count(1)
    expect(system_row.locator(".tstats-route-col")).to_contain_text("代理")
    expect(system_row.locator(".tstats-route-col")).to_contain_text("未归属")
    # Table headers must not overflow their fixed-layout cells.
    assert page.locator(".tstats-app-table th").evaluate_all(
        "ths => ths.every(th => th.scrollWidth <= th.clientWidth + 1)"
    )
    # Trend chart switches cleanly between 7d / 14d / 30d.
    chart_seg = page.locator(".tstats-card .tstats-seg")
    chart_seg.get_by_role("button", name="近 7 天", exact=True).click()
    expect(page.locator(".tstats-bar-col")).to_have_count(7)
    chart_seg.get_by_role("button", name="近 30 天", exact=True).click()
    expect(page.locator(".tstats-bar-col")).to_have_count(30)
    chart_seg.get_by_role("button", name="近 14 天", exact=True).click()
    # Roving tabindex: exactly one bar button is in the default Tab order.
    expect(page.locator('.tstats-bar-col[tabindex="0"]')).to_have_count(1)
    page.locator('.tstats-bar-col[tabindex="0"]').focus()
    page.keyboard.press("ArrowLeft")
    expect(page.locator('.tstats-bar-col[tabindex="0"]')).to_have_count(1)
    # Cmd+F focuses search field and filters apps.
    page.keyboard.press("Meta+f")
    search = page.get_by_role("textbox", name="搜索应用或进程")
    expect(search).to_be_focused()
    search.fill("Safari")
    expect(page.locator(".tstats-app-table tbody tr")).to_have_count(1)
    search.press("Escape")
    # Range switch queries backend across the remaining ranges, and reset clears stats after confirmation.
    tools = page.locator(".tstats-tools")
    for label in ("近 3 天", "近 7 天", "近 14 天", "近 30 天"):
        tools.get_by_role("button", name=label, exact=True).click()
    tools.get_by_role("button", name="刷新", exact=True).click()
    tools.get_by_role("button", name="清零统计…").click()
    dialog = page.get_by_role("dialog", name="清零全部流量统计？")
    expect(dialog).to_be_visible()
    page.evaluate("window.resetUnavailable = true")
    dialog.get_by_role("button", name="清零统计", exact=True).click()
    expect(dialog.get_by_role("alert")).to_contain_text("无法读取实时连接")
    assert not page.evaluate("!!window.trafficCleared")
    page.evaluate("window.resetUnavailable = false")
    dialog.get_by_role("button", name="清零统计", exact=True).click()
    expect(page.get_by_text("暂无流量统计记录")).to_be_visible()


if __name__ == "__main__":
    suite = os.environ.get("NODALROUTE_SMOKE", "full")
    if suite not in ("critical", "full"):
        raise ValueError("Expected NODALROUTE_SMOKE=critical or full")
    if not __debug__:
        raise RuntimeError("Run without Python optimization so assertions are enabled")
    assert (DIST / "index.html").is_file()
    if len(sys.argv) > 1:
        Path(sys.argv[1]).mkdir(exist_ok=True, parents=True)
    with sync_playwright() as pw:
        browser = pw[os.environ.get("BROWSER", "chromium")].launch()
        context = browser.new_context(viewport={"width": 880, "height": 600}, service_workers="block")
        context.route("**/*", serve)
        page = context.new_page()
        page.set_default_timeout(4500)
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.add_init_script(MOCK + ACTIVITY)
        try:
            if suite == "critical":
                check_service_guard(page, lambda _: None)
                check_service_routing(page, lambda _: None)
            else:
                smoke(page)
            check_endpoint_observations(page)
            check_detail_refresh(page)
            check_traffic_page(page)
            check_tailscale_guard(page)
            check_tun_controls(page)
            check_smooth_traffic(page)
            check_traffic_continuity(page)
            assert not errors, errors
            print(f"Desktop smoke passed with mocked IPC ({suite}, {browser.browser_type.name})")
        finally:
            if errors:
                print(errors)
            browser.close()
