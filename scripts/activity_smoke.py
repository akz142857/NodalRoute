"""Network Activity fixtures and layout checks used by desktop-smoke.py."""
from playwright.sync_api import expect

ACTIVITY = r"""
if (location.search === "?activity") {
  const invoke = window.__TAURI_INTERNALS__.invoke;
  const now = Date.now();
  const stamp = i => new Date(now - (400-i)*1000).toISOString();
  const ip = "2001:db8:abcd:aaaa:bbbb:cccc:dddd:eeee";
  const long = "network".repeat(30);
  const suffixes = ["example.org", "example.net", long + ".test"];
  const route = JSON.stringify({domain_suffix:suffixes,action:"route",outbound:"AI-Exit"});
  const dns = JSON.stringify({domain_suffix:suffixes,server:"remote-dns"});
  const origin = {origin:"runtime_injected"};
  const geo = {ip, country:"新加坡", country_code:"SG", org:"Example Network"};
  snap.kernel = {status:"running", api_addr:"127.0.0.1:1", pid:7, started_at:"t", kernel_version:"1.14.9", mixed_port:7891};
  snap.kernel_ready = true;
  const fixtures = {
    get_connections: {connections:Array.from({length:32}, (_,i)=>({
      id:"c"+i, host:["mail.example.net", ip, "api.example.org","files.example.net","sync.example.org",long+".test"][i%6],
      destination_ip:ip, destination_port:"443", network:i%3?"tcp":"udp",
      process:["Mail", "Safari", "Terminal", null, long][i%5],
      rule:i%2?"clash_mode=global => route(Manual-Exit)":"domain_suffix=[example.org example.net...] => route(AI-Exit)",
      rule_payload:"", chains:[i===5?long:"SG-02", i%2?"Manual-Exit":"AI-Exit"],
      upload:1052451+i*43, download:17004+i*670, start:stamp(i)
    })),upload_total:0,download_total:0},
    get_recent_logs:[...Array.from({length:400},(_,i)=>({
      timestamp:stamp(i),level:i%11===0?"warn":i%7===0?"error":"info",
      message:"["+i+"] outbound/mixed[SG-02] "+(i===398?long:"connection to api.example.org:443")
    })),{timestamp:"2001-01-01T00:00:00Z",level:"info",message:"expired-log"}],
    preview_compile:{compiled_json:{outbounds:[]},provenance:Array.from({length:116},(_,i)=>({
      index:i, section:"route.rules", summary:[route, '{"clash_mode":"global","outbound":"Manual-Exit"}',
        '{"ip_is_private":true,"outbound":"direct"}','{"action":"hijack-dns","protocol":"dns"}'][i%4],
      origin:i===1?{origin:"profile_override",name:long}:origin
    }))},
    apply_doctor_repair:null,
    run_doctor:{overall:"warning",repair:{id:"test-id",services:1,expires_at:"2099-01-01T00:00:00Z"},checks:[
      {id:"core", title:"内核运行状态", status:"ok", expected:"内核待机", actual:"内核待机"},
      {id:"dns",title:"DNS 设置", status:"warning", expected:"使用系统 DNS",actual:long,fix_hint:"请检查当前网络设置。"}
    ]},
    list_network_services:[{service_id:"wifi",service_name:"Wi-Fi",interface_name:"en0",is_active:true,
      http_enabled:true,http_host:"127.0.0.1",http_port:7891,https_enabled:true,https_host:ip,https_port:7891,
      socks_enabled:false,pac_enabled:true,pac_url:"https://network.example.org/pac?secret=hidden"}],
    probe_exit_summary:{proxy_running:true,mixed_port:7891,direct_exit:geo,proxy_exit:{...geo,ip:"203.0.113.9"},
      dual_stack_exit:{path:"proxy",single_stack_note:"ipv6_unavailable",
        ipv4:{family:"ipv4",host:"api.ipify.org",path:"proxy",outcome:"value",ip:"192.0.2.83",checked_at:stamp(400)},
        ipv6:{family:"ipv6",host:"api6.ipify.org",path:"proxy",outcome:"timeout",checked_at:stamp(400)}},
      unique_exit_ips:[ip],split_checks:[{id:"1",label:"示例站点",path:"proxy",exit_ip:ip,country:"SG",org:long,latency_ms:155,ok:true}]},
    probe_connectivity_matrix:{total_tested:1,total_reachable:1,via_proxy:true,groups:[{
      group:"常用站点",total:1,reachable:1,avg_latency_ms:129,items:[{id:"1",name:long,url:long,reachable:true,tier:"good",latency_ms:129}]
    }]},
    probe_cloudflare_diagnostics:{primary_ip:ip,primary_colo:"SIN",tiers:[{label:"示例站点",ip,colo:"SIN",
      http_version:"HTTP/2",tls_version:"TLS 1.3",ok:true,latency_ms:60}]},
    probe_leaks:{system_dns_servers:[ip],dns_observations:[],dns_verdict:"ok",dns_summary:"DNS 检查完成",
      stun_observations:[],udp_verdict:"warning",udp_summary:"暂无 UDP 响应"},
    probe_ip_intel:{resolved_ip:ip,trust_score:null,geo:{...geo,is_hosting:null},trust_label:"证据不足",dnsbl:[],dnsbl_total_count:0,dnsbl_listed_count:0},
    probe_rdap:{name:"example.org",kind:"domain",nameservers:[long],statuses:[],raw_json:JSON.stringify({test:long,ip})},
    probe_ai_service_detail:{dnsbl:[],exit_ip:ip,geo_sources:[]},
    verify_rule_lab_live:{direct_reachable:false,direct_error:long,proxy_running:true,proxy_reachable:true,proxy_latency_ms:120,proxy_status_code:200},
    get_eval_state:{running:false,interval_mins:5,report:{
      generated_at:stamp(400),network_score:85,claude_score:52,gpt_score:66,gemini_score:73,antigravity_score:76,
      avg_latency_ms:777,jitter_ms:214,cloudflare_colo:"SIN",proxycheck_risk:33,exit_geo:geo,
      network_breakdown:{},network_reasons:[],env_consistency:{notes:[]},
      services:["claude","openai","gemini","antigravity"].map(id=>({id,ip_type:"示例网络",exit_country_code:"SG",
        breakdown:{ip_purity_score:66,gate_waf_score:74,link_quality_score:78,deductions:[]},score_reasons:[],endpoints:[]}))
    }}
  };
  window.__TAURI_INTERNALS__.invoke = async (cmd, arg) => {
    if (cmd === "simulate_rule_lab") {
      window.simulation = arg;
      if (window.deferSimulation) await new Promise(resolve => window.finishSimulation = resolve);
      return {query:arg.input,matched_dns_rule:dns,matched_route_rule:route,dns_server:"remote-dns",
        final_outbound:"AI-Exit",resolution_chain:["AI-Exit","SG-02"],rule_origin:origin,notes:[],
        evidence:{mode:"global",epoch:1,observed_at:new Date().toISOString(),started_at:null,
          preview:"abc",applied:"def",status:"ambiguous",chains:[],managed_digest:null}};
    }
    if (cmd === "list_network_services" && window.failServices) throw {message:"服务读取失败"};
    if (cmd === "probe_ip_intel" && window.deferIntel) {
      window.deferIntel = false;
      await new Promise(resolve => window.releaseIntel = resolve);
      return {...fixtures.probe_ip_intel, geo:{...geo, country:"stale-route"}};
    }
    if (cmd === "probe_ai_service_detail") {
      calls.push(cmd);
      const sid = arg?.serviceId ?? "claude";
      const activeIp = window.__activeDetailExitIp ?? ip;
      return {
        service_id: sid,
        dnsbl: [],
        dnsbl_listed_count: 0,
        dnsbl_total_count: 0,
        exit_ip: activeIp,
        is_bogon: false,
        geo_sources: [],
        exit_evidence: activeIp.includes(":")
          ? null
          : {
              schema_version: 1,
              stale: false,
              target: { kind: "service_host", service_id: sid, host: "claude.ai", ip: activeIp, address_family: "ipv4", probe_method: "service_detail_shallow", proves_live_exit: true },
              sources: [{ source: "dnsbl", granularity: "ip", origin: "provider", outcome: "disabled", observed_at: new Date().toISOString(), stale: false, reason_code: "deferred_to_deep_mode" }],
              coverage: { total_sources: 1, answered_sources: 0, positive_sources: 0, negative_sources: 0, failed_sources: 0, timeout_sources: 0, disabled_sources: 1, unsupported_sources: 0 },
              verdict: {
                network_type: { kind: "unknown", label: "类型未知", conflict: false, supporting_sources: [], coverage: { total_sources: 0, answered_sources: 0, positive_sources: 0, negative_sources: 0, failed_sources: 0, timeout_sources: 0, disabled_sources: 0, unsupported_sources: 0 } },
                proxy_attribute: { conflict: false, supporting_sources: [], coverage: { total_sources: 0, answered_sources: 0, positive_sources: 0, negative_sources: 0, failed_sources: 0, timeout_sources: 0, disabled_sources: 0, unsupported_sources: 0 } },
                location: { observed_location_conflict: false, supporting_sources: [], coverage: { total_sources: 0, answered_sources: 0, positive_sources: 0, negative_sources: 0, failed_sources: 0, timeout_sources: 0, disabled_sources: 0, unsupported_sources: 0 } },
                reputation: { conflict: false, supporting_sources: [], coverage: { total_sources: 1, answered_sources: 0, positive_sources: 0, negative_sources: 0, failed_sources: 0, timeout_sources: 0, disabled_sources: 1, unsupported_sources: 0 } }
              }
            }
      };
    }
    if (!(cmd in fixtures)) return invoke(cmd,arg);
    calls.push(cmd);
    return fixtures[cmd];
  };
}
"""


def check_activity(page, capture):
    page.set_viewport_size({"width": 880, "height": 600})
    page.emulate_media(color_scheme="dark", reduced_motion="reduce")
    page.goto("https://app.test/?activity")
    expect(page.get_by_text("全局概览", exact=True).first).to_be_visible()
    page.wait_for_function("calls.includes('get_connection_count')")
    assert not page.evaluate("calls.includes('get_connections')")
    page.keyboard.press("Meta+7")
    root = page.locator(".activity")
    tabs = root.get_by_role("group", name="网络活动视图")

    def tab(name):
        tabs.get_by_role("button", name=name).click()

    def check(name):
        page.mouse.move(0, 0)
        for width, height in [(880, 600), (1080, 920), (1480, 820)]:
            page.emulate_media(color_scheme="light" if width > 1080 else "dark")
            page.set_viewport_size({"width": width, "height": height})
            # WebKit updates inherited label and button colors after the parent surface.
            page.wait_for_function("""dark => {
              const root = document.querySelector(".activity");
              const color = dark ? "rgb(245, 245, 247)" : "rgb(29, 29, 31)";
              const items = [root,...root.querySelectorAll(".act-raw,.act-rule,.act-log,.act-card,.act-target,.act-probe-body,.act-probe-body .hig-grid-cell button.mono")];
              return items.every(el=>!el.clientWidth || getComputedStyle(el).color === color);
            }""",arg=width<=1080)
            # Wait only for transitions on visible controls. A hidden panel can have
            # a suspended animation whose finished promise will never resolve.
            page.wait_for_function("""() => !document.getAnimations().some(a =>
              a instanceof CSSTransition && a.playState === "running" &&
              a.effect?.target?.getClientRects().length)""")
            capture("activity-" + name + "-" + str(width))
            errors = root.evaluate("""root => {
              const items = [root,...root.querySelectorAll('.act-tabs,.act-tools,.act-scroll,.act-card,.act-pair > div,.act-log,.act-rule,.act-field:not(input),.hig-card,pre,table')];
              return items.filter(el=>el.clientWidth && el.scrollWidth > el.clientWidth+1)
                .map(el=>[el.className,el.clientWidth,el.scrollWidth]).slice(0,4)
            }""")
            assert not errors, (width, name, errors)
            assert root.evaluate("el => el.scrollHeight <= el.clientHeight+1"), name
            scroller = root.locator(".act-scroll:visible")
            expect(scroller).to_have_count(1)
            assert scroller.evaluate("el=>Math.abs(el.getBoundingClientRect().bottom-innerHeight+16)<3"), name

    expect(root.locator("tbody tr")).to_have_count(32)
    check("connections")
    target = root.locator(".act-target").first
    target.click(button="right")
    menu = root.get_by_role("menu")
    expect(menu).to_be_in_viewport(ratio=1)
    expect(menu.get_by_role("menuitem", name="查看连接详情")).to_be_focused()
    page.keyboard.press("Escape")
    expect(menu).to_have_count(0)
    root.locator(".act-target").first.click()
    dialog = page.get_by_role("dialog")
    expect(dialog).to_contain_text("domain_suffix")
    page.keyboard.press("Escape")
    page.keyboard.press("Meta+f")
    search = root.get_by_label("搜索目标、进程或规则")
    expect(search).to_be_focused()
    search.fill("no-such-process")
    expect(root.get_by_text("没有匹配的连接", exact=True)).to_be_in_viewport()
    expect(root.locator(".act-empty-table")).to_be_in_viewport(ratio=1)
    search.fill("Safari")
    expect(root.locator("tbody tr")).to_have_count(7)
    root.get_by_role("button", name="全部断开").click()
    expect(dialog).to_contain_text("被筛选隐藏")
    page.keyboard.press("Escape")
    assert not page.evaluate("calls.includes('close_all_connections')")
    tab("配置规则")
    expect(root.locator(".act-rule")).to_have_count(100)
    root.locator(".act-rule summary").first.click()
    expect(root.locator(".act-rule pre")).to_contain_text("domain_suffix")
    check("rules")
    root.get_by_label("搜索规则或来源").fill("全局代理")
    expect(root.locator(".act-rule")).to_have_count(29)
    assert not page.evaluate("calls.includes('get_recent_logs')")
    tab("内核日志")
    expect(root.locator(".act-log")).to_have_count(400)
    expect(root.get_by_text("expired-log")).to_have_count(0)
    check("logs")
    root.locator(".act-logs").evaluate("el=>el.scrollTop=0")
    expect(root.get_by_role("button",name="继续")).to_be_visible()
    page.evaluate('publish("core-logs",{kind:"logs",api_addr:snap.kernel.api_addr,entries:[{level:"error",timestamp:new Date().toISOString(),message:"fresh-event"}]})')
    root.get_by_role("button",name="继续").click()
    expect(root.get_by_text("fresh-event")).to_be_in_viewport()
    root.get_by_label("日志级别").select_option("warn")
    expect(root.get_by_text("fresh-event")).to_have_count(0)
    root.get_by_role("button", name="清空", exact=True).click()
    page.evaluate("""() => {
      const send=(addr,stamp)=>publish("core-logs",{kind:"logs",api_addr:addr,entries:[{level:"warn",timestamp:stamp,message:"stale-entry"}]});
      send("wrong-session",new Date().toISOString());
      send(snap.kernel.api_addr,"2000-01-01T00:00:00Z");
    }""")
    expect(root.locator(".act-log")).to_have_count(0)
    tab("实时连接")
    expect(search).to_have_value("Safari")
    root.get_by_role("button", name="在分流推演中调试").first.click()
    expect(root.get_by_text("推演结果")).to_be_visible()
    assert page.evaluate("simulation.profileId==='p0' && simulation.input.process_name==='Safari'")
    root.get_by_label("目标域名或 IP").fill("api.example.org")
    root.get_by_role("button",name="推演分流与 DNS").click()
    expect(root.get_by_text("推演结果")).to_be_visible()
    expect(root.get_by_text("多条连接匹配，无法唯一归因")).to_be_visible()
    expect(root.get_by_text("预览与运行文件不同")).to_be_visible()
    capture("activity-lab-summary")
    root.locator(".act-disclosure summary").first.click()
    check("lab")
    port = root.get_by_label("端口", exact=True)
    port.fill("65536")
    expect(root.get_by_role("button", name="推演分流与 DNS")).to_be_disabled()
    port.fill("443")
    page.evaluate("window.deferSimulation=true")
    root.get_by_role("button", name="推演分流与 DNS").click()
    page.wait_for_function("!!window.finishSimulation")
    port.fill("80")
    page.evaluate("finishSimulation()")
    root.get_by_role("button",name="实测直连与代理").click()
    expect(root.get_by_text("HTTP 实测结果")).to_have_count(0)
    modal = page.get_by_role("dialog")
    expect(modal.get_by_role("button",name="取消",exact=True)).to_be_focused()
    page.keyboard.press("Escape")
    expect(modal).to_have_count(0)
    assert not page.evaluate("calls.includes('verify_rule_lab_live')")
    root.get_by_role("button",name="实测直连与代理").click()
    modal.get_by_role("button",name="确认实测").click()
    expect(root.get_by_text("HTTP 实测结果")).to_be_visible()
    expect(root.get_by_text("推演结果")).to_have_count(0)
    check("live")
    tab("网络医生")
    root.locator(".act-service summary").click()
    expect(root.get_by_text("HTTPS",exact=True)).to_be_visible()
    expect(root.get_by_text("[2001:db8:abcd:aaaa:bbbb:cccc:dddd:eeee]:7891",exact=True)).to_be_visible()
    expect(root.get_by_text("secret=hidden",exact=False)).to_have_count(0)
    check("doctor")
    root.get_by_role("button",name="恢复原代理设置…").click()
    expect(modal.get_by_role("button",name="取消",exact=True)).to_be_focused()
    page.keyboard.press("Enter")
    expect(modal).to_have_count(0)
    assert not page.evaluate("calls.includes('apply_doctor_repair')")
    root.get_by_role("button",name="恢复原代理设置…").click()
    modal.get_by_role("button",name="确认恢复",exact=True).click()
    expect(root.get_by_text("原代理设置已恢复并读回核对。")).to_be_visible()
    assert page.evaluate("calls.filter(c => c === 'apply_doctor_repair').length") == 1
    page.evaluate("window.failServices=true")
    root.get_by_role("button",name="重新检查").click()
    expect(root.get_by_role("alert")).to_contain_text("服务读取失败")
    expect(root.get_by_role("button",name="恢复原代理设置…")).to_have_count(0)
    expect(root.get_by_text("检查结果",exact=True)).to_be_visible()
    tab("网络体检")
    picker = root.get_by_label("检测项目")
    expect(root.locator(".act-probe table")).to_be_visible()
    for section in ["exit","cloudflare","matrix","ai","intel","leaks"]:
        picker.select_option(section)
        if section=="intel":
            page.evaluate("localStorage.setItem('nodalroute_hide_ip','0'); dispatchEvent(new StorageEvent('storage'))")
            root.get_by_role("button",name="IP 情报 + DNSBL").click()
            expect(root.get_by_title("复制 IP")).to_be_visible()
            expect(root.locator('a[href*="abuseipdb.com/check/"]')).to_be_visible()
            page.evaluate("localStorage.setItem('nodalroute_hide_ip','1'); dispatchEvent(new StorageEvent('storage'))")
            expect(root.get_by_title("复制 IP")).to_have_count(0)
            expect(root.locator('a[href*="abuseipdb.com/check/"]')).to_have_count(0)
            expect(root.get_by_text("证据不足",exact=True).first).to_be_visible()
            expect(root.get_by_text("类型未知",exact=True).first).to_be_visible()
        if section=="exit":
            expect(root.get_by_text("IPv6 未响应（不推断泄露）",exact=True)).to_be_visible()
            expect(root.get_by_text("IPv4 · api.ipify.org",exact=True)).to_be_visible()
            expect(root.get_by_text("IPv6 · api6.ipify.org",exact=True)).to_be_visible()
        check("probe-" + section)
        if section=="ai":
            root.get_by_title("点击查看 Claude · Code 风险详情与一键修复").click()
            expect(root.get_by_role("button",name="返回",exact=True)).to_be_visible()
            # Legacy fixtures have a generic IP and region but no host-specific sample.
            expect(root.get_by_text("没有该服务的独立出口样本", exact=True).first).to_be_visible()
            expect(root.get_by_text("Claude 出口 IP 安全检测", exact=True)).to_have_count(0)
            check("ai-detail")
            # E08 synthetic IPC: prior confirmed hit whose recheck timed out shows
            # "上次命中，本次未能确认", hides IP score (IP —), and displays conflict notice.
            page.evaluate("""() => {
              window.__activeDetailExitIp = "198.51.100.7";
              const at = new Date().toISOString();
              const cov = {total_sources:2,answered_sources:0,positive_sources:0,negative_sources:0,failed_sources:1,timeout_sources:1,disabled_sources:1,unsupported_sources:0};
              const ev = {
                schema_version:1, stale:false,
                target:{kind:"service_host",service_id:"claude",host:"claude.ai",ip:"198.51.100.7",address_family:"ipv4",probe_method:"service_cf_trace",route_generation:1,auth_generation:1,proves_live_exit:true},
                sources:[{source:"dnsbl",granularity:"ip",origin:"provider",outcome:"timeout",observed_at:at,stale:false,reason_code:"timeout"}],
                coverage:cov,
                verdict:{
                  network_type:{kind:"unknown",label:"类型未知",conflict:false,supporting_sources:[],coverage:cov},
                  proxy_attribute:{conflict:false,supporting_sources:[],coverage:cov},
                  location:{observed_country_code:"US",observed_location_conflict:true,supporting_sources:[],coverage:cov},
                  reputation:{has_risk_signal:null,prior_risk_unconfirmed:true,prior_risk_sources:["dnsbl"],conflict:false,supporting_sources:[],coverage:cov}
                }
              };
              publish("eval-state", {
                route:1, revision:15, running:false, interval_mins:5, engine_version:"v3.1",
                report:{
                  generated_at:at, via_proxy:true, scoring_version:"v3.1",
                  network_score:85, claude_score:80, gpt_score:80, gemini_score:80, antigravity_score:80,
                  risk_score:80, risk_label:"良好", risk_reasons:[],
                  avg_latency_ms:210, jitter_ms:20, cloudflare_colo:"SFO",
                  dnsbl_hits:0, dnsbl_total:0, tor_exit:false,
                  exit_geo:{ip:"198.51.100.7",country:"US",country_code:"US",is_hosting:null,is_proxy:null,source:"ipwho.is"},
                  network_breakdown:{ip_purity_score:100,gate_waf_score:100,link_quality_score:100,deductions:[]},
                  network_reasons:["上次命中，本次未能确认"], evidence_items:[], action_hints:[],
                  env_consistency:{notes:[]},
                  exit_evidence:{...ev, target:{...ev.target, kind:"default_probe", service_id:null, host:"www.cloudflare.com", probe_method:"ai_eval_default_proxy"}},
                  services:[{
                    id:"claude", name:"Claude · Code", score:80, score_label:"良好",
                    exit_trace:{host:"claude.ai", checked_at:at, country_code:"US", address_family:"ipv4", error:null},
                    exit_ip:"198.51.100.7", exit_country_code:"US", exit_colo:"SFO",
                    ip_type:"类型未知", risk_source_score:null, subnet_devices:null, cf_challenged:false,
                    dnsbl_hits:0, dnsbl_total:0, tor_exit:false, ptr_hostname:null,
                    evidence_items:[], score_reasons:["上次命中，本次未能确认"],
                    breakdown:{ip_purity_score:100, gate_waf_score:100, link_quality_score:100, deductions:[]},
                    region_supported:true, region_note:"US", status:"warning",
                    official_status:null, official_indicator:null, endpoints:[], exit_evidence:ev
                  }]
                }
              });
            }""")
            expect(root.get_by_text("上次命中，本次未能确认", exact=False).first).to_be_visible()
            expect(root.get_by_text("多源结论存在分歧，请核对下方来源", exact=True)).to_be_visible()
            expect(root.get_by_text("IP —", exact=True)).to_be_visible()
            expect(root.get_by_text("待深度检测", exact=True).first).to_be_visible()
            expect(root.get_by_text("不适用 (IPv6)", exact=True)).to_have_count(0)
            root.get_by_role("button", name="返回", exact=True).click()
            expect(root.get_by_text("上次命中，本次未能确认 (dnsbl)", exact=True)).to_be_visible()
            expect(root.get_by_text("多源结论存在分歧，请核对下方来源", exact=True)).to_be_visible()
            expect(root.get_by_text("IP —", exact=True).first).to_be_visible()
        if section=="intel":
            root.get_by_label("查询 IP、域名或 ASN").fill("example.org")
            root.get_by_role("button",name="RDAP / WHOIS").click()
            root.get_by_role("button",name="查看原始 JSON").click()
            expect(root.get_by_role("button",name="复制 JSON")).to_have_count(0)
            expect(root.locator(".act-probe")).not_to_contain_text("2001:db8:abcd:aaaa:bbbb:cccc:dddd:eeee")
            check("rdap")
            page.evaluate("localStorage.setItem('nodalroute_hide_ip','0'); dispatchEvent(new StorageEvent('storage'))")
            expect(root.get_by_role("button",name="复制 JSON")).to_be_visible()
            # E06. Reuse the same IP after a route change. Completing the old IPC
            # request last must not replace evidence from the new route.
            query = root.get_by_role("button", name="IP 情报 + DNSBL")
            page.evaluate("window.deferIntel = true")
            query.click()
            page.wait_for_function("typeof window.releaseIntel === 'function'")
            page.evaluate('publish("eval-state", {route:7, revision:20, interval_mins:5, running:false, report:null})')
            expect(query).to_be_enabled()
            query.click()
            expect(root.get_by_text("证据不足", exact=True).first).to_be_visible()
            page.evaluate("async () => { releaseIntel(); await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r))); }")
            expect(root.locator(".act-probe")).not_to_contain_text("stale-route")
            expect(root.get_by_text("类型未知", exact=True).first).to_be_visible()
    tab("实时连接")
    root.get_by_role("button", name="查询目标 IP 情报").first.click()
    expect(picker).to_have_value("intel")
    tab("网络医生")
    root.get_by_role("button", name="检测 DNS 与 UDP").click()
    expect(picker).to_have_value("leaks")
    tabs.get_by_role("button",name="网络体检").focus()
    page.keyboard.press("Home")
    expect(tabs.get_by_role("button",name="实时连接")).to_be_focused()
