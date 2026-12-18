"""Run after desktop build with Playwright. All desktop commands and routes are fixtures."""
import importlib.util
from pathlib import Path
from playwright.sync_api import expect, sync_playwright

spec = importlib.util.spec_from_file_location("desktop", Path(__file__).with_name("desktop-smoke.py"))
desktop = importlib.util.module_from_spec(spec)
spec.loader.exec_module(desktop)


def check_toolbar_gap(card, control):
    expect(card).to_be_visible()
    expect(control).to_be_visible()
    box = card.bounding_box()
    gap = control.bounding_box()["y"] - (box["y"] + box["height"])
    assert 15 <= gap <= 17, f"Expected 16px between privacy card and toolbar, got {gap}px"


with sync_playwright() as pw:
    browser = pw.chromium.launch()
    page = browser.new_page(viewport={"width": 960, "height": 840})
    page.set_default_timeout(4500)
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.route("**/*", desktop.serve)
    page.add_init_script(desktop.MOCK.replace("switch(cmd) {", """
      if (cmd === "get_snapshot") return {...window.snap, tun:{status:"active",interface_name:"utun7"},
        tun_proxy_ready:true, tun_dns_ready:true};
      if (cmd === "kill_switch_session") return !!window.pfSession;
      if (cmd === "kill_switch") {
        if (arg.action === "arm") window.pfSession = true;
        if (arg.action === "release") window.pfSession = false;
        return;
      }
      if (cmd === "privacy_zone") return "";
      if (cmd === "check_browser") {
        arg.link.onmessage("http://127.0.0.1:12345/#fixture");
        return new Promise(resolve => { window.completeBrowser = () => resolve({
          web:["8.8.8.8"],candidates:[["srflx","1.1.1.1"]],hidden:1,
          environment:{platform:"MacIntel",renderer:"ANGLE Metal Apple M4",ua:"Chrome/159.0.0.0",chrome_major:159,
            language:"en-US",timezone:"Asia/Singapore",offset:-480,voice_languages:["en-US","zh-CN"],chinese_font:true},
          dns_source:"Mullvad",dns_failed:false,resolver_origins:[],resolvers:[],dns_a:false,dns_aaaa:false,exposed:false,differs:true,
          has_reference:false,ice_complete:true,generated_at:new Date().toISOString()}); });
      }
      if (cmd === "cancel_browser_check") return;
      if (cmd === "privacy_routes") return {ipv4:"tunnel", ipv6:"outside",exposure:{mixed:"loopback",controller:"loopback",transport:["tls_configured"],auth_required:true,proxy_settings:["HTTP","SOCKS"]}};
      if (cmd === "probe_leaks") return {
        coverage: {address_families:["IPv4"],local_public_available:false},
        generated_at:new Date().toISOString(),dns_verdict:"warning",udp_verdict:"warning",
        dns_summary:"DNS sample",udp_summary:"STUN sample",dns_observations:[],
        stun_observations:[],system_dns_servers:[],proxy_exit_ip:"8.8.8.8",direct_exit_ip:"8.8.8.8"};
      switch(cmd) {
    """, 1) + desktop.ACTIVITY)
    page.add_init_script("localStorage.setItem('nodalroute_hide_ip','1')")
    page.add_init_script("""Object.defineProperty(navigator, 'clipboard', {
        value: {writeText: async text => { window.copied = text; }}
    })""")
    page.goto("https://app.test/")
    page.locator('aside nav button[aria-keyshortcuts="Meta+5"]').click()
    privacy_card = page.get_by_role("button", name="查看隐私暴露面").locator("..")
    check_toolbar_gap(privacy_card, page.get_by_role("combobox", name="全局自动评估周期"))
    check_toolbar_gap(privacy_card, page.get_by_role("button", name="立即刷新", exact=True))
    page.get_by_text("DNS / UDP 泄露", exact=True).first.click()
    expect(page.get_by_text("未经过当前 TUN", exact=True)).to_be_visible()
    check_toolbar_gap(page.get_by_role("region", name="登录前检查"),
                      page.get_by_role("button", name="开始 DNS / UDP 泄露检测"))
    for site, url in [("BrowserLeaks", "https://browserleaks.com/dns"),
                      ("DNSLeakTest", "https://www.dnsleaktest.com/")]:
        page.get_by_role("button", name=f"复制 {site} 链接").click()
        assert page.evaluate("window.copied") == url
    assert page.evaluate("!calls.includes('probe_leaks')")
    page.get_by_text("开始 DNS / UDP 泄露检测").click()
    expect(page.get_by_text("STUN sample")).to_be_visible()
    page.evaluate("window.dispatchEvent(new Event('offline'))")
    expect(page.get_by_text("STUN sample")).to_have_count(0)
    start = page.get_by_role("button", name="检测登录浏览器")
    start.click()
    expect(page.get_by_label("一次性链接", exact=True)).to_be_visible()
    page.get_by_role("button", name="取消", exact=True).click()
    page.evaluate("completeBrowser()")
    expect(page.get_by_text("浏览器未验证", exact=True)).to_be_visible()
    start.click()
    expect(page.get_by_label("一次性链接", exact=True)).to_be_visible()
    page.evaluate("completeBrowser()")
    expect(page.get_by_text("网页与 WebRTC 出口不同", exact=False)).to_be_visible()
    page.get_by_text("浏览器环境", exact=False).first.click()
    expect(page.get_by_text("WebGL · ANGLE Metal Apple M4")).to_be_visible()
    expect(page.get_by_text("未采到解析器",exact=False)).to_be_visible()
    expect(page.get_by_text("拒绝匿名请求",exact=False)).to_be_visible()
    expect(page.get_by_text("TLS 配置启用校验",exact=False)).to_be_visible()
    assert not page.get_by_text("平台与渲染后端有差异",exact=False).count()
    assert "1.1.1.1" not in page.get_by_role("region", name="登录前检查").inner_text()
    page.get_by_role("region", name="登录前检查").screenshot(path=str(desktop.ROOT / "target/privacy-ui.png"))
    page.keyboard.press("Meta+,")
    page.locator("aside").get_by_role("button", name="虚拟网卡 TUN", exact=True).click()
    section = page.get_by_role("region", name="全机断线保护（实验性）")
    expect(section).to_be_visible()
    section.get_by_role("button", name="启用保护…").click()
    page.get_by_role("button", name="取消", exact=True).last.click()
    assert page.evaluate("!calls.includes('kill_switch')")
    for label in ("启用保护", "核验规则", "解除保护"):
        section.get_by_role("button", name=label + "…").click()
        page.get_by_role("button", name=label, exact=True).last.click()
        if label == "启用保护":
            expect(section.get_by_text("上次规则核验通过", exact=False)).to_be_visible()
            section.screenshot(path=str(desktop.ROOT / "target/privacy-lab/guard.png"))
    expect(section.get_by_role("button", name="启用保护…")).to_be_visible()
    assert page.evaluate("calls.filter(c=>c==='kill_switch').length===3")
    page.evaluate("localStorage.setItem('nodalroute.language', 'en')")
    page.reload()
    page.locator('aside nav button[aria-keyshortcuts="Meta+5"]').click()
    page.get_by_text("DNS / UDP Leaks", exact=True).first.click()
    expect(page.get_by_role("region", name="Before you sign in")).to_be_visible()
    expect(page.get_by_role("button", name="Copy DNSLeakTest link")).to_be_visible()
    assert not errors, errors
    browser.close()
    print("Privacy checks passed")
