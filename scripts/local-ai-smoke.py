"""Exercise the desktop AI flow with synthetic IPC. All remote requests are denied."""
import os
from pathlib import Path
import runpy

from playwright.sync_api import expect, sync_playwright

desktop = runpy.run_path(str(Path(__file__).with_name("desktop-smoke.py")))
mock = desktop["MOCK"] + desktop["ACTIVITY"] + r"""
const invokeAIBase = window.__TAURI_INTERNALS__.invoke;
const state = { disabled:false, clients:[], sessions:[], pending:[], recent:[],
  executable:"/Applications/NodalRoute.app/Contents/MacOS/nodalroute-desktop" };
window.testPrompt = p => {state.pending.unshift(p); publish("ai-access");};
window.testSessions = sessions => {state.sessions=sessions; publish("ai-access");};
window.testRecent = j => {state.recent = j; publish("ai-access");};
Object.defineProperty(navigator, "clipboard", {value:{writeText:async text => {
  if(window.blockClipboard) throw new Error("clipboard denied");
  window.copied=text;
}}});
window.__TAURI_INTERNALS__.invoke = async (cmd, arg) => {
  if(cmd === "show_main_window") return;
  if(cmd === "export_redacted_diagnostics") return {test:"redacted-report"};
  if(cmd !== "local_ai_access") return invokeAIBase(cmd, arg);
  if(arg.action === "prepare_copy") state.url = "http://127.0.0.1:32001/v1/ai";
  if(arg.action === "copy") window.pairingAddress = arg.item;
  if(arg.action === "register") {
    if(arg.item === "error") throw "storage";
    state.clients.push({name:arg.item,id:"fixture",bound:false,checks:arg.checks,proposals:arg.proposals});
  }
  if(arg.action === "revoke") state.sessions = state.sessions.filter(g=>g.id!==arg.item);
  if(["allow","deny"].includes(arg.action)) {window.decision=arg; state.pending=state.pending.filter(r=>r.id!==arg.item);}
  if(arg.action !== "status") publish("ai-access");
  return structuredClone(state);
};
"""
with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=os.getenv("CHROMIUM"))
    page = browser.new_page(viewport={"width": 880, "height": 600})
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.route("**/*", desktop["serve"])
    page.add_init_script(mock)
    page.set_default_timeout(5000)
    page.goto("https://app.test/?activity")
    expect(page.get_by_text("全局概览", exact=True).first).to_be_visible()
    page.keyboard.press("Meta+7")
    page.locator(".act-tabs").get_by_role("button", name="网络医生").click()
    copy_ai = page.get_by_role("button", name="复制给 AI")
    page.evaluate("window.blockClipboard = true")
    copy_ai.click()
    expect(page.get_by_text("无法写入剪贴板", exact=False).first).to_be_visible()
    assert page.evaluate("window.pairingAddress === undefined")
    page.evaluate("window.blockClipboard = false")
    copy_ai.click()
    page.wait_for_function("window.copied === 'http://127.0.0.1:32001/v1/ai' && window.pairingAddress === window.copied")
    page.evaluate("testPrompt({kind:'pair',code:'123456',id:'pending'})")
    dialog = page.get_by_role("dialog")
    expect(dialog.get_by_text("123456")).to_be_visible()
    dialog.get_by_role("button", name="允许", exact=True).click()
    page.wait_for_function("decision.action === 'allow'")
    page.evaluate("""testPrompt({kind:'review',name:'Codex',id:'proposal',
        info:{action:'select_node',target:'claude.ai',control:'chatgpt.com',shared:['claude.ai']},
        diff:{scope:'Choice',from:'A',to:'B'}})""")
    expect(dialog.get_by_text("Choice", exact=True)).to_be_visible()
    # A newly arrived pair must not displace the change being reviewed.
    page.evaluate("testPrompt({kind:'pair',code:'654321',id:'later'})")
    page.evaluate("new Promise(done => requestAnimationFrame(() => requestAnimationFrame(() => done(true))))")
    expect(dialog.get_by_text("Choice", exact=True)).to_be_visible()
    dialog.get_by_role("button", name="拒绝", exact=True).click()
    page.wait_for_function("decision.action === 'deny' && decision.item === 'proposal'")
    expect(dialog.get_by_text("654321")).to_be_visible()
    page.keyboard.press("Escape")
    page.wait_for_function("decision.action === 'deny' && decision.item === 'later'")
    page.evaluate("""testRecent([{id:'verify',status:'retry',result:{
        target:'claude.ai',retry_until:new Date(Date.now()+45000).toISOString()}}])""")
    expect(page.get_by_text("重试截止时间", exact=False)).to_be_visible()
    page.evaluate("testRecent([])")
    expect(page.get_by_text("重试截止时间", exact=False)).to_have_count(0)
    page.keyboard.press("Meta+,")
    page.get_by_role("button", name="通用设置", exact=True).click()
    search = page.get_by_role("searchbox", name="搜索设置")
    for query in ("MCP", "本地 AI", "AI 接入", "Antigravity"):
        search.fill(query)
        expect(page.get_by_role("region", name="AI 接入")).to_be_in_viewport()
        expect(page.get_by_role("button", name="登记客户端")).to_be_in_viewport()
        search.press("Enter")
        expect(page.get_by_role("button", name="登记客户端")).to_be_in_viewport()
    page.get_by_role("button", name="预览报告").click()
    expect(dialog.get_by_text("redacted-report", exact=False)).to_be_visible()
    assert "redacted-report" not in page.evaluate("copied")
    dialog.get_by_role("button", name="复制报告", exact=True).click()
    page.wait_for_function("copied.includes('redacted-report')")
    expect(page.get_by_text("联网检测和修复均需在本机逐次确认", exact=False)).to_be_visible()
    page.evaluate("publish('snapshot',{...snap,revision:snap.revision+1,tun:{status:'active'},tun_proxy_ready:true})")
    expect(page.get_by_text("当前 TUN 状态下可读取诊断", exact=False)).to_be_visible()
    page.evaluate("publish('snapshot',{...snap,revision:snap.revision+2,kernel_ready:false})")
    expect(page.get_by_text("内核未就绪，仍可读取诊断", exact=False)).to_be_visible()
    page.evaluate("testSessions([{id:'temporary',seconds:90,checks:false,proposals:false,awaiting_exchange:true}])")
    waiting = page.get_by_text("已允许，等待助手领取会话", exact=False)
    expect(waiting).to_contain_text("读取诊断")
    expect(waiting).not_to_contain_text("提交修复建议")
    page.get_by_role("button", name="撤销授权", exact=True).click()
    expect(waiting).to_have_count(0)
    page.get_by_role("button", name="登记客户端").click()
    name = dialog.get_by_role("textbox", name="客户端名称")
    expect(name).to_be_focused()
    name.fill("error")
    dialog.get_by_role("button", name="登记", exact=True).click()
    expect(dialog.get_by_role("alert")).to_contain_text("无法保存授权设置")
    name.fill("Codex")
    dialog.get_by_role("checkbox").first.uncheck()
    expect(dialog.get_by_role("checkbox").last).not_to_be_checked()
    dialog.get_by_role("button", name="登记", exact=True).click()
    expect(page.get_by_text("复制配置到客户端", exact=False)).to_contain_text("读取诊断")
    expect(page.get_by_text("复制配置到客户端", exact=False)).not_to_contain_text("申请联网检测")
    page.get_by_role("button", name="复制配置", exact=True).click()
    page.wait_for_function("copied.includes('[mcp_servers.nodalroute]') && copied.includes('--mcp')")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    assert not errors, errors
    print("Local AI desktop smoke passed")
    browser.close()
