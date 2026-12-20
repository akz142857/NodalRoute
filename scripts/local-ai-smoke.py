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
window.testPrompt = p => {state.pending = [p]; publish("ai-access");};
window.testRecent = j => {state.recent = j; publish("ai-access");};
Object.defineProperty(navigator, "clipboard", {value:{writeText:async text => {window.copied=text;}}});
window.__TAURI_INTERNALS__.invoke = async (cmd, arg) => {
  if(cmd === "show_main_window") return;
  if(cmd === "export_redacted_diagnostics") return {test:"redacted-report"};
  if(cmd !== "local_ai_access") return invokeAIBase(cmd, arg);
  if(arg.action === "copy") state.url = "http://127.0.0.1:32001/v1/ai";
  if(arg.action === "register") state.clients.push({name:arg.item,id:"fixture",bound:false});
  if(["allow","deny"].includes(arg.action)) {window.decision=arg; state.pending=[];}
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
    page.get_by_role("button", name="复制给 AI").click()
    page.wait_for_function("window.copied === 'http://127.0.0.1:32001/v1/ai'")
    page.evaluate("testPrompt({kind:'pair',code:'123456',id:'pending'})")
    dialog = page.get_by_role("dialog")
    expect(dialog.get_by_text("123456")).to_be_visible()
    dialog.get_by_role("button", name="允许", exact=True).click()
    page.wait_for_function("decision.action === 'allow'")
    page.evaluate("""testPrompt({kind:'review',name:'Codex',id:'proposal',
        info:{action:'select_node',target:'claude.ai',control:'chatgpt.com',shared:['claude.ai']},
        diff:{scope:'Choice',from:'A',to:'B'}})""")
    expect(dialog.get_by_text("Choice", exact=True)).to_be_visible()
    dialog.get_by_role("button", name="拒绝", exact=True).click()
    page.wait_for_function("decision.action === 'deny'")
    page.evaluate("""testRecent([{id:'verify',status:'retry',result:{
        target:'claude.ai',retry_until:new Date(Date.now()+45000).toISOString()}}])""")
    expect(page.get_by_text("重试截止时间", exact=False)).to_be_visible()
    page.evaluate("testRecent([])")
    expect(page.get_by_text("重试截止时间", exact=False)).to_have_count(0)
    page.keyboard.press("Meta+,")
    page.get_by_role("button", name="通用设置", exact=True).click()
    page.get_by_role("button", name="预览报告").click()
    expect(dialog.get_by_text("redacted-report", exact=False)).to_be_visible()
    assert "redacted-report" not in page.evaluate("copied")
    dialog.get_by_role("button", name="复制报告", exact=True).click()
    page.wait_for_function("copied.includes('redacted-report')")
    page.get_by_role("button", name="登记客户端").click()
    dialog.get_by_role("button", name="登记", exact=True).click()
    page.get_by_role("button", name="复制配置", exact=True).click()
    page.wait_for_function("copied.includes('[mcp_servers.nodalroute]') && copied.includes('--mcp')")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    assert not errors, errors
    print("Local AI desktop smoke passed")
    browser.close()
