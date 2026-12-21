"""Run against the built desktop UI. Only the IPC boundary is simulated."""
from pathlib import Path
import os
import runpy
import sys

from playwright.sync_api import sync_playwright, expect

desktop = runpy.run_path(str(Path(__file__).with_name("desktop-smoke.py")))
MOCK = desktop["MOCK"] + r"""
const ipc = window.__TAURI_INTERNALS__;
const base = ipc.invoke;
let seq = 0;
window.actions = [];
window.outcome = 'available';
window.inspection = {tcp:true,status:'busy',ticket:'first',owners:[
  {application:'Clash Verge',process:'verge-mihomo',pid:38271,address:'127.0.0.1:7890'}]};
ipc.invoke = async (cmd,arg) => {
  if(cmd==='start_profile' || cmd==='enable_tun'){
    actions.push([cmd,arg]);
    if(!window.free){
      let error={stage:'mixed_port_in_use',message:'混合代理端口 7890（TCP）已被占用。请关闭占用该端口的程序后重试，或在连接选项中手动更改端口。',
        port_conflict:{id:'request'+(++seq),profile_id:'p0',tun:cmd==='enable_tun',port:7890,tcp:true,allow_lan:false}};
      snap={...snap,revision:snap.revision+1,last_error:error};
      publish('snapshot',snap);
      throw {...error,stage:'MixedPortInUse'};
    }
    return window.snap={...snap,revision:snap.revision+1,last_error:null,kernel_ready:true,
      kernel:{status:'running',pid:84,mixed_port:7890,started_at:'t',kernel_version:'1.14.9'}};
  }
  if(cmd==='enable_system_proxy') actions.push([cmd,arg]);
  if(cmd==='inspect_port_conflict') return structuredClone(inspection);
  if(cmd==='release_port_conflict'){
    actions.push([cmd,arg]);
    if(outcome==='force' && !arg.force) return {...inspection,status:'force',ticket:'second'};
    if(outcome==='changed') return {...inspection,status:'changed',ticket:null};
    window.free=true;
    return {status:'available',owners:[],ticket:null};
  }
  return base(cmd,arg);
};
"""


def exercise(page, out):
    def start(tun=False):
        page.goto("https://app.test/?pins")
        if tun:
            page.get_by_role("switch", name="TUN 虚拟网卡增强").click()
        else:
            button("启动代理").click()
        expect(dialog).to_contain_text("verge-mihomo")

    def capture(name):
        if out:
            box = dialog.bounding_box()
            bounds = {k: round(v + (96 if k in ("width","height") else -48)) for k,v in box.items()}
            page.screenshot(path=out / (name + ".png"), clip=bounds, animations="disabled")

    def button(name):
        return page.get_by_role("button", name=name, exact=True)

    dialog = page.get_by_role("dialog")
    page.goto("https://app.test/?pins")
    expect(button("启动代理")).to_be_visible()
    page.evaluate("""publish('snapshot', {...snap, revision:snap.revision+1,
      kernel:{status:'waiting_for_port',port:7890}, kernel_ready:false, last_error:null})""")
    expect(page.get_by_text("正在等待端口 7890 释放", exact=True).first).to_be_visible()
    expect(page.get_by_text("端口可用后会自动重试", exact=False).first).to_be_visible()
    expect(button("启动代理")).to_have_count(0)
    expect(dialog).to_have_count(0)
    if out:
        page.locator(".overview-hero").first.screenshot(path=out / "port-wait.png", animations="disabled", scale="css")
    page.keyboard.press("Meta+2")
    expect(page.get_by_role("status").filter(has_text="正在等待端口 7890 释放")).to_be_visible()
    expect(button("启动代理")).to_have_count(0)
    page.keyboard.press("Meta+3")
    expect(button("启用配置 线路 1")).to_be_disabled()
    page.keyboard.press("Meta+1")
    page.evaluate("""publish('snapshot', {...snap, revision:snap.revision+2, last_error:null,
      kernel:{status:'running',pid:84,mixed_port:7890,started_at:'t',kernel_version:'1.14.9'},
      kernel_ready:true, traffic_routed:true,
      system_proxy:{status:'active',mixed_port:7890,services:['Wi-Fi']}})""")
    expect(button("停止")).to_be_visible()
    expect(page.get_by_text("正在等待端口 7890 释放", exact=True)).to_have_count(0)
    expect(dialog).to_have_count(0)
    assert not page.evaluate("actions")
    start()
    expect(dialog).to_contain_text("PID 38271")
    expect(dialog).to_contain_text("127.0.0.1:7890")
    capture("port-conflict")
    button("释放并接管").click()
    expect(button("取消")).to_be_focused()
    capture("port-confirm")
    page.keyboard.press("Escape")
    expect(button("释放并接管")).to_be_visible()
    button("取消").click()
    assert len(page.evaluate("actions")) == 1
    button("处理冲突").click()
    button("释放并接管").click()
    button("确认接管").click()
    expect(dialog).to_have_count(0)
    page.wait_for_function("actions.length===4")
    actions = page.evaluate("actions")
    assert [a[0] for a in actions] == ["start_profile","release_port_conflict","start_profile","enable_system_proxy"]
    assert actions[1][1] == {"ticket":"first","request":"request1","force":False}
    assert actions[2] == actions[0]
    start(True)
    page.evaluate("outcome='force'")
    button("释放并接管").click()
    button("确认接管").click()
    expect(button("强制终止…")).to_be_visible()
    capture("port-timeout")
    button("强制终止…").click()
    expect(dialog).to_contain_text("未保存")
    capture("port-force")
    assert len(page.evaluate("actions")) == 2
    button("确认强制终止").click()
    page.wait_for_function("actions.length===4")
    actions = page.evaluate("actions")
    assert actions[2][1] == {"ticket":"second","request":"request1","force":True}
    assert actions[3][0] == "enable_tun"
    start()
    page.evaluate("outcome='changed'")
    button("释放并接管").click()
    button("确认接管").click()
    expect(dialog).to_contain_text("占用情况已变化")
    expect(button("释放并接管")).to_be_disabled()
    for state in ("protected", "unknown"):
        page.evaluate("(status)=>{inspection={status,owners:[],ticket:null}}",state)
        button("重新检测").click()
        expect(button("释放并接管")).to_be_disabled()
    assert len(page.evaluate("actions")) == 2
    button("修改端口").click()
    expect(page.get_by_role("spinbutton",name="混合端口")).to_be_visible()


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv)>1 else None
    if out:
        out.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as pw:
        browser = pw[os.environ.get("BROWSER", "chromium")].launch()
        page = browser.new_page(viewport={"width": 1080,"height": 820}, device_scale_factor=2)
        page.set_default_timeout(4500)
        page.route("**/*", desktop["serve"])
        page.add_init_script(MOCK)
        errors = []
        page.on("pageerror",lambda e: errors.append(str(e)))
        try:
            exercise(page,out)
            assert not errors,errors
            print("Port conflict UI passed")
        finally:
            if errors:
                print(errors)
            browser.close()
