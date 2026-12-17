"""Compare real desktop navigation against identical synthetic IPC in all variants."""
import json
import os
from pathlib import Path
import re
import runpy

from playwright.sync_api import expect, sync_playwright

desktop_page = runpy.run_path(str(Path(__file__).with_name("b5-smoke.py")))["desktop_page"]
ROOT = Path(__file__).resolve().parents[1] / "target/b5-compare"
INIT = """
  window.appUpdate.current = "1.2.0";
  window.clicks = 0;
  addEventListener('click', e => { if (e.isTrusted) clicks++; }, true);
  const invoke = window.__TAURI_INTERNALS__.invoke;
  window.__TAURI_INTERNALS__.invoke = async (cmd, args) => {
    const node = window.nextNode;
    const value = await invoke(cmd, args);
    if (cmd === "probe_target_path" && args.target === "claude" && node)
      value.path.steps.at(-1).tag = node;
    if (cmd === "probe_target_path" && window.unknownNode) value.path.steps = [];
    if (cmd === "probe_target_path" && window.corrupt) {
      if (corrupt.host) value.path.host = corrupt.host;
      else Object.assign(value, corrupt);
    }
    return value;
  };
  window.change = delta => {
    snap = {...snap, ...delta, revision:snap.revision + 1};
    publish("snapshot",snap);
  };
  window.tick = () => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
"""


def compare(browser, layout, engine):
    page, errors = desktop_page(browser, ROOT / layout, INIT)
    overview = page.locator('aside nav button[aria-keyshortcuts="Meta+1"]')
    protection = page.locator('aside nav button[aria-keyshortcuts="Meta+9"]')
    summary = page.locator(".path-summary")
    detail = page.locator("#path-detail")
    claude = detail.get_by_role("button", name="Claude", exact=True)
    retry = detail.locator(".path-retry")
    failure = page.get_by_text("claude.ai · 出口检测超时", exact=False)
    evidence = page.locator("details").filter(has_text="claude.ai")
    results = {}

    def measure(task, expected):
        observed = page.evaluate("""() => [clicks, ...['probe_target_path','chain_preview'].map(
          cmd => calls.filter(c => c === cmd).length)]""")
        assert observed == expected, (task, observed, expected)
        results[task] = observed
        assert page.evaluate("!calls.some(c => ['change_chain','select_proxy','enable_tun','set_exit_protection'].includes(c))")
        page.evaluate("clicks=0; calls.length=0")

    def shot(name):
        page.evaluate("tick()")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        page.screenshot(path=ROOT / f"{engine}-{layout}-{name}.png")

    def visit_guard():
        protection.click()
        expect(failure).to_be_visible()

    def settings():
        page.get_by_role("button", name=re.compile("^偏好设置")).click()
        page.get_by_role("navigation", name="偏好设置").get_by_role("button", name="链式代理").click()
        expect(page.get_by_role("main", name="偏好设置内容")).to_contain_text("Work → Osaka · 原选择 Madrid")

    def back():
        page.get_by_role("button", name="返回应用").click()
        expect(failure).to_be_visible()

    def review():
        evidence.locator("summary").click()
        expect(evidence).to_have_js_property("open", True)
        expect(evidence.get_by_text("上次路径", exact=False)).to_be_visible()
        expect(evidence.get_by_text("独立出口", exact=False)).to_be_visible()
        expect(evidence).to_contain_text("Tokyo")
        expect(evidence).to_contain_text("HTTP 403")
        expect(evidence).to_contain_text("独立出口 · 出口检测超时")
        expect(evidence).to_contain_text("两次请求独立")

    # Warm up only the path. The next observation will be different.
    summary.click()
    claude.click()
    expect(detail).to_contain_text("Tokyo")
    visit_guard()
    measure("initial", [3, 1, 0])
    page.evaluate("window.nextNode='Osaka'")
    expect(failure).to_be_visible()
    measure("reason", [0, 0, 0])
    if layout == "C":
        review()
        expect(evidence).to_contain_text("暂无回看记录")
        expect(evidence).not_to_contain_text("Madrid")
        measure("review", [1, 0, 0])
        evidence.locator("summary").click()
        expect(evidence).to_have_js_property("open", False)
        measure("collapse", [1, 0, 0])
    else:
        overview.click()
        expect(detail).to_be_visible()
        if layout == "A":
            expect(detail).not_to_contain_text("claude.ai")
            claude.click()
            expect(detail).to_contain_text("Osaka")
            expect(detail).not_to_contain_text("Tokyo")
        else:
            expect(detail).to_contain_text("上次检测 · claude.ai")
            expect(detail).to_contain_text("Tokyo")
        shot("review")
        visit_guard()
        measure("review" if layout == "B" else "replacement_only", [2, 0, 0] if layout == "B" else [3, 1, 0])

    # No layout may fetch a recovery record before the editor is opened.
    settings()
    back()
    measure("first_recovery", [3, 0, 1])
    if layout == "C":
        review()
        expect(evidence.get_by_text("Work · 原选择 Madrid", exact=False)).to_be_visible()
        shot("review")
        measure("repeat_recovery", [1, 0, 0])
    else:
        settings()
        back()
        measure("repeat_recovery", [3, 0, 1])

    # A fresh observation is a different goal. Re-seed all layouts.
    overview.click()
    (claude if layout == "A" else retry).click()
    expect(detail).to_contain_text("Osaka")
    visit_guard()
    measure("seed", [3, 1, 0])
    page.evaluate("window.nextNode='Kyoto'")
    overview.click()
    (claude if layout == "A" else retry).click()
    expect(detail).to_contain_text("Kyoto")
    expect(detail).not_to_contain_text("上次检测")
    measure("fresh", [2, 1, 0])

    if layout != "A":
        # Gemini's signed-out page can provide a region. The host must still
        # be identifiable on the initial observation and when revisiting it.
        page.evaluate("window.geminiRegion='SG'")
        detail.get_by_role("button", name="Gemini", exact=True).click()
        expect(detail.locator(".path-caption")).to_contain_text("gemini.google.com · Google 识别地区为新加坡。")
        expect(detail).to_contain_text("当前实例未接管系统代理或 TUN")
        visit_guard()
        overview.click()
        expect(detail.get_by_role("status")).to_contain_text("上次检测 · gemini.google.com")
        expect(detail.locator(".path-caption")).to_contain_text("gemini.google.com · Google 识别地区为新加坡。")
        measure("gemini", [3, 1, 0])
        # A quick hide/show can be batched into a single React render.
        retry.click()
        expect(detail.get_by_role("status")).to_have_count(0)
        expect(detail.locator(".path-caption")).to_contain_text("HTTP 200")
        page.evaluate("""() => {
          Object.defineProperty(document, 'hidden', {value:true,configurable:true});
          document.dispatchEvent(new Event('visibilitychange'));
          delete document.hidden;
          document.dispatchEvent(new Event('visibilitychange'));
        }""")
        expect(detail.get_by_role("status")).to_contain_text("上次检测 · gemini.google.com")
        measure("quick_hide", [1, 1, 0])
        # A previously queued retry may start while the WebView is hidden.
        page.evaluate("""async () => {
          Object.defineProperty(document, 'hidden', {value:true,configurable:true});
          document.dispatchEvent(new Event('visibilitychange'));
          await tick();
          document.querySelector('.path-retry').click();
          await tick();
          delete document.hidden;
          document.dispatchEvent(new Event('visibilitychange'));
        }""")
        expect(detail.get_by_role("status")).to_contain_text("上次检测 · gemini.google.com")
        measure("hidden_retry", [0, 1, 0])
        # A real tab change must cancel pending work, but WebKit hiding the
        # window alone must not discard the user's manual probe.
        for finish_while_hidden in [True, False]:
            page.evaluate("window.deferTarget=true")
            retry.click()
            page.wait_for_function("!!window.finishTarget")
            page.evaluate("""async during => {
              Object.defineProperty(document, 'hidden', {value:true,configurable:true});
              document.dispatchEvent(new Event('visibilitychange'));
              await tick();
              if (during) { finishTarget(); await tick(); }
              delete document.hidden;
              document.dispatchEvent(new Event('visibilitychange'));
              await tick();
              if (!during) finishTarget();
              delete window.finishTarget;
            }""", finish_while_hidden)
            expect(detail.get_by_role("status")).to_contain_text("上次检测 · gemini.google.com")
            expect(detail.locator(".path-caption")).to_contain_text("HTTP 200")
            measure("occluded" if finish_while_hidden else "resumed", [1, 1, 0])
        # Failure, out-of-order completion and navigation during a probe.
        page.evaluate("window.failTarget=true")
        retry.click()
        expect(summary).to_contain_text("检测失败")
        visit_guard()
        overview.click()
        expect(claude).to_have_attribute("aria-pressed", "false")
        page.evaluate("window.failTarget=false; window.deferTarget=true")
        claude.click()
        page.wait_for_function("!!window.finishTarget")
        detail.get_by_role("button", name="GPT", exact=True).click()
        expect(detail).to_contain_text("Seattle")
        page.evaluate("finishTarget(); delete window.finishTarget")
        visit_guard()
        if layout == "C":
            expect(evidence).not_to_contain_text("Seattle")
        overview.click()
        expect(detail).to_contain_text("上次检测 · chatgpt.com")
        expect(detail).to_contain_text("Seattle")
        page.evaluate("window.deferTarget=true")
        claude.click()
        page.wait_for_function("!!window.finishTarget")
        visit_guard()
        page.evaluate("finishTarget(); delete window.finishTarget")
        overview.click()
        expect(claude).to_have_attribute("aria-pressed", "false")
        expect(detail).not_to_contain_text("Seattle")

        # A late completion from a previous visit must not erase a newer check.
        page.evaluate("window.deferTarget=true")
        claude.click()
        page.wait_for_function("!!window.finishTarget")
        visit_guard()
        overview.click()
        detail.get_by_role("button", name="GPT", exact=True).click()
        expect(detail).to_contain_text("Seattle")
        page.evaluate("async () => {finishTarget(); delete window.finishTarget; await tick()}")
        visit_guard()
        overview.click()
        expect(detail).to_contain_text("上次检测 · chatgpt.com")
        expect(detail).to_contain_text("Seattle")

        # Privacy is evaluated again on rendering a saved observation.
        page.evaluate("window.nextNode='Kyoto 192.0.2.17'")
        claude.click()
        expect(detail).to_contain_text("192.0.2.17")
        visit_guard()
        if layout == "C":
            evidence.locator("summary").click()
            expect(evidence.get_by_text("上次路径", exact=False)).to_be_visible()
            expect(evidence).not_to_contain_text("192.0.2.17")
        page.get_by_role("button", name="隐藏公网 IP").click()
        overview.click()
        expect(detail).to_contain_text("上次检测 · claude.ai")
        expect(detail).not_to_contain_text("192.0.2.17")
        expect(detail).to_contain_text("地址已隐藏")
        page.evaluate("window.nextNode='Kyoto'")
        # Returning from preferences is also a revisit. Closing the path,
        # choosing the default or running a direct test deliberately clears it.
        before = page.evaluate("calls.filter(c => c === 'probe_target_path').length")
        retry.click()
        expect(detail).to_contain_text("Kyoto")
        expect(detail.get_by_role("status")).to_have_count(0)
        settings()
        page.get_by_role("button", name="返回应用").click()
        expect(detail.get_by_role("status")).to_contain_text("上次检测 · claude.ai")
        expect(summary).to_contain_text("上次 · Claude")
        assert page.evaluate("calls.filter(c => c === 'probe_target_path').length") == before + 1
        summary.click()
        if layout == "C":
            visit_guard()
            expect(evidence).not_to_contain_text("Kyoto")
            overview.click()
        summary.click()
        expect(claude).to_have_attribute("aria-pressed", "false")
        expect(detail).not_to_contain_text("Kyoto")
        claude.click()
        expect(detail).to_contain_text("Kyoto")
        detail.get_by_role("button", name="直连", exact=True).click()
        expect(detail).to_contain_text("系统路由")
        visit_guard()
        overview.click()
        expect(detail.get_by_role("button", name="默认", exact=True)).to_have_attribute("aria-pressed", "true")
        expect(detail).not_to_contain_text("系统路由")
        claude.click()
        expect(detail).to_contain_text("Kyoto")
        detail.get_by_role("button", name="默认", exact=True).click()
        visit_guard()
        overview.click()
        expect(detail).not_to_contain_text("Kyoto")

        for invalid in [{"host": "api.anthropic.com"}, {"port": 8888}, {"tun_interface": "other"},
                        {"checked_at": "bad"}, {"checked_at": "2099-01-01T00:00:00Z"},
                        {"checked_at": "2001-03-12T07:00:00Z"}, {"checked_at": "0"},
                        {"path": {"host": "claude.ai", "steps": None}}, {"latency_ms": -1},
                        {"instance_id": "another"}, {"route": 1}]:
            page.evaluate("data => window.corrupt=data", invalid)
            claude.click()
            expect(detail).to_contain_text("检测记录不匹配")
            expect(detail).not_to_contain_text("Kyoto")
            visit_guard()
            overview.click()
            expect(claude).to_have_attribute("aria-pressed", "false")
        page.evaluate("window.corrupt=null")

        # A response without a measured node must not invent a node from
        # the target label or the current selector when replayed.
        page.evaluate("window.unknownNode=true")
        claude.click()
        expect(detail).to_contain_text("所用节点未知")
        visit_guard()
        overview.click()
        expect(summary.locator(".path-node > *")).to_have_text(["上次 · Claude", "待确认"])
        expect(detail.get_by_role("list", name="上次访问")).to_be_visible()
        detail.get_by_role("button", name="默认", exact=True).click()
        page.evaluate("window.unknownNode=false")

        # The intermediate relay cannot stand in for an unresolved final group.
        page.evaluate("""window.corrupt={path:{host:'claude.ai',country_code:null,
          steps:[{kind:'proxy',tag:'Midway'},{kind:'group',tag:'Unresolved'}]}}""")
        claude.click()
        expect(detail).to_contain_text("所用节点未知")
        visit_guard()
        overview.click()
        expect(summary.locator(".path-node > *")).to_have_text(["上次 · Claude", "待确认"])
        detail.get_by_role("button", name="默认", exact=True).click()

        # Mock TUN metadata only. Missing controller evidence is ambiguous.
        page.evaluate("""async () => {
          window.corrupt = {tun_interface:'utun8'};
          change({tun_proxy_ready:true,tun:{status:'active',pid:9,profile_id:'p0',
            interface_name:'utun8',mixed_port:7891,stack:'mixed'}});
          await tick();
        }""")
        detail.get_by_role("button", name="直连", exact=True).click()
        expect(detail).to_contain_text("utun8")
        expect(detail).to_contain_text("所用节点未知")
        expect(summary).not_to_contain_text("系统直连")
        expect(detail).not_to_contain_text("本次请求由 TUN 接管")
        page.evaluate("window.corrupt={tun_interface:'other'}")
        retry.click()
        expect(detail).to_contain_text("检测记录不匹配")
        page.evaluate("""async () => {
          window.corrupt=null;
          change({tun_proxy_ready:false,tun:{status:'disabled'}});
          await tick();
        }""")

        # Every transition must invalidate the previous observation.
        for change in [
            "change({active_profile_id:'p1'}); await tick(); change({active_profile_id:'p0'})",
            "change({routing_mode:'global'})",
            "change({kernel:{...snap.kernel,pid:101}})",
            "change({kernel:{...snap.kernel,mixed_port:8888}}); await tick(); change({kernel:{...snap.kernel,mixed_port:7891}})",
            "publish('eval-state', window.latestEval = {...latestEval, revision:11, route:3})",
            "change({instance_id:'restarted'})",
        ]:
            claude.click()
            expect(detail).to_contain_text("Kyoto")
            protection.click()
            expect(page.get_by_role("heading", name="服务范围")).to_be_visible()
            if layout == "C":
                expect(evidence).to_contain_text("Kyoto")
            page.evaluate("async () => { " + change + "; await tick(); }")
            if layout == "C":
                expect(page.locator("details").filter(has_text="Kyoto")).to_have_count(0)
            overview.click()
            expect(claude).to_have_attribute("aria-pressed", "false")
            expect(detail).not_to_contain_text("Kyoto")
        # Reload into a small English desktop. Check keyboard-only replay,
        # then ensure a reload with an actual saved result discards it.
        page.set_viewport_size({"width": 880, "height": 600})
        page.emulate_media(color_scheme="dark")
        page.evaluate("localStorage.setItem('nodalroute.language','en')")
        page.reload()
        summary.press("Enter")
        claude.press("Enter")
        expect(detail).to_contain_text("Tokyo")
        protection.press("Enter")
        expect(protection).to_have_attribute("aria-current", "page")
        if layout == "C":
            evidence.locator("summary").press("Enter")
            expect(evidence.get_by_text("Previous path", exact=False)).to_be_visible()
            shot("narrow")
            results["evidence_fits"] = evidence.evaluate("el => el.getBoundingClientRect().bottom <= innerHeight")
        overview.press("Enter")
        expect(detail.get_by_role("status")).to_contain_text("Previous check")
        if layout == "B":
            shot("narrow")
            results["evidence_fits"] = detail.evaluate("el => el.getBoundingClientRect().bottom <= innerHeight")
            assert results["evidence_fits"]
        page.reload()
        summary.press("Enter")
        expect(claude).to_have_attribute("aria-pressed", "false")
        expect(detail).not_to_contain_text("claude.ai")
        assert page.evaluate("!calls.includes('probe_target_path')")
    assert not errors, errors
    print(layout, json.dumps(results), flush=True)
    page.close()


if __name__ == "__main__":
    engine = os.environ.get("BROWSER", "chromium")
    with sync_playwright() as pw:
        browser = pw[engine].launch()
        try:
            for layout in ["B", "A", "C"]:
                compare(browser, layout, engine)
        finally:
            browser.close()
