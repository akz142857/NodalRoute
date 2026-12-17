"""Exercise disposable B5 exports and optionally compare the built desktop UI."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
STUDY = ROOT / "apps/desktop/tests/b5"


def desktop_page(browser, dist, init=""):
    # Reuse desktop-smoke's local file server and fake IPC. Never launch Tauri.
    spec = importlib.util.spec_from_file_location("desktop_smoke", ROOT / "scripts/desktop-smoke.py")
    desktop = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(desktop)
    desktop.DIST = dist.resolve()
    assert (desktop.DIST / "index.html").is_file()
    page = browser.new_page(viewport={"width": 1080, "height": 840}, service_workers="block")
    page.set_default_timeout(5000)
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.route("**/*", desktop.serve)
    page.add_init_script(desktop.MOCK + desktop.ACTIVITY + """
      snap = {...snap, instance_id:"b5", revision:2, kernel_ready:true,
        kernel:{status:"running",profile_id:"p0",pid:42,mixed_port:7891,kernel_version:"v1",started_at:"now"}};
      const at = new Date().toISOString();
      window.latestEval = {instance_id:"b5",route:2,revision:10,running:false,interval_mins:0,report:{
        generated_at:at,via_proxy:true,services:[{id:"claude",exit_ip:null,endpoints:[],
          exit_trace:{host:"claude.ai",checked_at:at,error:"timeout"}}]}};
      window.chainRecovery = {profile:"p0", group:"Work", landing:"Osaka",
        previous:"Madrid", expected:"Osaka", current:null, state:"changed"};
    """ + init)
    page.goto("https://app.test/")
    return page, errors


def desktop_baseline(browser, dist, baseline_a):
    page, errors = desktop_page(browser, dist)
    protection = page.locator('aside nav button[aria-keyshortcuts="Meta+9"]')
    overview = page.locator('aside nav button[aria-keyshortcuts="Meta+1"]')
    protection.click()
    failure = page.get_by_text("claude.ai · 出口检测超时", exact=False)
    expect(failure).to_be_visible()
    assert page.evaluate("!calls.includes('probe_target_path')")

    def check_path(count):
        overview.click()
        summary = page.locator(".path-summary")
        expect(summary).to_be_visible()
        if summary.get_attribute("aria-expanded") == "false":
            summary.click()
        detail = page.locator("#path-detail")
        if count == 2 and not baseline_a:
            expect(detail.get_by_role("status")).to_contain_text("上次检测 · claude.ai")
            assert page.evaluate("calls.filter(c => c === 'probe_target_path').length") == 1
            detail.locator(".path-retry").click()
            expect(detail.get_by_role("status")).to_have_count(0)
        else:
            expect(detail).not_to_contain_text("claude.ai")
            detail.get_by_role("button", name="Claude", exact=True).click()
        expect(detail).to_contain_text("claude.ai")
        expect(detail).to_contain_text("Tokyo")
        expect(detail).to_contain_text("HTTP 403")
        assert page.evaluate("calls.filter(c => c === 'probe_target_path').length") == count

    check_path(1)
    protection.click()
    expect(failure).to_be_visible()
    check_path(2)
    protection.click()
    expect(failure).to_be_visible()
    page.get_by_role("button", name=re.compile("^偏好设置")).click()
    page.get_by_role("navigation", name="偏好设置").get_by_role("button", name="链式代理").click()
    settings = page.get_by_role("main", name="偏好设置内容")
    expect(settings).to_contain_text("Work → Osaka · 原选择 Madrid")
    settings.get_by_role("button", name="保留当前状态").click()
    expect(page.get_by_role("dialog")).to_contain_text("不会重新写入或切组")
    page.keyboard.press("Escape")
    expect(page.get_by_role("dialog")).to_have_count(0)
    assert page.evaluate("!calls.some(c => ['change_chain','select_proxy','enable_tun','set_exit_protection'].includes(c))")
    assert not errors, errors
    page.close()
    print("Desktop mock: existing failure message, 2 explicit path probes across visits, recovery preview only")


def exercise(page, folder, slot):
    narrow = slot % 2 == 0
    page.set_viewport_size({"width": 390 if narrow else 1080, "height": 780})
    page.emulate_media(color_scheme="dark" if narrow else "light")
    page.goto((folder / f"{slot:02}.html").as_uri())
    page.get_by_role("button", name="开始试做").click()
    for index, answer in enumerate([1, 1, 2, 0, 2, 1]):
        page.get_by_text(f"任务 {index + 1} / 6").wait_for()
        tabs = page.locator("nav button")
        split = (slot + index) % 2 == 1
        assert tabs.count() == (3 if split else 0)
        if split:
            tabs.nth([1, 0, 2][index % 3]).click()
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        if slot == 3 and index == 0:
            page.evaluate("""() => {
              Object.defineProperty(document,'hidden',{value:true,configurable:true});
              document.dispatchEvent(new Event('visibilitychange'));
              delete document.hidden;
            }""")
        page.locator("main > button").nth(3 if slot == 4 else answer).click()
    page.get_by_role("button", name="都可以").click()
    scores = page.locator("h2").all_inner_texts()
    assert len(scores) == 2 and all(("0 / 3" if slot == 4 else "3 / 3") in s for s in scores)
    with page.expect_download() as event:
        page.get_by_role("button", name="保存匿名结果").click()
    assert event.value.suggested_filename == f"nodalroute-b5-{slot:02}.json"
    path = folder / f"synthetic-{slot}.json"
    event.value.save_as(path)
    data = json.loads(path.read_text())
    assert data["slot"] == slot and len(data["rows"]) == 6 and data["preference"] == "same"
    assert sum(row["switches"] for row in data["rows"]) == 2
    assert data["rows"][0]["hidden"] == (slot == 3)
    assert all((r["answer"] is None) == (slot == 4) for r in data["rows"])
    page.get_by_role("button", name="清除本页结果").click()
    assert page.locator("h2").count() == 0
    return path


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--desktop-dist", type=Path, help="also check the built desktop UI with fake IPC")
    parser.add_argument("--baseline-a", action="store_true", help="expect the A experiment to reset on navigation")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp, sync_playwright() as pw:
        folder = Path(tmp).resolve()
        subprocess.run(["node", STUDY / "render.mjs", "--pack", folder], check=True)
        engine = os.environ.get("BROWSER", "chromium")
        browser = pw[engine].launch()
        errors = []
        requests = []
        try:
            if args.desktop_dist:
                desktop_baseline(browser, args.desktop_dist, args.baseline_a)
            page = browser.new_page(accept_downloads=True)
            page.set_default_timeout(4500)
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.on("request", lambda req: requests.append(req.url.split(":")[0]))
            files = [exercise(page, folder, slot) for slot in range(1, 13)]
            assert not errors, errors
            assert set(requests) <= {"file", "blob"}, requests
            result = json.loads(subprocess.check_output(["node", STUDY / "analyze.mjs", *files]))
            assert result["complete"] == 12
            assert result["overall"]["pairedTiming"]["pairs"] == 32
            assert result["overall"]["B"]["skipped"] == 3
            for task, stats in result["byTask"].items():
                first = stats["byFirstLayout"]
                assert first["A"]["A"]["attempts"] == first["B"]["A"]["attempts"] == 6
                # Slot 3 was interrupted only on path. Slot 4 skipped all tasks.
                assert first["A"]["pairedTiming"]["pairs"] == (6 if task == "recovery" else 5)
                assert first["B"]["pairedTiming"]["pairs"] == (6 if task == "sample" else 5)
            print(f"{engine}: 12 synthetic packs passed, exports verified offline")
        finally:
            browser.close()
