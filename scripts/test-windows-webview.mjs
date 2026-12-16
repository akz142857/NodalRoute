// Only connect to the disposable local WebView2 instance created by test-windows.ps1.
import assert from "node:assert/strict";
import { setTimeout as wait } from "node:timers/promises";
import { once } from "node:events";

const [, , port, version] = process.argv;
assert.equal(process.env.GITHUB_ACTIONS, "true");
assert.match(port, /^\d+$/);
const base = "127.0.0.1:" + port;
const timeout = setTimeout(() => { throw new Error("Timed out waiting for the NodalRoute main WebView"); }, 45000);
let verified = false;
while (!verified) {
  await wait(500);
  const pages = await fetch("http://" + base + "/json/list").then(r => r.json()).catch(() => []);
  const page = pages.find(p => p.type === "page" && /^https?:\/\/tauri\.localhost\//.test(p.url) && !p.url.includes("window=tray"));
  if (!page) continue;
  const address = new URL(page.webSocketDebuggerUrl);
  assert.equal(address.host, base);
  const socket = new WebSocket(address);
  await once(socket, "open");
  const receive = once(socket, "message");
  socket.send(JSON.stringify({
    id: 1,
    method: "Runtime.evaluate",
    params: {
      awaitPromise: true,
      returnByValue: true,
      expression: `(async () => {
        if (!document.querySelector("nav button") || !window.__TAURI_INTERNALS__) return null;
        const invoke = window.__TAURI_INTERNALS__.invoke;
        const state = await invoke("app_update_status");
        const settings = await invoke("get_settings");
        const services = await invoke("list_network_services");
        return {
          version: state.current, platform: services[0]?.service_name,
          startupCheck: settings.check_app_updates_on_startup,
          control: !!document.querySelector('nav button[aria-keyshortcuts="Control+1"]'),
          proxy: !!document.querySelector('[role=switch][aria-label*="Windows"]'),
          tun: !!document.querySelector('[role=switch][aria-label*="TUN"]')
        };
      })()`
    }
  }));
  const [event] = await receive;
  socket.close();
  const reply = JSON.parse(event.data);
  assert.ok(!reply.error && !reply.result.exceptionDetails, "WebView2 IPC failed");
  const value = reply.result.result.value;
  if (value == null || !value.proxy) continue;
  assert.deepEqual(value, { version, platform: "Windows", startupCheck: false, control: true, proxy: true, tun: false });
  verified = true;
}
clearTimeout(timeout);
console.log("Verified rendered Windows controls, WinINet and WebView2 IPC on version", version);
