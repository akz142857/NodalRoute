// Only connect to the disposable local WebView2 instance created by test-windows.ps1.
import assert from "node:assert/strict";
import { setTimeout as wait } from "node:timers/promises";
import { once } from "node:events";

const [, , port, version] = process.argv;
assert.equal(process.env.GITHUB_ACTIONS, "true");
assert.match(port, /^\d+$/);
const base = "127.0.0.1:" + port;
let last = "";
function progress(data) {
  const status = JSON.stringify(data);
  if (status !== last) console.log("WebView2", status);
  last = status;
}
const timeout = setTimeout(() => { throw new Error("Timed out waiting for NodalRoute: " + last); }, 45000);
let verified = false;
let announced = false;
while (!verified) {
  await wait(500);
  const pages = await fetch("http://" + base + "/json/list").then(r => r.json()).catch(() => []);
  const page = pages.find(p => p.type === "page" && new URL(p.url).hostname === "tauri.localhost" && !p.url.includes("window=tray"));
  if (!page) { progress(pages.map(p => [p.type, p.url])); continue; }
  if (!announced) { console.log("Inspecting WebView2 page", page.url); announced = true; }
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
        if (!document.querySelector("nav button") || !window.__TAURI_INTERNALS__) {
          return { url: location.href, title: document.title, root: document.body.innerText.slice(0, 90),
            elements: document.querySelectorAll("*").length, ipc: !!window.__TAURI_INTERNALS__ };
        }
        const invoke = (key) => Promise.race([
          window.__TAURI_INTERNALS__.invoke(key),
          new Promise((_, reject) => setTimeout(() => reject(new Error("IPC timeout " + key)), 12000))
        ]);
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
  assert.ok(!reply.error && !reply.result.exceptionDetails, JSON.stringify(reply.error ?? reply.result.exceptionDetails));
  const value = reply.result.result.value;
  progress(value);
  if (value == null || !value.proxy) continue;
  assert.deepEqual(value, { version, platform: "Windows", startupCheck: false, control: true, proxy: true, tun: false });
  verified = true;
}
clearTimeout(timeout);
console.log("Verified rendered Windows controls, WinINet and WebView2 IPC on version", version);
