import { invoke, isTauri } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { useSyncExternalStore } from "react";
import { english } from "./en";

type Appearance = "system" | "light" | "dark";
type Language = "zh-CN" | "en";
const appearanceKey = "nodalroute.appearance";
const languageKey = "nodalroute.language";
const system = window.matchMedia("(prefers-color-scheme: dark)");
const listeners = new Set<() => void>();
let nativeDark: boolean | undefined;
let appearance: Appearance = "system";
let language: Language = "zh-CN";

function subscribe(notify: () => void) {
  listeners.add(notify);
  return () => { listeners.delete(notify); };
}

export function useLanguage() {
  return useSyncExternalStore(subscribe, () => language);
}

export function useAppearance() {
  return useSyncExternalStore(subscribe, () => appearance);
}

// Only authored UI strings enter this catalog. Interpolate values after lookup
// so names, addresses and source text remain unchanged in either language.
export function tr(key: keyof typeof english, ...values: unknown[]): string {
  const message = language === "en" ? english[key] : key;
  return values.length ? message.replace(/\{(\d+)\}/g, (_, i) => String(values[Number(i)])) : message;
}

// Only use on known status fields from the core, never on user content.
export function statusLabel(value: string): string {
  if (!value || language !== "en") return value;
  if (Object.hasOwn(english, value)) return english[value as keyof typeof english];
  const parts = value.match(/^(机房|住宅|代理) \/ (.+)$/);
  if (parts) return tr(parts[1] as "机房" | "住宅" | "代理") + " / " + parts[2];
  const conflict = value.match(/^检测到 (\d+) 项外部修改冲突$/);
  if (conflict) return conflict[1] + " external proxy changes";
  const active = value.match(/^虚拟网卡 (.+) 活跃$/);
  if (active) return "Active interface " + active[1];
  return value.replace(/^存在非 NodalRoute 代理: /, "Other proxies · ")
    .replace(/^系统存在其他 utun: /, "Other utun interfaces · ")
    .replace(/^优秀 · (.+)非常纯净$/, "Excellent · $1")
    .replace(/^良好 · (.+)稳定可用$/, "Good · $1");
}

function applyTheme() {
  const dark = appearance === "dark" || (appearance === "system" && (nativeDark ?? system.matches));
  document.documentElement.classList.toggle("dark", dark);
}

function apply(theme: string | null, locale: string | null, initial = false) {
  const nextTheme = theme === "dark" || theme === "light" ? theme : "system";
  const nextLocale = locale === "en" ? "en" : "zh-CN";
  if (!initial && appearance === nextTheme && language === nextLocale) return;
  appearance = nextTheme;
  language = nextLocale;
  document.documentElement.lang = language;
  applyTheme();
  for (const notify of listeners) notify();
  if (isTauri() && new URLSearchParams(location.search).get("window") !== "tray") {
    void invoke("set_interface_preferences", { appearance, english: language === "en" })
      .catch(error => console.warn("Unable to update native appearance", error));
  }
}

function restore(initial = false) {
  try {
    apply(localStorage.getItem(appearanceKey), localStorage.getItem(languageKey), initial);
  } catch {
    if (initial) apply(null, null, true);
  }
}

function update(key: string, value: string) {
  try {
    localStorage.setItem(key, value);
  } catch {
    // Storage may be unavailable. Keep the selection for this window.
  }
  apply(key === appearanceKey ? value : appearance, key === languageKey ? value : language);
}

export function setAppearance(value: string) { update(appearanceKey, value); }
export function setLanguage(value: string) { update(languageKey, value); }

export function initializeInterface() {
  if (isTauri()) {
    void listen<boolean>("nodalroute://system-dark", ({ payload }) => {
      nativeDark = payload;
      applyTheme();
    }).catch(error => console.warn("Using WebView color scheme", error));
  }
  restore(true);
  system.addEventListener("change", applyTheme);
  window.addEventListener("storage", event => {
    if (event.key === null || event.key === appearanceKey || event.key === languageKey) restore();
  });
}
