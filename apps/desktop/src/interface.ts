import { isWindows, shortcut } from "./platform";
import { invoke, isTauri } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { useSyncExternalStore } from "react";
import { resolveExperience } from "./experience";
import type { english as EnglishCatalog } from "./en";

type EnglishDict = typeof EnglishCatalog;
type Appearance = "system" | "light" | "dark";
type Language = "zh-CN" | "en";
const experienceKey = "nodalroute.experience";
let experience = resolveExperience(null);
const appearanceKey = "nodalroute.appearance";
const languageKey = "nodalroute.language";
const system = window.matchMedia("(prefers-color-scheme: dark)");
const languageListeners = new Set<() => void>();
const appearanceListeners = new Set<() => void>();
const experienceListeners = new Set<() => void>();
let nativeDark: boolean | undefined;
let appearance: Appearance = "system";
let language: Language = "zh-CN";
let englishDict: EnglishDict | null = null;
let englishCore: ((message: string) => string | null) | null = null;
let englishLoadPromise: Promise<void> | null = null;
let langVersion = 0;

function emitSet(set: Set<() => void>) {
  for (const notify of set) notify();
}

function notifyLanguage() {
  langVersion++;
  emitSet(languageListeners);
}

export function getEnglishDict(): EnglishDict | null {
  return englishDict;
}

export function ensureEnglishLoaded(): Promise<void> {
  if (englishDict) return Promise.resolve();
  if (englishLoadPromise) return englishLoadPromise;
  englishLoadPromise = Promise.all([import("./en"), import("./enCore")])
    .then(([mod, core]) => {
      englishDict = mod.english;
      englishCore = core.translateCore;
      if (language === "en") notifyLanguage();
    })
    .catch(err => {
      console.warn("Unable to load English locale bundle", err);
    })
    .finally(() => {
      englishLoadPromise = null;
    });
  return englishLoadPromise;
}

function makeSubscribe(set: Set<() => void>) {
  return (notify: () => void) => {
    set.add(notify);
    return () => { set.delete(notify); };
  };
}

const subscribeLanguage = makeSubscribe(languageListeners);
const subscribeAppearance = makeSubscribe(appearanceListeners);
const subscribeExperience = makeSubscribe(experienceListeners);

export function useLanguage() {
  useSyncExternalStore(subscribeLanguage, () => langVersion);
  return language;
}

export function getExperience() { return experience; }

export function useExperience() {
  return useSyncExternalStore(subscribeExperience, getExperience);
}

export function useAppearance() {
  return useSyncExternalStore(subscribeAppearance, () => appearance);
}

// Only authored UI strings enter this catalog. Interpolate values after lookup
// so names, addresses and source text remain unchanged in either language.
export function tr(key: keyof EnglishDict, ...values: unknown[]): string {
  const localized = language === "en" && englishDict ? englishDict[key] : key;
  const message = isWindows
    ? shortcut(localized).replaceAll("macOS", "Windows").replace(/\bMac\b/g, "PC")
    : localized;
  return values.length ? message.replace(/\{(\d+)\}/g, (_, i) => String(values[Number(i)])) : message;
}

// Only use on known status fields from the core, never on user content.
export function statusLabel(value: string): string {
  if (!value || language !== "en") return value;
  if (englishDict && Object.hasOwn(englishDict, value)) return englishDict[value as keyof EnglishDict];
  const parts = value.match(/^(机房|住宅|代理) \/ (.+)$/);
  if (parts) return tr(parts[1] as "机房" | "住宅" | "代理") + " / " + parts[2];
  const port = value.match(/^混合代理端口 (\d+)（(TCP|UDP)）已被占用。/);
  if (port) return `Mixed proxy port ${port[1]} (${port[2]}) is in use. Quit the app using it and retry, or change the port in Connection settings.`;
  const conflict = value.match(/^检测到 (\d+) 项外部修改冲突$/);
  if (conflict) return conflict[1] + " external proxy changes";
  const active = value.match(/^虚拟网卡 (.+) 活跃$/);
  if (active) return "Active interface " + active[1];
  return value.replace(/^存在非 NodalRoute 代理: /, "Other proxies · ")
    .replace(/^系统存在其他 utun: /, "Other utun interfaces · ")
    .replace(/^优秀 · (.+)非常纯净$/, "Excellent · $1")
    .replace(/^良好 · (.+)稳定可用$/, "Good · $1");
}

// Sentences composed by the core. Unknown text stays exactly as received.
export function coreText(value: string): string {
  if (!value || language !== "en") return value;
  return englishCore?.(value) ?? statusLabel(value);
}

function applyTheme() {
  const dark = appearance === "dark" || (appearance === "system" && (nativeDark ?? system.matches));
  document.documentElement.classList.toggle("dark", dark);
}

function apply(theme: string | null, locale: string | null, mode: string | null, initial = false): Promise<void> | void {
  const nextTheme = theme === "dark" || theme === "light" ? theme : "system";
  const nextLocale = locale === "en" ? "en" : "zh-CN";
  const loadPromise = nextLocale === "en" ? ensureEnglishLoaded() : undefined;
  const nextExperience = resolveExperience(mode);
  const themeChanged = appearance !== nextTheme;
  const localeChanged = language !== nextLocale;
  const expChanged = experience !== nextExperience;
  const nativeChanged = initial || themeChanged || localeChanged;
  if (!nativeChanged && !expChanged) return loadPromise;
  experience = nextExperience;
  appearance = nextTheme;
  language = nextLocale;
  document.documentElement.lang = language;
  applyTheme();
  if (localeChanged || initial) notifyLanguage();
  if (themeChanged || initial) emitSet(appearanceListeners);
  if (expChanged || initial) emitSet(experienceListeners);
  if (nativeChanged && isTauri() && new URLSearchParams(location.search).get("window") !== "tray") {
    void invoke("set_interface_preferences", { appearance, english: language === "en" })
      .catch(error => console.warn("Unable to update native appearance", error));
  }
  return loadPromise;
}

function restore(initial = false): Promise<void> | void {
  try {
    return apply(localStorage.getItem(appearanceKey), localStorage.getItem(languageKey), localStorage.getItem(experienceKey), initial);
  } catch {
    if (initial) return apply(null, null, null, true);
  }
}

function update(key: string, value: string) {
  try {
    localStorage.setItem(key, value);
  } catch {
    // Storage may be unavailable. Keep the selection for this window.
  }
  apply(key === appearanceKey ? value : appearance, key === languageKey ? value : language,
    key === experienceKey ? value : experience.id);
}

export function setExperience(value: string) { update(experienceKey, resolveExperience(value).id); }
export function setAppearance(value: string) { update(appearanceKey, value); }
export function setLanguage(value: string) { update(languageKey, value); }

export function initializeInterface(): Promise<void> {
  if (isTauri()) {
    void listen<boolean>("nodalroute://system-dark", ({ payload }) => {
      nativeDark = payload;
      applyTheme();
    }).catch(error => console.warn("Using WebView color scheme", error));
  }
  const pending = restore(true);
  system.addEventListener("change", applyTheme);
  window.addEventListener("storage", event => {
    if (event.key === null || event.key === appearanceKey || event.key === languageKey || event.key === experienceKey) void restore();
  });
  return pending ?? Promise.resolve();
}

export function formatCompilationWarning(entry: string): string {
  return entry === "Proxy TLS verification enforced for AnyTLS" ? tr("已保留全部 AnyTLS 节点并强制校验证书。若连接失败，请切换到证书有效的节点。") : entry;
}
