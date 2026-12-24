// WebView2 identifies itself as Windows NT. Keep the macOS layout for browser previews.
export const isWindows = navigator.userAgent.includes("Windows NT");
export const modifier = isWindows ? "Control" : "Meta";
export const shortcut = (keys: string) => isWindows ? keys.replace("⌘", "Ctrl+") : keys;

export function primaryKey(event: KeyboardEvent) {
  return isWindows ? event.ctrlKey && !event.metaKey : event.metaKey && !event.ctrlKey;
}

/** Only the bundled macOS core reliably identifies the app behind a connection. */
export const UNSEEN_APPS = "当前内核可能无法识别应用，按应用设置的代理、直连和阻断规则可能不生效。请切换到内置内核。";
