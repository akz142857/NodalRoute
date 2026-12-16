// WebView2 identifies itself as Windows NT. Keep the macOS layout for browser previews.
export const isWindows = navigator.userAgent.includes("Windows NT");
export const modifier = isWindows ? "Control" : "Meta";
export const shortcut = (keys: string) => isWindows ? keys.replace("⌘", "Ctrl+") : keys;

export function primaryKey(event: KeyboardEvent) {
  return isWindows ? event.ctrlKey && !event.metaKey : event.metaKey && !event.ctrlKey;
}
