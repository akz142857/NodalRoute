import { tr } from "../interface";

export async function copyTextToClipboard(
  text: string,
  onNotify?: (msg: string) => void,
  successMsg?: string,
): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    if (onNotify) onNotify(successMsg ?? tr("已复制"));
    return true;
  } catch {
    if (onNotify) onNotify(tr("无法访问剪贴板，请手动复制"));
    return false;
  }
}

export function maskMacAddress(mac: string | null | undefined, hideIp: boolean): string {
  if (!mac) return "-";
  return hideIp ? "**:**:**:**:**:**" : mac;
}
