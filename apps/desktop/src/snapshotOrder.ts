// One gate per store, shared by event delivery and command replies. An old
// process cannot revive itself by sending a late reply after a restart, and a
// rejected or malformed message never mutates gate state (I31, I41).
export function snapshotOrder() {
  const retired = new Set<string>();
  let instance: string | undefined;
  let revision = -1;
  return (message: { instance_id?: string; revision?: number }) => {
    const next = message.instance_id || undefined;
    const rev = message.revision;
    if (next && retired.has(next)) return false;
    if (instance && !next) return false;
    if (rev == null) return !instance && !next;
    if (!Number.isSafeInteger(rev) || rev < 0) return false;
    const switching = !!next && next !== instance;
    if (!switching && (rev < revision || (instance && rev === revision))) return false;
    if (switching) {
      if (instance) retired.add(instance);
      instance = next;
    }
    revision = rev;
    return true;
  };
}
