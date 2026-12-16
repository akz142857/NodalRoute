import { useCallback, useEffect, useState } from "react";
import { version } from "../../package.json";
import { api } from "../api";
import type { AppUpdateStatus } from "../types";

// Keep one listener in the main window so closing Settings never cancels a download.
export function useAppUpdate() {
  const [status, setStatus] = useState<AppUpdateStatus | null>(null);
  const [failed, setFailed] = useState(false);
  const [retry, setRetry] = useState(0);
  const accept = useCallback((next: AppUpdateStatus) => {
    setStatus(previous => previous && previous.revision > next.revision ? previous : next);
  }, []);

  useEffect(() => {
    let live = true;
    const listening = api.onAppUpdate(next => { if (live) accept(next); });
    void listening.then(async () => {
      if (!live) return;
      const value = await api.appUpdateStatus();
      if (live) {
        accept(value);
        setFailed(false);
      }
    }).catch(() => { if (live) setFailed(true); });
    return () => {
      live = false;
      void listening.then(unlisten => unlisten()).catch(() => {});
    };
  }, [accept, retry]);

  const currentVersion = status?.current ?? version;
  const availableVersion = status?.phase === "installed" ? null : status?.version;
  return { status, currentVersion, availableVersion, failed, reconnect: () => setRetry(value => value + 1) };
}

export type AppUpdateController = ReturnType<typeof useAppUpdate>;
