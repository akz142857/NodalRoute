import { useCallback, useState } from "react";

export const buddies = ["ninja", "alchemist", "wizard"] as const;
export type Buddy = typeof buddies[number];

const storageKey = "nodalroute.buddy";

function lastBuddy(): Buddy {
  try {
    const saved = localStorage.getItem(storageKey);
    return buddies.find(id => id === saved) ?? "wizard";
  } catch {
    return "wizard";
  }
}

export function useRouteBuddy() {
  // Only the character is remembered. Each new window starts with the entry hidden.
  const [buddy, setBuddy] = useState<{ id: Buddy; pats: number } | null>(null);
  const reveal = useCallback(() => {
    setBuddy(current => current ?? { id: lastBuddy(), pats: 0 });
  }, []);
  const choose = useCallback((id: Buddy) => {
    if (buddy?.id === id) {
      setBuddy(current => current && { ...current, pats: current.pats + 1 });
      return;
    }
    setBuddy({ id, pats: 0 });
    try {
      localStorage.setItem(storageKey, id);
    } catch {
      // Keep the choice in this window if storage is unavailable.
    }
  }, [buddy?.id]);
  return { buddy, reveal, choose };
}
