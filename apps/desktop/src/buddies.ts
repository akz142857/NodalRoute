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
  const [buddy, setBuddy] = useState<{ id: Buddy; pats: number }>(() => ({
    id: lastBuddy(),
    pats: 0,
  }));
  const choose = useCallback((id: Buddy) => {
    setBuddy(current => {
      if (current.id === id) {
        return { ...current, pats: current.pats + 1 };
      }
      try {
        localStorage.setItem(storageKey, id);
      } catch {
        // Keep the choice in this window if storage is unavailable.
      }
      return { id, pats: 0 };
    });
  }, []);
  return { buddy, choose };
}
