import { useEffect, useState } from "react";

export const IDLE_AFTER_MS = 60_000;

const ACTIVITY_EVENTS = ["pointerdown", "pointermove", "keydown", "wheel"];

export function useUserActive(idleAfterMs: number = IDLE_AFTER_MS): boolean {
  const [active, setActive] = useState(true);

  useEffect(() => {
    let timer = window.setTimeout(() => setActive(false), idleAfterMs);
    const onActivity = () => {
      window.clearTimeout(timer);
      timer = window.setTimeout(() => setActive(false), idleAfterMs);
      setActive(true);
    };

    for (const event of ACTIVITY_EVENTS) {
      window.addEventListener(event, onActivity, { passive: true });
    }

    return () => {
      window.clearTimeout(timer);
      for (const event of ACTIVITY_EVENTS) {
        window.removeEventListener(event, onActivity);
      }
    };
  }, [idleAfterMs]);

  return active;
}
