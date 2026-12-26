import { useState, useEffect, useRef, useCallback } from 'react';

export const IDLE_STORAGE_KEY = 'sentinel_last_activity_time';
export const DEFAULT_IDLE_TIMEOUT_MS = 5 * 60 * 1000; // 5 minutes (300,000 ms)
export const DEFAULT_WARNING_DURATION_MS = 60 * 1000; // 60 seconds warning modal

export interface UseIdleTimeoutOptions {
  /**
   * Maximum idle time before triggering onTimeout (defaults to 5 minutes)
   */
  timeoutMs?: number;
  /**
   * Duration of the warning modal before timeout expires (defaults to 60 seconds)
   */
  warningDurationMs?: number;
  /**
   * Only track idle timeout when enabled (e.g. while user is authenticated)
   */
  enabled?: boolean;
  /**
   * Callback invoked when user has been idle for >= timeoutMs
   */
  onTimeout: () => void;
}

export interface UseIdleTimeoutReturn {
  isWarningOpen: boolean;
  remainingSeconds: number;
  resetTimer: () => void;
  dismissWarning: () => void;
}

/**
 * useIdleTimeout
 *
 * Tracks user activity across the browser window and tabs.
 * Triggers a warning dialog and automatic logout if idle exceeds the specified timeout (default 5 min).
 */
export function useIdleTimeout({
  timeoutMs = DEFAULT_IDLE_TIMEOUT_MS,
  warningDurationMs = DEFAULT_WARNING_DURATION_MS,
  enabled = true,
  onTimeout,
}: UseIdleTimeoutOptions): UseIdleTimeoutReturn {
  const [isWarningOpen, setIsWarningOpen] = useState(false);
  const [remainingSeconds, setRemainingSeconds] = useState(
    Math.ceil(warningDurationMs / 1000)
  );

  const lastActivityRef = useRef<number>(Date.now());
  const onTimeoutRef = useRef(onTimeout);
  onTimeoutRef.current = onTimeout;

  // Initialize or synchronize activity timestamp on mount / state change
  useEffect(() => {
    if (!enabled) {
      setIsWarningOpen(false);
      return;
    }

    const now = Date.now();
    try {
      const stored = localStorage.getItem(IDLE_STORAGE_KEY);
      if (stored) {
        const parsed = parseInt(stored, 10);
        if (!isNaN(parsed) && parsed <= now) {
          lastActivityRef.current = parsed;
        } else {
          lastActivityRef.current = now;
          localStorage.setItem(IDLE_STORAGE_KEY, now.toString());
        }
      } else {
        lastActivityRef.current = now;
        localStorage.setItem(IDLE_STORAGE_KEY, now.toString());
      }
    } catch {
      lastActivityRef.current = now;
    }
  }, [enabled]);

  // Throttled activity recorder (updates at most once per 1000ms to conserve performance)
  const recordActivity = useCallback(() => {
    if (!enabled) return;
    const now = Date.now();

    // Throttle localStorage updates to once every second
    if (now - lastActivityRef.current > 1000) {
      lastActivityRef.current = now;
      try {
        localStorage.setItem(IDLE_STORAGE_KEY, now.toString());
      } catch {
        // Ignore localStorage access issues
      }
    } else {
      lastActivityRef.current = now;
    }

    // If warning was visible and user actively interacted, dismiss warning and reset countdown
    setIsWarningOpen((wasOpen) => {
      if (wasOpen) {
        setRemainingSeconds(Math.ceil(warningDurationMs / 1000));
        return false;
      }
      return false;
    });
  }, [enabled, warningDurationMs]);

  // Explicitly reset the timer (used by "Stay Logged In" button)
  const resetTimer = useCallback(() => {
    const now = Date.now();
    lastActivityRef.current = now;
    try {
      localStorage.setItem(IDLE_STORAGE_KEY, now.toString());
    } catch {
      // Ignore
    }
    setIsWarningOpen(false);
    setRemainingSeconds(Math.ceil(warningDurationMs / 1000));
  }, [warningDurationMs]);

  const dismissWarning = useCallback(() => {
    resetTimer();
  }, [resetTimer]);

  // Attach activity event listeners to window
  useEffect(() => {
    if (!enabled) return;

    const activityEvents = [
      'mousemove',
      'mousedown',
      'pointerdown',
      'keydown',
      'touchstart',
      'scroll',
      'wheel',
      'click',
    ];

    const handleActivity = () => {
      recordActivity();
    };

    activityEvents.forEach((evt) => {
      window.addEventListener(evt, handleActivity, { passive: true });
    });

    // Cross-tab synchronization via localStorage events
    const handleStorageChange = (e: StorageEvent) => {
      if (e.key === IDLE_STORAGE_KEY && e.newValue) {
        const remoteTime = parseInt(e.newValue, 10);
        if (!isNaN(remoteTime) && remoteTime > lastActivityRef.current) {
          lastActivityRef.current = remoteTime;
          setIsWarningOpen(false);
          setRemainingSeconds(Math.ceil(warningDurationMs / 1000));
        }
      }
    };
    window.addEventListener('storage', handleStorageChange);

    return () => {
      activityEvents.forEach((evt) => {
        window.removeEventListener(evt, handleActivity);
      });
      window.removeEventListener('storage', handleStorageChange);
    };
  }, [enabled, recordActivity, warningDurationMs]);

  // Heartbeat interval checking elapsed idle duration every 1 second
  useEffect(() => {
    if (!enabled) return;

    const checkInactivity = () => {
      let last = lastActivityRef.current;
      try {
        const stored = localStorage.getItem(IDLE_STORAGE_KEY);
        if (stored) {
          const parsed = parseInt(stored, 10);
          if (!isNaN(parsed) && parsed > last) {
            last = parsed;
            lastActivityRef.current = parsed;
          }
        }
      } catch {
        // Ignore
      }

      const now = Date.now();
      const elapsed = now - last;

      if (elapsed >= timeoutMs) {
        // Idle timeout exceeded (>= 5 min)
        setIsWarningOpen(false);
        onTimeoutRef.current();
      } else if (elapsed >= timeoutMs - warningDurationMs) {
        // In the warning window (e.g. between 4 min and 5 min)
        const remainingMs = timeoutMs - elapsed;
        const remainingSec = Math.max(0, Math.ceil(remainingMs / 1000));
        setRemainingSeconds(remainingSec);
        setIsWarningOpen(true);
      } else {
        // Active session
        setIsWarningOpen(false);
      }
    };

    // Immediate check
    checkInactivity();

    const intervalId = setInterval(checkInactivity, 1000);

    // Fast-path check when browser tab regains focus or visibility (e.g. laptop wake or tab switch)
    const handleVisibilityOrFocus = () => {
      if (document.visibilityState === 'visible') {
        checkInactivity();
      }
    };
    document.addEventListener('visibilitychange', handleVisibilityOrFocus);
    window.addEventListener('focus', handleVisibilityOrFocus);

    return () => {
      clearInterval(intervalId);
      document.removeEventListener('visibilitychange', handleVisibilityOrFocus);
      window.removeEventListener('focus', handleVisibilityOrFocus);
    };
  }, [enabled, timeoutMs, warningDurationMs]);

  return {
    isWarningOpen,
    remainingSeconds,
    resetTimer,
    dismissWarning,
  };
}
