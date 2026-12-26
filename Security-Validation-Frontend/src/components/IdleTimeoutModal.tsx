import React, { useEffect } from 'react';

interface IdleTimeoutModalProps {
  isOpen: boolean;
  remainingSeconds: number;
  totalWarningSeconds?: number;
  onStayLoggedIn: () => void;
  onLogout: () => void;
}

export const IdleTimeoutModal: React.FC<IdleTimeoutModalProps> = ({
  isOpen,
  remainingSeconds,
  totalWarningSeconds = 60,
  onStayLoggedIn,
  onLogout,
}) => {
  // Listen for Enter to keep alive, or Escape to log out
  useEffect(() => {
    if (!isOpen) return;

    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        onStayLoggedIn();
      } else if (e.key === 'Escape') {
        e.preventDefault();
        onLogout();
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onStayLoggedIn, onLogout]);

  if (!isOpen) return null;

  const percentage = Math.min(
    100,
    Math.max(0, (remainingSeconds / totalWarningSeconds) * 100)
  );

  return (
    <div
      className="fixed inset-0 z-[100] flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm animate-in fade-in duration-200"
      role="dialog"
      aria-modal="true"
      aria-labelledby="idle-timeout-title"
    >
      <div className="relative w-full max-w-md bg-surface-container-lowest text-on-surface rounded-2xl shadow-2xl border border-sky-500/40 p-6 overflow-hidden animate-in zoom-in-95 duration-200">
        {/* Top Glowing Sentinel Accent Bar */}
        <div className="absolute top-0 left-0 right-0 h-1.5 bg-gradient-to-r from-sky-500 via-[#38bdf8] to-sky-500 animate-pulse" />

        {/* Header with Icon and Title */}
        <div className="flex items-start gap-4">
          <div className="w-12 h-12 rounded-2xl bg-sky-500/15 border border-sky-500/30 flex items-center justify-center text-sky-500 flex-shrink-0 shadow-inner">
            <span className="material-symbols-outlined text-[28px] animate-pulse">
              timer
            </span>
          </div>

          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-2">
              <span className="text-[10px] font-mono font-bold uppercase tracking-wider px-2 py-0.5 rounded bg-sky-500/20 text-sky-400 border border-sky-500/30">
                Security Policy
              </span>
              <span className="text-xs text-outline font-medium">
                5 Min Idle Limit
              </span>
            </div>
            <h3
              id="idle-timeout-title"
              className="text-title-md font-bold text-on-surface mt-1"
            >
              Session Inactivity Warning
            </h3>
          </div>
        </div>

        {/* Inactivity Context */}
        <p className="mt-4 text-body-sm text-on-surface-variant leading-relaxed">
          You have been inactive for over 4 minutes. To safeguard sensitive compliance
          and vulnerability telemetry, Sentinel will automatically close your session.
        </p>

        {/* Countdown Box */}
        <div className="my-5 p-4 rounded-xl bg-surface-container-high/60 border border-surface-container-highest">
          <div className="flex items-center justify-between mb-2">
            <span className="text-xs font-semibold text-outline uppercase tracking-wider">
              Auto-Logout In
            </span>
            <div className="flex items-baseline gap-1 bg-surface-container-lowest px-3 py-1 rounded-lg border border-sky-500/40 shadow-xs">
              <span className="font-mono text-2xl font-black text-[#38bdf8]">
                {remainingSeconds}
              </span>
              <span className="font-mono text-xs text-sky-500 font-semibold">
                sec
              </span>
            </div>
          </div>

          {/* Shrinking Countdown Progress Bar */}
          <div className="w-full bg-surface-container-highest rounded-full h-2 overflow-hidden">
            <div
              className="h-full bg-gradient-to-r from-sky-500 to-[#38bdf8] transition-all duration-1000 ease-linear rounded-full"
              style={{ width: `${percentage}%` }}
            />
          </div>
        </div>

        {/* Modal Action Buttons */}
        <div className="flex flex-col sm:flex-row items-center gap-2.5 pt-2">
          <button
            type="button"
            autoFocus
            onClick={onStayLoggedIn}
            className="w-full sm:flex-1 py-2.5 px-4 rounded-xl bg-[#38bdf8] hover:bg-[#0ea5e9] active:scale-[0.98] text-white font-semibold text-sm shadow-md transition-all flex items-center justify-center gap-2 cursor-pointer"
          >
            <span className="material-symbols-outlined text-[18px]">
              refresh
            </span>
            <span>Stay Signed In</span>
          </button>

          <button
            type="button"
            onClick={onLogout}
            className="w-full sm:w-auto py-2.5 px-4 rounded-xl border border-surface-container-highest hover:bg-error/10 hover:border-error/40 text-on-surface-variant hover:text-error font-medium text-sm transition-all flex items-center justify-center gap-1.5 cursor-pointer"
          >
            <span className="material-symbols-outlined text-[18px]">
              logout
            </span>
            <span>Sign Out Now</span>
          </button>
        </div>

        <div className="mt-3 text-center">
          <span className="text-[11px] text-outline">
            Move mouse, type, or press <kbd className="px-1.5 py-0.5 rounded bg-surface-container text-xs font-mono">Enter</kbd> to remain signed in
          </span>
        </div>
      </div>
    </div>
  );
};
