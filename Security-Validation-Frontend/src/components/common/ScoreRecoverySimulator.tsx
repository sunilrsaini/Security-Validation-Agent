import React, { useState, useMemo } from 'react';

export interface ScoreRecoverySimulatorProps {
  projectName: string;
  projectId?: string;
  currentScore: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  onTriggerRescan?: () => void;
  onClose?: () => void;
}

export const ScoreRecoverySimulator: React.FC<ScoreRecoverySimulatorProps> = ({
  projectName,
  projectId,
  currentScore,
  criticalCount,
  highCount,
  mediumCount,
  lowCount,
  onTriggerRescan,
  onClose,
}) => {
  const [fixedCrit, setFixedCrit] = useState<number>(0);
  const [fixedHigh, setFixedHigh] = useState<number>(0);
  const [fixedMed, setFixedMed] = useState<number>(0);
  const [fixedLow, setFixedLow] = useState<number>(0);
  const [wafActive, setWafActive] = useState<boolean>(false);
  const [isApplying, setIsApplying] = useState<boolean>(false);

  // Exact Sentinel Enterprise Score Formula:
  // Penalty = (Crit * 8.0) + (High * 4.8) + (Med * 2.0) + (Low * 0.3)
  // WAF Compensating Control = offsets 70% of penalty (penalty * 0.30)
  // Score = max(0, min(100, 100 - penalty))
  const calculation = useMemo(() => {
    const remCrit = Math.max(0, criticalCount - fixedCrit);
    const remHigh = Math.max(0, highCount - fixedHigh);
    const remMed = Math.max(0, mediumCount - fixedMed);
    const remLow = Math.max(0, lowCount - fixedLow);

    const basePenalty = (remCrit * 8.0) + (remHigh * 4.8) + (remMed * 2.0) + (remLow * 0.3);
    const wafDiscount = wafActive ? basePenalty * 0.70 : 0;
    const effectivePenalty = Math.max(0, basePenalty - wafDiscount);

    const projected = Math.max(0, Math.min(100, Math.round((100.0 - effectivePenalty) * 10) / 10));
    const delta = Math.round((projected - currentScore) * 10) / 10;

    // Gate threshold is 85%
    const passesGate = projected >= 85.0;

    return {
      remCrit,
      remHigh,
      remMed,
      remLow,
      basePenalty: Math.round(basePenalty * 10) / 10,
      wafDiscount: Math.round(wafDiscount * 10) / 10,
      effectivePenalty: Math.round(effectivePenalty * 10) / 10,
      projected,
      delta,
      passesGate,
    };
  }, [criticalCount, highCount, mediumCount, lowCount, fixedCrit, fixedHigh, fixedMed, fixedLow, wafActive, currentScore]);

  // Presets
  const applyPreset = (preset: 'crit_only' | 'high_and_crit' | 'all' | 'reset') => {
    if (preset === 'crit_only') {
      setFixedCrit(criticalCount);
      setFixedHigh(0);
      setFixedMed(0);
      setFixedLow(0);
    } else if (preset === 'high_and_crit') {
      setFixedCrit(criticalCount);
      setFixedHigh(highCount);
      setFixedMed(0);
      setFixedLow(0);
    } else if (preset === 'all') {
      setFixedCrit(criticalCount);
      setFixedHigh(highCount);
      setFixedMed(mediumCount);
      setFixedLow(lowCount);
    } else {
      setFixedCrit(0);
      setFixedHigh(0);
      setFixedMed(0);
      setFixedLow(0);
      setWafActive(false);
    }
  };

  const handleApplyFixesAndScan = () => {
    setIsApplying(true);
    setTimeout(() => {
      setIsApplying(false);
      if (onTriggerRescan) {
        onTriggerRescan();
      }
    }, 1200);
  };

  return (
    <div className="bg-surface-container-lowest border border-surface-container/60 rounded-2xl p-space-md sm:p-space-lg shadow-2xl flex flex-col gap-space-md text-on-surface">
      {/* Header Strip */}
      <div className="flex items-start justify-between gap-space-sm border-b border-surface-container/50 pb-space-sm">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-primary/20 text-primary flex items-center justify-center font-bold">
            <span className="material-symbols-outlined text-[24px]">tune</span>
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h3 className="font-headline-sm text-base font-bold text-on-surface">
                Interactive Score Recovery Simulator
              </h3>
              <span className="font-code-sm text-[10px] px-1.5 py-0.5 rounded bg-primary/20 text-primary font-bold uppercase">
                Predictive AI
              </span>
            </div>
            <p className="font-body-sm text-xs text-outline mt-0.5">
              Simulate remediation elevation for <strong className="text-on-surface font-mono">{projectName}</strong> without mutating code.
            </p>
          </div>
        </div>

        {onClose && (
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg text-outline hover:text-on-surface hover:bg-surface-container transition-colors cursor-pointer"
          >
            <span className="material-symbols-outlined text-[20px]">close</span>
          </button>
        )}
      </div>

      {/* Hero Score Progression Board */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-space-sm bg-surface-container-low/70 p-space-md rounded-xl border border-surface-container/50">
        {/* Current Score */}
        <div className="flex flex-col justify-between p-3 rounded-lg bg-surface-container-lowest/80 border border-surface-container/30">
          <span className="font-label-caps text-[11px] text-outline uppercase font-semibold">
            Current Baseline Score
          </span>
          <div className="my-1 flex items-baseline gap-2">
            <span className={`text-2xl font-bold font-code-sm ${currentScore < 50 ? 'text-error' : currentScore < 85 ? 'text-primary' : 'text-secondary'}`}>
              {currentScore}%
            </span>
            <span className="text-[11px] text-outline font-code-sm">
              {currentScore < 85 ? 'GATE FAILED' : 'GATE PASSED'}
            </span>
          </div>
          <span className="font-code-sm text-[10px] text-outline truncate">
            {criticalCount} Crit • {highCount} High • {mediumCount} Med • {lowCount} Low
          </span>
        </div>

        {/* Projected Score Preview */}
        <div className="flex flex-col justify-between p-3 rounded-lg bg-surface-container-lowest/80 border border-primary/30 relative overflow-hidden">
          <div className="flex items-center justify-between">
            <span className="font-label-caps text-[11px] text-primary uppercase font-bold">
              Projected Post-Fix Score
            </span>
            <span className={`text-[10px] font-bold px-1.5 py-0.5 rounded ${calculation.passesGate ? 'bg-secondary/20 text-secondary' : 'bg-primary/20 text-primary'}`}>
              {calculation.passesGate ? '✓ PASSED GATE (>=85%)' : '⚠ REQUIRES MORE FIXES'}
            </span>
          </div>
          <div className="my-1 flex items-baseline gap-2">
            <span className={`text-3xl font-extrabold font-code-sm ${calculation.projected < 50 ? 'text-error' : calculation.projected < 85 ? 'text-primary' : 'text-secondary'}`}>
              {calculation.projected}%
            </span>
            {calculation.delta > 0 && (
              <span className="text-sm font-bold font-code-sm text-secondary flex items-center">
                +{calculation.delta}% ↑
              </span>
            )}
          </div>
          <div className="w-full bg-surface-container rounded-full h-2 overflow-hidden relative">
            {/* 85% Target Line */}
            <div className="absolute top-0 bottom-0 left-[85%] w-[2px] bg-white/60 z-10" title="Gate Pass Threshold: 85%"></div>
            <div
              className={`h-2 rounded-full transition-all duration-300 ${calculation.projected >= 85 ? 'bg-secondary' : 'bg-primary'}`}
              style={{ width: `${calculation.projected}%` }}
            ></div>
          </div>
        </div>

        {/* Risk Elimination Delta */}
        <div className="flex flex-col justify-between p-3 rounded-lg bg-surface-container-lowest/80 border border-surface-container/30">
          <span className="font-label-caps text-[11px] text-outline uppercase font-semibold">
            Risk Points Neutralized
          </span>
          <div className="my-1 flex items-baseline gap-2">
            <span className="text-2xl font-bold font-code-sm text-secondary">
              -{Math.round((((criticalCount * 8.0) + (highCount * 4.8) + (mediumCount * 2.0) + (lowCount * 0.3)) - calculation.effectivePenalty) * 10) / 10} pts
            </span>
          </div>
          <span className="font-code-sm text-[10px] text-outline">
            Residual Penalty: <strong className="text-on-surface">{calculation.effectivePenalty} pts</strong>
          </span>
        </div>
      </div>

      {/* Quick Action Presets */}
      <div className="flex items-center gap-2 flex-wrap">
        <span className="font-code-sm text-xs text-outline">Quick Presets:</span>
        <button
          type="button"
          onClick={() => applyPreset('crit_only')}
          className="px-2.5 py-1 rounded-lg bg-surface-container-high hover:bg-surface-container hover:text-primary text-xs font-semibold font-code-sm transition-colors cursor-pointer border border-surface-container"
        >
          1. Fix All Criticals ({criticalCount})
        </button>
        <button
          type="button"
          onClick={() => applyPreset('high_and_crit')}
          className="px-2.5 py-1 rounded-lg bg-surface-container-high hover:bg-surface-container hover:text-primary text-xs font-semibold font-code-sm transition-colors cursor-pointer border border-surface-container"
        >
          2. Fix Critical + High ({criticalCount + highCount})
        </button>
        <button
          type="button"
          onClick={() => applyPreset('all')}
          className="px-2.5 py-1 rounded-lg bg-surface-container-high hover:bg-surface-container hover:text-secondary text-xs font-semibold font-code-sm transition-colors cursor-pointer border border-surface-container"
        >
          3. Remediate 100% Flaws
        </button>
        <button
          type="button"
          onClick={() => applyPreset('reset')}
          className="px-2 py-1 rounded-lg bg-surface-container hover:bg-surface-container-highest text-outline text-xs font-code-sm transition-colors cursor-pointer ml-auto"
        >
          ↺ Reset Sliders
        </button>
      </div>

      {/* Remediation Tuning Sliders */}
      <div className="space-y-space-sm">
        {/* Critical Slider */}
        <div className="p-space-sm rounded-xl bg-surface-container-low border border-surface-container/40">
          <div className="flex items-center justify-between text-xs font-code-sm mb-1.5">
            <span className="flex items-center gap-1.5 font-bold text-error">
              <span className="w-2 h-2 rounded-full bg-error"></span>
              Critical Severity CVEs (-8.0 pts each)
            </span>
            <span className="text-on-surface font-semibold">
              Fixing {fixedCrit} / {criticalCount} (Removes {Math.round(fixedCrit * 8.0 * 10) / 10} pts)
            </span>
          </div>
          <div className="flex items-center gap-3">
            <input
              type="range"
              min={0}
              max={criticalCount}
              value={fixedCrit}
              onChange={(e) => setFixedCrit(parseInt(e.target.value) || 0)}
              className="w-full accent-primary h-2 bg-surface-container rounded-lg cursor-pointer"
              disabled={criticalCount === 0}
            />
            <span className="font-code-sm text-xs font-bold w-8 text-right text-primary">
              {fixedCrit}
            </span>
          </div>
        </div>

        {/* High Slider */}
        <div className="p-space-sm rounded-xl bg-surface-container-low border border-surface-container/40">
          <div className="flex items-center justify-between text-xs font-code-sm mb-1.5">
            <span className="flex items-center gap-1.5 font-bold text-sky-400">
              <span className="w-2 h-2 rounded-full bg-sky-400"></span>
              High Severity Flaws (-4.8 pts each)
            </span>
            <span className="text-on-surface font-semibold">
              Fixing {fixedHigh} / {highCount} (Removes {Math.round(fixedHigh * 4.8 * 10) / 10} pts)
            </span>
          </div>
          <div className="flex items-center gap-3">
            <input
              type="range"
              min={0}
              max={highCount}
              value={fixedHigh}
              onChange={(e) => setFixedHigh(parseInt(e.target.value) || 0)}
              className="w-full accent-primary h-2 bg-surface-container rounded-lg cursor-pointer"
              disabled={highCount === 0}
            />
            <span className="font-code-sm text-xs font-bold w-8 text-right text-primary">
              {fixedHigh}
            </span>
          </div>
        </div>

        {/* Medium Slider */}
        <div className="p-space-sm rounded-xl bg-surface-container-low border border-surface-container/40">
          <div className="flex items-center justify-between text-xs font-code-sm mb-1.5">
            <span className="flex items-center gap-1.5 font-bold text-primary">
              <span className="w-2 h-2 rounded-full bg-primary"></span>
              Medium Severity Findings (-2.0 pts each)
            </span>
            <span className="text-on-surface font-semibold">
              Fixing {fixedMed} / {mediumCount} (Removes {Math.round(fixedMed * 2.0 * 10) / 10} pts)
            </span>
          </div>
          <div className="flex items-center gap-3">
            <input
              type="range"
              min={0}
              max={mediumCount}
              value={fixedMed}
              onChange={(e) => setFixedMed(parseInt(e.target.value) || 0)}
              className="w-full accent-primary h-2 bg-surface-container rounded-lg cursor-pointer"
              disabled={mediumCount === 0}
            />
            <span className="font-code-sm text-xs font-bold w-8 text-right text-primary">
              {fixedMed}
            </span>
          </div>
        </div>

        {/* Low Slider */}
        <div className="p-space-sm rounded-xl bg-surface-container-low border border-surface-container/40">
          <div className="flex items-center justify-between text-xs font-code-sm mb-1.5">
            <span className="flex items-center gap-1.5 font-bold text-outline">
              <span className="w-2 h-2 rounded-full bg-outline"></span>
              Low Severity Hygiene (-0.3 pts each)
            </span>
            <span className="text-on-surface font-semibold">
              Fixing {fixedLow} / {lowCount} (Removes {Math.round(fixedLow * 0.3 * 10) / 10} pts)
            </span>
          </div>
          <div className="flex items-center gap-3">
            <input
              type="range"
              min={0}
              max={lowCount}
              value={fixedLow}
              onChange={(e) => setFixedLow(parseInt(e.target.value) || 0)}
              className="w-full accent-primary h-2 bg-surface-container rounded-lg cursor-pointer"
              disabled={lowCount === 0}
            />
            <span className="font-code-sm text-xs font-bold w-8 text-right text-primary">
              {fixedLow}
            </span>
          </div>
        </div>

        {/* Compensating Control: WAF Offset */}
        <div className="p-space-sm rounded-xl bg-primary/10 border border-primary/30 flex items-center justify-between gap-3">
          <label className="flex items-center gap-3 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={wafActive}
              onChange={(e) => setWafActive(e.target.checked)}
              className="w-4 h-4 rounded text-primary focus:ring-primary bg-surface-container border-outline"
            />
            <div>
              <div className="font-code-sm text-xs font-bold text-on-surface flex items-center gap-1.5">
                <span className="material-symbols-outlined text-primary text-[16px]">shield</span>
                <span>Active WAF Compensating Control Waiver</span>
              </div>
              <div className="font-body-sm text-[11px] text-outline mt-0.5">
                Offsets 70% of residual penalty via perimeter Web Application Firewall rules.
              </div>
            </div>
          </label>
          {wafActive && (
            <span className="font-code-sm text-xs font-bold text-secondary bg-secondary/15 px-2 py-0.5 rounded whitespace-nowrap">
              -70% Penalty Shield Active
            </span>
          )}
        </div>
      </div>

      {/* Footer Execution Bar */}
      <div className="flex items-center justify-between gap-space-sm pt-space-xs border-t border-surface-container/50 flex-wrap">
        <div className="font-code-sm text-xs text-outline">
          Estimated CI/CD Gate Status:{' '}
          <strong className={calculation.passesGate ? 'text-secondary font-bold' : 'text-primary font-bold'}>
            {calculation.passesGate ? 'PASS (Production Authorized)' : 'BLOCKED (Need Score >= 85%)'}
          </strong>
        </div>

        <button
          type="button"
          disabled={isApplying || calculation.delta === 0}
          onClick={handleApplyFixesAndScan}
          className="flex items-center gap-2 px-4 py-2 rounded-xl bg-primary hover:bg-[#0ea5e9] text-white font-semibold text-xs shadow-md transition-all cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
        >
          <span className={`material-symbols-outlined text-[16px] ${isApplying ? 'animate-spin' : ''}`}>
            {isApplying ? 'progress_activity' : 'rocket_launch'}
          </span>
          <span>{isApplying ? 'Applying AI Patches...' : 'Trigger Differential Re-Scan With Patches'}</span>
        </button>
      </div>
    </div>
  );
};

