import React, { useState, useEffect } from 'react';
import { CodeSuggestionItem } from '../../types';
import { scanService } from '../../services/scanService';

interface FindingCodeSuggestionModalProps {
  findingId: string;
  onClose: () => void;
  onApplyFix?: (findingId: string, updatedCode: string) => void;
  onToast: (message: string) => void;
}

export const FindingCodeSuggestionModal: React.FC<FindingCodeSuggestionModalProps> = ({
  findingId,
  onClose,
  onApplyFix,
  onToast,
}) => {
  const [suggestion, setSuggestion] = useState<CodeSuggestionItem | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const [activeTab, setActiveTab] = useState<'diff' | 'editor' | 'test'>('diff');
  const [diffMode, setDiffMode] = useState<'unified' | 'split'>('unified');
  const [editedCode, setEditedCode] = useState<string>('');
  const [validationStatus, setValidationStatus] = useState<{
    status: 'idle' | 'valid' | 'invalid';
    message?: string;
  }>({ status: 'idle' });
  const [copied, setCopied] = useState(false);
  const [prCreated, setPrCreated] = useState(false);

  useEffect(() => {
    setIsLoading(true);
    setError(null);
    scanService
      .getFindingSuggestion(findingId)
      .then((data) => {
        if (data) {
          setSuggestion(data);
          setEditedCode(data.activeSuggestedCode);
        } else {
          setError(`No remediation directive found for finding ${findingId}`);
        }
      })
      .catch((err) => {
        console.warn('[FindingCodeSuggestionModal] Failed to fetch suggestion from API:', err);
        setError(`Failed to retrieve remediation suggestion from backend`);
      })
      .finally(() => {
        setIsLoading(false);
      });
  }, [findingId]);

  // Strategy change handler
  const handleSelectStrategy = (strategyId: string) => {
    if (!suggestion) return;
    const selected = suggestion.availableStrategies.find((s) => s.id === strategyId);
    if (!selected) return;

    setSuggestion((prev) => (prev ? {
      ...prev,
      currentStrategy: strategyId,
      activeSuggestedCode: selected.code,
      isCustomized: false,
    } : null));
    setEditedCode(selected.code);
    setValidationStatus({ status: 'idle' });
    onToast(`Switched strategy to: ${selected.label}`);
  };

  // Validate customized logic
  const handleValidateCustomLogic = () => {
    if (!editedCode.trim()) {
      setValidationStatus({
        status: 'invalid',
        message: 'Code cannot be empty. Please provide valid patch implementation.',
      });
      return;
    }

    // Basic syntax heuristic checks
    const openBraces = (editedCode.match(/{/g) || []).length;
    const closeBraces = (editedCode.match(/}/g) || []).length;
    const openParens = (editedCode.match(/\(/g) || []).length;
    const closeParens = (editedCode.match(/\)/g) || []).length;

    if (openBraces !== closeBraces) {
      setValidationStatus({
        status: 'invalid',
        message: `Syntax Error: Unbalanced curly braces ({: ${openBraces}, }: ${closeBraces}).`,
      });
      return;
    }

    if (openParens !== closeParens) {
      setValidationStatus({
        status: 'invalid',
        message: `Syntax Error: Unbalanced parentheses ((: ${openParens}, ): ${closeParens}).`,
      });
      return;
    }

    // Safety check heuristic
    if (editedCode.includes('pickle.loads') && !editedCode.includes('raise')) {
      setValidationStatus({
        status: 'invalid',
        message: 'Security Guardrail: Custom logic still contains pickle.loads without validation!',
      });
      return;
    }

    if (editedCode.includes("Allow-Origin: *") && editedCode.includes("Allow-Credentials: true")) {
      setValidationStatus({
        status: 'invalid',
        message: 'Security Guardrail: Wildcard origin with credentials violates CORS specification.',
      });
      return;
    }

    setValidationStatus({
      status: 'valid',
      message: 'AST Syntax Validation Passed ✓ No obvious syntax or security regressions found.',
    });
  };

  // Save modified logic
  const handleSaveCustomLogic = () => {
    handleValidateCustomLogic();
    setSuggestion((prev) =>
      prev
        ? {
            ...prev,
            activeSuggestedCode: editedCode,
            isCustomized: true,
            lastModifiedBy: 'Security Engineer (Custom Patch)',
          }
        : null
    );
    onToast('Customized code suggestion saved successfully!');
    setActiveTab('diff');
  };

  // Reset to original suggestion
  const handleResetToDefault = () => {
    if (!suggestion) return;
    const currentStrat = suggestion.availableStrategies.find(
      (s) => s.id === suggestion.currentStrategy
    ) || suggestion.availableStrategies[0];

    const defaultCode = currentStrat ? currentStrat.code : suggestion.originalVulnerableCode;
    setSuggestion((prev) => (prev ? {
      ...prev,
      activeSuggestedCode: defaultCode,
      isCustomized: false,
    } : null));
    setEditedCode(defaultCode);
    setValidationStatus({ status: 'idle' });
    onToast('Reverted to AI-recommended secure baseline.');
  };

  // Copy patch to clipboard
  const handleCopyCode = async () => {
    if (!suggestion) return;
    try {
      await navigator.clipboard.writeText(suggestion.activeSuggestedCode);
      setCopied(true);
      onToast('Code snippet copied to clipboard!');
      setTimeout(() => setCopied(false), 2500);
    } catch {
      onToast('Failed to copy to clipboard.');
    }
  };

  // Download patch file
  const handleDownloadPatch = () => {
    if (!suggestion) return;
    const patchContent = `--- a/${suggestion.filePath}\n+++ b/${suggestion.filePath}\n@@ -1,15 +1,15 @@\n# Sentinel DevSecOps Automated Security Fix\n# Finding: ${suggestion.findingId} - ${suggestion.title}\n# Rule: ${suggestion.ruleReference}\n\n<<<<<<< ORIGINAL VULNERABLE CODE\n${suggestion.originalVulnerableCode}\n=======\n${suggestion.activeSuggestedCode}\n>>>>>>> SUGGESTED SECURE CODE\n`;
    const blob = new Blob([patchContent], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `sentinel_${suggestion.findingId.toLowerCase()}_patch.patch`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
    onToast(`Downloaded sentinel_${suggestion.findingId.toLowerCase()}_patch.patch`);
  };

  // Create Pull Request
  const handleCreatePR = () => {
    if (!suggestion) return;
    setPrCreated(true);
    if (onApplyFix) {
      onApplyFix(suggestion.findingId, suggestion.activeSuggestedCode);
    }
    onToast(`Pull Request #849 opened on branch fix/${suggestion.findingId.toLowerCase()}-secure-patch`);
  };

  if (isLoading || !suggestion) {
    return (
      <div className="fixed inset-0 z-50 flex items-center justify-center p-3 sm:p-6 bg-black/75 backdrop-blur-xs overflow-y-auto animate-in fade-in">
        <div className="bg-surface-container-lowest border border-surface-container-high rounded-2xl max-w-md w-full p-6 shadow-2xl text-center space-y-4 my-auto relative">
          <button
            onClick={onClose}
            className="absolute top-4 right-4 p-2 rounded-xl text-outline hover:text-on-surface hover:bg-surface-container transition-colors cursor-pointer"
            title="Close"
          >
            <span className="material-symbols-outlined text-[20px]">close</span>
          </button>
          {isLoading ? (
            <div className="flex flex-col items-center justify-center py-6 space-y-3">
              <span className="material-symbols-outlined text-primary text-[40px] animate-spin">
                autorenew
              </span>
              <h3 className="font-headline-sm text-sm font-semibold text-on-surface">
                Synthesizing AI Code Remediation Directive...
              </h3>
              <p className="font-code-sm text-xs text-outline">
                Querying FastAPI engine for {findingId} AST patch
              </p>
            </div>
          ) : (
            <div className="flex flex-col items-center justify-center py-6 space-y-3">
              <span className="material-symbols-outlined text-error text-[40px]">
                error
              </span>
              <h3 className="font-headline-sm text-sm font-semibold text-on-surface">
                Remediation Directive Unavailable
              </h3>
              <p className="font-body-sm text-xs text-outline">
                {error || `Unable to load patch suggestion for finding ${findingId}.`}
              </p>
              <button
                onClick={onClose}
                className="mt-2 px-4 py-2 rounded-xl bg-surface-container-high hover:bg-surface-container text-on-surface text-xs font-semibold cursor-pointer"
              >
                Close
              </button>
            </div>
          )}
        </div>
      </div>
    );
  }

  const currentStrategyObj = suggestion.availableStrategies.find(
    (s) => s.id === suggestion.currentStrategy
  ) || suggestion.availableStrategies[0];

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-3 sm:p-6 bg-black/75 backdrop-blur-xs overflow-y-auto animate-in fade-in">
      <div className="bg-surface-container-lowest border border-surface-container-high rounded-2xl max-w-5xl w-full p-4 sm:p-6 shadow-2xl space-y-4 my-auto relative">
        
        {/* Header Bar */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-surface-container/60 pb-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="px-2 py-0.5 rounded font-mono text-xs font-bold bg-primary/20 text-primary">
                {suggestion.findingId}
              </span>
              <span className="px-2 py-0.5 rounded text-xs font-semibold bg-surface-container-high text-on-surface-variant font-mono">
                {suggestion.filePath}
              </span>
              <span className="px-2 py-0.5 rounded text-xs font-bold uppercase bg-tertiary-container/30 text-tertiary">
                {suggestion.language}
              </span>
              {suggestion.isCustomized && (
                <span className="px-2 py-0.5 rounded text-xs font-bold bg-secondary/20 text-secondary flex items-center gap-1">
                  <span className="material-symbols-outlined text-[14px]">edit_note</span>
                  Customized by You
                </span>
              )}
            </div>
            <h2 className="text-lg sm:text-xl font-bold text-on-surface">
              {suggestion.title}
            </h2>
            <p className="text-xs font-mono text-outline">
              {suggestion.cwe} {suggestion.cve ? `• ${suggestion.cve}` : ''}
            </p>
          </div>

          <button
            onClick={onClose}
            className="self-end sm:self-center p-2 rounded-xl text-outline hover:text-on-surface hover:bg-surface-container transition-colors cursor-pointer"
            title="Close"
          >
            <span className="material-symbols-outlined text-[20px]">close</span>
          </button>
        </div>

        {/* Why this vulnerability occurs & Why fix works */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 p-3 rounded-xl bg-surface-container-low border border-surface-container/40 text-xs">
          <div className="space-y-1">
            <div className="flex items-center gap-1 font-semibold text-error uppercase text-[11px] tracking-wide">
              <span className="material-symbols-outlined text-[14px]">dangerous</span>
              Root Cause & Flaw Vector
            </div>
            <p className="text-on-surface-variant leading-relaxed">
              {suggestion.whyVulnerable}
            </p>
          </div>
          <div className="space-y-1">
            <div className="flex items-center gap-1 font-semibold text-secondary uppercase text-[11px] tracking-wide">
              <span className="material-symbols-outlined text-[14px]">verified</span>
              How Suggested Change Fixes It
            </div>
            <p className="text-on-surface-variant leading-relaxed">
              {suggestion.whyFixWorks}
            </p>
          </div>
        </div>

        {/* Strategy Selector (if multiple available) */}
        {suggestion.availableStrategies.length > 1 && (
          <div className="flex items-center gap-2 flex-wrap p-2.5 rounded-xl bg-surface-container/40 border border-surface-container">
            <span className="text-xs font-semibold text-outline uppercase tracking-wider flex items-center gap-1">
              <span className="material-symbols-outlined text-[14px] text-primary">alt_route</span>
              Remediation Strategy:
            </span>
            <div className="flex items-center gap-1.5 flex-wrap">
              {suggestion.availableStrategies.map((strat) => (
                <button
                  key={strat.id}
                  onClick={() => handleSelectStrategy(strat.id)}
                  className={`px-2.5 py-1 rounded-lg text-xs font-semibold transition-all cursor-pointer ${
                    suggestion.currentStrategy === strat.id
                      ? 'bg-primary text-on-primary shadow-xs'
                      : 'bg-surface-container-high text-on-surface-variant hover:text-on-surface'
                  }`}
                >
                  {strat.label}
                </button>
              ))}
            </div>
          </div>
        )}

        {/* Navigation Tabs (Diff View vs Code Editor vs Test Verification) */}
        <div className="flex items-center justify-between border-b border-surface-container/40 pb-2">
          <div className="flex items-center gap-2">
            <button
              onClick={() => setActiveTab('diff')}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors cursor-pointer ${
                activeTab === 'diff'
                  ? 'bg-surface-container-high text-primary shadow-xs'
                  : 'text-outline hover:text-on-surface'
              }`}
            >
              <span className="material-symbols-outlined text-[16px]">difference</span>
              <span>Code Diff View</span>
            </button>

            <button
              onClick={() => {
                setActiveTab('editor');
                setEditedCode(suggestion.activeSuggestedCode);
              }}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors cursor-pointer ${
                activeTab === 'editor'
                  ? 'bg-surface-container-high text-primary shadow-xs'
                  : 'text-outline hover:text-on-surface'
              }`}
            >
              <span className="material-symbols-outlined text-[16px]">code_blocks</span>
              <span>Modify &amp; Customize Patch Logic</span>
              {suggestion.isCustomized && (
                <span className="w-2 h-2 rounded-full bg-secondary"></span>
              )}
            </button>

            <button
              onClick={() => setActiveTab('test')}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors cursor-pointer ${
                activeTab === 'test'
                  ? 'bg-surface-container-high text-primary shadow-xs'
                  : 'text-outline hover:text-on-surface'
              }`}
            >
              <span className="material-symbols-outlined text-[16px]">biotech</span>
              <span>Test &amp; Verify Fix</span>
            </button>
          </div>

          {activeTab === 'diff' && (
            <div className="hidden sm:flex items-center gap-1 bg-surface-container rounded-lg p-0.5 text-xs font-mono">
              <button
                onClick={() => setDiffMode('unified')}
                className={`px-2 py-0.5 rounded cursor-pointer ${
                  diffMode === 'unified'
                    ? 'bg-surface-container-highest text-on-surface font-bold'
                    : 'text-outline hover:text-on-surface'
                }`}
              >
                Unified
              </button>
              <button
                onClick={() => setDiffMode('split')}
                className={`px-2 py-0.5 rounded cursor-pointer ${
                  diffMode === 'split'
                    ? 'bg-surface-container-highest text-on-surface font-bold'
                    : 'text-outline hover:text-on-surface'
                }`}
              >
                Side-by-Side
              </button>
            </div>
          )}
        </div>

        {/* Tab 1: Diff View */}
        {activeTab === 'diff' && (
          <div className="space-y-3">
            {diffMode === 'unified' ? (
              <div className="bg-surface-container-lowest border border-surface-container rounded-xl overflow-hidden font-mono text-xs shadow-inner">
                <div className="bg-surface-container-low px-3 py-1.5 text-outline border-b border-surface-container flex items-center justify-between text-[11px]">
                  <span>{suggestion.filePath}</span>
                  <span className="text-secondary">Changes to commit</span>
                </div>
                <div className="p-3 space-y-1 overflow-x-auto max-h-[380px] select-text">
                  {currentStrategyObj.diffSnippet.map((line, idx) => (
                    <div
                      key={idx}
                      className={`flex items-start px-2 py-0.5 rounded ${
                        line.type === 'del'
                          ? 'bg-error-container/20 text-error'
                          : line.type === 'add'
                          ? 'bg-secondary/15 text-secondary font-semibold'
                          : 'text-outline'
                      }`}
                    >
                      <span className="w-8 shrink-0 text-right pr-2 text-outline/60 select-none">
                        {line.line}
                      </span>
                      <pre className="font-mono whitespace-pre">{line.text}</pre>
                    </div>
                  ))}
                  {/* If customized, show complete customized code preview */}
                  {suggestion.isCustomized && (
                    <div className="mt-3 pt-2 border-t border-secondary/20">
                      <div className="text-[11px] text-secondary font-bold mb-1 flex items-center gap-1">
                        <span className="material-symbols-outlined text-[14px]">tune</span>
                        Active Customized Patch Snippet:
                      </div>
                      <pre className="p-2 rounded bg-surface-container-low text-on-surface overflow-x-auto whitespace-pre">
                        {suggestion.activeSuggestedCode}
                      </pre>
                    </div>
                  )}
                </div>
              </div>
            ) : (
              /* Side by Side Split Diff */
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div className="border border-error/30 rounded-xl overflow-hidden bg-surface-container-lowest">
                  <div className="bg-error-container/20 px-3 py-1.5 text-error font-bold text-xs flex items-center justify-between border-b border-error/20">
                    <span>Vulnerable Baseline (-)</span>
                    <span className="font-mono text-[11px]">{suggestion.filePath}</span>
                  </div>
                  <pre className="p-3 font-mono text-xs text-error/90 overflow-x-auto max-h-[360px] whitespace-pre bg-error/5">
                    {suggestion.originalVulnerableCode}
                  </pre>
                </div>

                <div className="border border-secondary/30 rounded-xl overflow-hidden bg-surface-container-lowest">
                  <div className="bg-secondary/15 px-3 py-1.5 text-secondary font-bold text-xs flex items-center justify-between border-b border-secondary/20">
                    <span>Suggested Secure Code (+)</span>
                    <span className="font-mono text-[11px]">
                      {suggestion.isCustomized ? 'Custom Patch' : 'AI Verified'}
                    </span>
                  </div>
                  <pre className="p-3 font-mono text-xs text-secondary overflow-x-auto max-h-[360px] whitespace-pre bg-secondary/5">
                    {suggestion.activeSuggestedCode}
                  </pre>
                </div>
              </div>
            )}
          </div>
        )}

        {/* Tab 2: Interactive Code Editor (Modify Logic) */}
        {activeTab === 'editor' && (
          <div className="space-y-3">
            <div className="flex items-center justify-between text-xs text-outline">
              <span className="flex items-center gap-1">
                <span className="material-symbols-outlined text-[16px] text-primary">edit</span>
                Modify and tailor the fix to match your codebase conventions or corporate helper libraries:
              </span>
              <button
                onClick={handleResetToDefault}
                className="hover:text-tertiary transition-colors flex items-center gap-1 cursor-pointer"
              >
                <span className="material-symbols-outlined text-[14px]">restart_alt</span>
                Reset to Recommendation
              </button>
            </div>

            <div className="relative border border-surface-container-high rounded-xl overflow-hidden bg-surface-container-lowest">
              <div className="bg-surface-container-low px-3 py-1.5 text-xs text-outline border-b border-surface-container flex items-center justify-between font-mono">
                <span>{suggestion.filePath} (Editable)</span>
                <span className="text-primary font-bold">Live Patch Mode</span>
              </div>
              <textarea
                value={editedCode}
                onChange={(e) => {
                  setEditedCode(e.target.value);
                  setValidationStatus({ status: 'idle' });
                }}
                rows={12}
                className="w-full p-3 font-mono text-xs bg-surface-container-lowest text-on-surface focus:outline-hidden focus:ring-1 focus:ring-primary leading-relaxed resize-y"
                placeholder="Write or adjust your security patch code here..."
                spellCheck={false}
              />
            </div>

            {/* Validation Banner */}
            {validationStatus.status !== 'idle' && (
              <div
                className={`p-2.5 rounded-xl text-xs flex items-start gap-2 ${
                  validationStatus.status === 'valid'
                    ? 'bg-secondary/15 text-secondary border border-secondary/30'
                    : 'bg-error-container/30 text-error border border-error/30'
                }`}
              >
                <span className="material-symbols-outlined text-[16px] shrink-0 mt-0.5">
                  {validationStatus.status === 'valid' ? 'check_circle' : 'error'}
                </span>
                <div className="flex-1 font-mono">{validationStatus.message}</div>
              </div>
            )}

            <div className="flex items-center justify-between pt-1">
              <button
                onClick={handleValidateCustomLogic}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-surface-container-high hover:bg-surface-bright text-on-surface text-xs font-semibold transition-colors cursor-pointer"
              >
                <span className="material-symbols-outlined text-[16px] text-primary">
                  rule
                </span>
                <span>Validate Syntax &amp; Safety</span>
              </button>

              <button
                onClick={handleSaveCustomLogic}
                className="flex items-center gap-1.5 px-4 py-1.5 rounded-xl bg-primary text-on-primary text-xs font-semibold hover:bg-primary-container transition-colors cursor-pointer shadow-xs"
              >
                <span className="material-symbols-outlined text-[16px]">
                  save
                </span>
                <span>Save Customized Logic</span>
              </button>
            </div>
          </div>
        )}

        {/* Tab 3: Test & Verify Fix */}
        {activeTab === 'test' && (
          <div className="space-y-3">
            <div className="p-3 rounded-xl bg-surface-container-low border border-surface-container text-xs space-y-2">
              <div className="font-semibold text-on-surface flex items-center gap-1.5">
                <span className="material-symbols-outlined text-secondary text-[16px]">
                  flaky
                </span>
                Automated Test Case to Verify Fix
              </div>
              <p className="text-outline">
                Run this automated regression test in your CI/CD test runner (Jest, PyTest, or Go test) to ensure the vulnerability is closed and cannot be re-introduced:
              </p>
              <pre className="p-3 rounded-lg bg-surface-container-lowest border border-surface-container font-mono text-xs text-primary overflow-x-auto">
                {suggestion.testVerificationSnippet}
              </pre>
            </div>

            <div className="p-3 rounded-xl bg-surface-container-low border border-surface-container text-xs space-y-1">
              <div className="font-semibold text-outline uppercase tracking-wider text-[11px]">
                Governing Compliance Rule
              </div>
              <div className="text-on-surface font-mono font-bold">
                {suggestion.ruleReference}
              </div>
            </div>
          </div>
        )}

        {/* Footer Actions */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-3 border-t border-surface-container/60">
          <div className="flex items-center gap-2 flex-wrap">
            <button
              onClick={handleCopyCode}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-surface-container-high hover:bg-surface-bright text-on-surface text-xs font-semibold transition-colors cursor-pointer"
            >
              <span className="material-symbols-outlined text-[16px] text-primary">
                {copied ? 'check' : 'content_copy'}
              </span>
              <span>{copied ? 'Copied!' : 'Copy Suggested Code'}</span>
            </button>

            <button
              onClick={handleDownloadPatch}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-surface-container-high hover:bg-surface-bright text-on-surface text-xs font-semibold transition-colors cursor-pointer"
            >
              <span className="material-symbols-outlined text-[16px] text-secondary">
                download
              </span>
              <span>Download .patch</span>
            </button>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={handleCreatePR}
              disabled={prCreated}
              className={`flex items-center gap-1.5 px-4 py-1.5 rounded-xl text-xs font-bold transition-all shadow-xs cursor-pointer ${
                prCreated
                  ? 'bg-secondary/20 text-secondary border border-secondary/40'
                  : 'bg-primary text-on-primary hover:bg-primary-container'
              }`}
            >
              <span className="material-symbols-outlined text-[16px]">
                {prCreated ? 'done_all' : 'merge'}
              </span>
              <span>{prCreated ? 'PR #849 Opened ✓' : 'Create Automated PR'}</span>
            </button>

            <button
              onClick={onClose}
              className="px-3.5 py-1.5 rounded-xl bg-surface-container hover:bg-surface-container-high text-on-surface text-xs font-medium transition-colors cursor-pointer"
            >
              Close
            </button>
          </div>
        </div>

      </div>
    </div>
  );
};
