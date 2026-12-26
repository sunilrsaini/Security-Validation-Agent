import React, { useState } from 'react';
import { SecurityChecklist, SecurityModule, ProjectType, UserRole } from '../types';

interface ChecklistDetailsDrawerProps {
  checklist: SecurityChecklist | null;
  isOpen: boolean;
  onClose: () => void;
  onEdit?: (checklist: SecurityChecklist) => void;
  onDelete?: (checklist: SecurityChecklist) => void;
  onClone?: (checklist: SecurityChecklist) => void;
  userRole: UserRole;
  modules: SecurityModule[];
  projectTypes: ProjectType[];
}

export const ChecklistDetailsDrawer: React.FC<ChecklistDetailsDrawerProps> = ({
  checklist,
  isOpen,
  onClose,
  onEdit,
  onDelete,
  onClone,
  userRole,
  modules,
  projectTypes,
}) => {
  const [copiedRule, setCopiedRule] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<'governance' | 'controls' | 'evidence' | 'scope' | 'raw'>('governance');
  const [toastMsg, setToastMsg] = useState<string | null>(null);

  // Evidence attestation state
  const [attestationStatus, setAttestationStatus] = useState<'VERIFIED' | 'PENDING' | 'WAIVED'>('VERIFIED');
  const [auditorNotes, setAuditorNotes] = useState('Automated scanner run confirmed 0 high/critical violations in CI pipeline.');
  const [simulatedProof, setSimulatedProof] = useState<string>(
    JSON.stringify(
      {
        scanner: 'SonarQube Enterprise Engine v10.4',
        ruleEvaluated: 'sonar:S5659',
        scanResult: 'PASSED',
        violationsFound: 0,
        coverageThreshold: '94.2%',
        gateStatus: 'MET',
        evidenceHash: 'sha256:8f9a2e41c9b8417c8e9d34208a11b6d4f932ea',
        timestamp: new Date().toISOString(),
      },
      null,
      2
    )
  );

  if (!isOpen || !checklist) return null;

  const canManage = userRole === 'system-admin' || userRole === 'security-admin';

  const showToast = (msg: string) => {
    setToastMsg(msg);
    setTimeout(() => setToastMsg(null), 3000);
  };

  const handleCopy = (text: string, label: string) => {
    navigator.clipboard.writeText(text);
    setCopiedRule(label);
    showToast(`Copied ${label} to clipboard`);
    setTimeout(() => setCopiedRule(null), 2000);
  };

  const handleSaveAttestation = () => {
    showToast(`Evidence Attestation recorded as ${attestationStatus}!`);
  };

  // Find linked module
  const linkedModule = modules.find((m) => m.id === checklist.moduleId);

  // Find linked project types
  const linkedTypes = projectTypes.filter((pt) =>
    checklist.applicableProjectTypeIds.includes(pt.id)
  );

  const getSeverityBadge = (sev: SecurityChecklist['severity']) => {
    switch (sev) {
      case 'CRITICAL':
        return 'bg-error-container/30 text-error border-error/40';
      case 'HIGH':
        return 'bg-tertiary-container/30 text-tertiary border-tertiary/40';
      case 'MEDIUM':
        return 'bg-sky-500/20 text-sky-300 border-sky-500/40';
      case 'LOW':
        return 'bg-primary-container/20 text-primary border-primary/40';
    }
  };

  const getEnforcementBadge = (enf: SecurityChecklist['enforcement']) => {
    switch (enf) {
      case 'BLOCKING':
        return 'bg-error/15 text-error border-error/50 font-bold';
      case 'WARNING':
        return 'bg-sky-500/15 text-sky-300 border-sky-500/50';
      case 'INFORMATIONAL':
        return 'bg-surface-container-highest text-outline border-outline/30';
    }
  };

  const getMethodBadge = (m: 'AUTOMATED' | 'HYBRID' | 'MANUAL') => {
    switch (m) {
      case 'AUTOMATED':
        return 'bg-primary/15 text-primary border-primary/40';
      case 'HYBRID':
        return 'bg-purple-500/15 text-purple-300 border-purple-500/40';
      case 'MANUAL':
        return 'bg-sky-500/15 text-sky-300 border-sky-500/40';
    }
  };

  return (
    <>
      {/* Backdrop */}
      <div
        className="fixed inset-0 bg-black/65 backdrop-blur-sm z-50 transition-opacity duration-300 animate-in fade-in"
        onClick={onClose}
      />

      {/* Sliding Drawer */}
      <div className="fixed inset-y-0 right-0 z-50 w-full max-w-3xl bg-surface-container-low border-l border-surface-container-high/60 shadow-2xl flex flex-col overflow-hidden animate-in slide-in-from-right duration-300">
        {/* Toast Notification */}
        {toastMsg && (
          <div className="absolute top-4 right-4 z-60 flex items-center gap-2 px-3 py-2 bg-surface-container-highest border border-secondary text-secondary rounded-lg shadow-xl text-xs font-semibold animate-in fade-in slide-in-from-top-2">
            <span className="material-symbols-outlined text-sm">check_circle</span>
            <span>{toastMsg}</span>
          </div>
        )}

        {/* Top Header */}
        <div className="p-6 bg-surface-container border-b border-surface-container-high/50 flex flex-col gap-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="px-2.5 py-1 rounded bg-surface-container-highest text-primary font-mono text-xs font-bold border border-primary/30 tracking-wider">
                {checklist.code}
              </span>
              <span className="text-xs text-outline font-mono">
                {checklist.version}
              </span>
              {/* Specialized Agent Badge */}
              <span className="px-2.5 py-0.5 rounded text-xs font-mono font-semibold bg-primary/10 text-primary border border-primary/30 flex items-center gap-1 shadow-sm">
                <span className="material-symbols-outlined text-[13px]">smart_toy</span>
                <span>{checklist.agentName || checklist.agent_name || (
                  checklist.moduleId === 'MOD-SAST' ? 'sast_agent' :
                  checklist.moduleId === 'MOD-SCA' ? 'sca_agent' :
                  checklist.moduleId === 'MOD-DAST' ? 'dast_agent' :
                  checklist.moduleId === 'MOD-SECRETS' ? 'secrets_agent' :
                  checklist.moduleId === 'MOD-IAC' ? 'iac_agent' :
                  checklist.moduleId === 'MOD-AI_SECURITY' ? 'ai_security_agent' :
                  checklist.moduleId === 'MOD-CONTAINER' ? 'container_agent' :
                  checklist.moduleId === 'MOD-API_SECURITY' ? 'api_contract_agent' :
                  checklist.moduleId === 'MOD-PRIVACY' ? 'privacy_agent' :
                  checklist.moduleId === 'MOD-VERIFIER' ? 'poc_verifier_agent' :
                  checklist.moduleId === 'MOD-RECON' ? 'recon_critic_agent' :
                  checklist.moduleId === 'MOD-GATE' ? 'delta_gate_agent' : 'sast_agent'
                )}</span>
              </span>
              {/* Project Scope Badge */}
              <span className="px-2.5 py-0.5 rounded text-xs font-mono font-semibold bg-secondary/15 text-secondary border border-secondary/30 flex items-center gap-1 shadow-sm">
                <span className="material-symbols-outlined text-[13px]">folder_special</span>
                <span>{checklist.projectName || checklist.project_name || 'All Projects'}</span>
              </span>
              <span
                className={`px-2 py-0.5 rounded text-xs border font-medium ${getSeverityBadge(
                  checklist.severity
                )}`}
              >
                {checklist.severity}
              </span>
              <span
                className={`px-2 py-0.5 rounded text-xs border ${getEnforcementBadge(
                  checklist.enforcement
                )}`}
              >
                {checklist.enforcement === 'BLOCKING' ? '⛔ BLOCKING GATE' : '⚠️ WARNING GATE'}
              </span>

              {/* default_sel Badge */}
              <span
                className={`px-2 py-0.5 rounded text-xs border font-medium ${
                  checklist.defaultSelected
                    ? 'bg-secondary/15 text-secondary border-secondary/40'
                    : 'bg-outline/10 text-outline border-outline/30'
                }`}
                title="Whether this checklist is automatically enabled by default"
              >
                {checklist.defaultSelected ? 'DEFAULT SELECTED' : 'OPTIONAL'}
              </span>
            </div>

            <div className="flex items-center gap-1.5">
              {onClone && canManage && (
                <button
                  onClick={() => onClone(checklist)}
                  className="px-2.5 py-1 rounded-lg bg-surface-container-high hover:bg-surface-bright text-xs text-on-surface font-semibold transition-colors flex items-center gap-1 border border-surface-container-highest cursor-pointer"
                  title="Duplicate this checklist as a new variant"
                >
                  <span className="material-symbols-outlined text-[15px]">content_copy</span>
                  <span>Clone</span>
                </button>
              )}

              <button
                onClick={onClose}
                className="p-1.5 rounded-lg text-outline hover:text-on-surface hover:bg-surface-container-high transition-colors"
                title="Close Drawer"
              >
                <span className="material-symbols-outlined text-[22px]">close</span>
              </button>
            </div>
          </div>

          <div>
            <h2 className="text-xl font-headline font-bold text-on-surface tracking-tight">
              {checklist.title}
            </h2>
            <div className="flex items-center gap-3 mt-1.5 text-xs text-outline flex-wrap">
              <span className="flex items-center gap-1">
                <span className="material-symbols-outlined text-[15px] text-secondary">
                  account_balance
                </span>
                <span>Policy Source:</span>
                <span className="text-on-surface font-semibold">
                  {checklist.ownerPolicySource || checklist.complianceFramework}
                </span>
              </span>
              <span>•</span>
              <span className="flex items-center gap-1">
                <span className="material-symbols-outlined text-[15px] text-primary">
                  smart_toy
                </span>
                <span>Assigned Agent:</span>
                <span className="text-on-surface font-semibold font-mono text-primary">
                  {checklist.agentName || checklist.agent_name || (
                    checklist.moduleId === 'MOD-SAST' ? 'sast_agent' :
                    checklist.moduleId === 'MOD-SCA' ? 'sca_agent' :
                    checklist.moduleId === 'MOD-DAST' ? 'dast_agent' :
                    checklist.moduleId === 'MOD-SECRETS' ? 'secrets_agent' :
                    checklist.moduleId === 'MOD-IAC' ? 'iac_agent' :
                    checklist.moduleId === 'MOD-GATE' ? 'delta_gate_agent' : 'sast_agent'
                  )}
                </span>
              </span>
              <span>•</span>
              <span className="flex items-center gap-1">
                <span className="material-symbols-outlined text-[15px] text-secondary">
                  folder_special
                </span>
                <span>Project Scope:</span>
                <span className="text-on-surface font-semibold font-mono text-secondary">
                  {checklist.projectName || checklist.project_name || 'All Projects'}
                </span>
              </span>
              <span>•</span>
              <span className="flex items-center gap-1">
                <span className="material-symbols-outlined text-[15px] text-secondary">
                  extension
                </span>
                <span>Module:</span>
                <span className="text-on-surface font-semibold">
                  {checklist.moduleName}
                </span>
              </span>
              <span>•</span>
              <span className="flex items-center gap-1">
                <span className="material-symbols-outlined text-[15px]">timer</span>
                <span>SLA:</span>
                <span className="text-on-surface font-semibold">
                  {checklist.slaDays} {checklist.slaDays === 1 ? 'day' : 'days'}
                </span>
              </span>
            </div>
          </div>

          {/* RBAC Notice if View Only */}
          {!canManage && (
            <div className="flex items-center gap-2 px-3 py-2 rounded-lg bg-surface-container-highest/60 border border-outline/20 text-xs text-outline">
              <span className="material-symbols-outlined text-sky-400 text-sm">lock</span>
              <span>
                <strong className="text-on-surface">View Only Mode:</strong> Logged in as{' '}
                <span className="text-primary font-semibold">{userRole}</span>. Adding, editing, or deleting items requires System Admin or Security Admin.
              </span>
            </div>
          )}

          {/* Sub Navigation Tabs */}
          <div className="flex items-center gap-1 border-b border-surface-container-high/40 -mb-2 pt-1 overflow-x-auto">
            <button
              onClick={() => setActiveTab('governance')}
              className={`px-4 py-2 text-xs font-semibold border-b-2 transition-colors flex items-center gap-1.5 shrink-0 ${
                activeTab === 'governance'
                  ? 'border-primary text-primary bg-primary/5'
                  : 'border-transparent text-outline hover:text-on-surface'
              }`}
            >
              <span className="material-symbols-outlined text-[16px]">policy</span>
              <span>Governance & Risk</span>
            </button>
            <button
              onClick={() => setActiveTab('controls')}
              className={`px-4 py-2 text-xs font-semibold border-b-2 transition-colors flex items-center gap-1.5 shrink-0 ${
                activeTab === 'controls'
                  ? 'border-primary text-primary bg-primary/5'
                  : 'border-transparent text-outline hover:text-on-surface'
              }`}
            >
              <span className="material-symbols-outlined text-[16px]">verified</span>
              <span>Controls ({checklist.controls.length})</span>
            </button>
            <button
              onClick={() => setActiveTab('evidence')}
              className={`px-4 py-2 text-xs font-semibold border-b-2 transition-colors flex items-center gap-1.5 shrink-0 ${
                activeTab === 'evidence'
                  ? 'border-secondary text-secondary bg-secondary/5 font-bold'
                  : 'border-transparent text-outline hover:text-on-surface'
              }`}
            >
              <span className="material-symbols-outlined text-[16px]">task_alt</span>
              <span>Evidence Attestation</span>
            </button>
            <button
              onClick={() => setActiveTab('scope')}
              className={`px-4 py-2 text-xs font-semibold border-b-2 transition-colors flex items-center gap-1.5 shrink-0 ${
                activeTab === 'scope'
                  ? 'border-primary text-primary bg-primary/5'
                  : 'border-transparent text-outline hover:text-on-surface'
              }`}
            >
              <span className="material-symbols-outlined text-[16px]">device_hub</span>
              <span>Scope & Architectures ({linkedTypes.length})</span>
            </button>
            <button
              onClick={() => setActiveTab('raw')}
              className={`px-4 py-2 text-xs font-semibold border-b-2 transition-colors flex items-center gap-1.5 shrink-0 ${
                activeTab === 'raw'
                  ? 'border-primary text-primary bg-primary/5'
                  : 'border-transparent text-outline hover:text-on-surface'
              }`}
            >
              <span className="material-symbols-outlined text-[16px]">data_object</span>
              <span>JSON Schema</span>
            </button>
          </div>
        </div>

        {/* Scrollable Content Body */}
        <div className="flex-1 overflow-y-auto p-6 space-y-6">
          {/* TAB 1: GOVERNANCE & RISK */}
          {activeTab === 'governance' && (
            <div className="space-y-4">
              {/* Purpose & Objective Box */}
              <div className="p-4 rounded-xl bg-surface-container border border-surface-container-high space-y-2">
                <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-primary">
                  <span className="material-symbols-outlined text-[16px]">flag</span>
                  <span>Purpose (purpose)</span>
                </div>
                <p className="text-sm text-on-surface leading-relaxed font-medium">
                  {checklist.purpose || checklist.description}
                </p>
              </div>

              {/* Risk Addressed Box */}
              <div className="p-4 rounded-xl bg-surface-container border border-surface-container-high space-y-2">
                <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-tertiary">
                  <span className="material-symbols-outlined text-[16px]">shield_alert</span>
                  <span>Risk Addressed (risk_addre)</span>
                </div>
                <div className="text-sm text-on-surface bg-tertiary/5 p-3 rounded-lg border border-tertiary/20 font-medium">
                  {checklist.riskAddressed || 'General Security & Compliance Risk'}
                </div>
              </div>

              {/* Required Evidence Box */}
              <div className="p-4 rounded-xl bg-surface-container border border-surface-container-high space-y-2">
                <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-secondary">
                  <span className="material-symbols-outlined text-[16px]">receipt_long</span>
                  <span>Required Evidence for Sign-off (required_e)</span>
                </div>
                <div className="flex items-center justify-between gap-3 p-3 rounded-lg bg-surface-container-lowest border border-surface-container-high">
                  <span className="text-xs font-mono text-secondary font-semibold">
                    {checklist.requiredEvidence || 'Automated Pipeline Scan Artifact'}
                  </span>
                  <span className="px-2 py-0.5 rounded bg-secondary/15 text-secondary text-[10px] font-bold">
                    VERIFIABLE
                  </span>
                </div>
              </div>

              {/* Governance Parameters Grid */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="p-4 rounded-xl bg-surface-container border border-surface-container-high space-y-1">
                  <span className="text-[11px] text-outline font-semibold uppercase tracking-wider">
                    Policy Owner / Source (owner_policy_source)
                  </span>
                  <div className="text-sm font-bold text-on-surface flex items-center gap-1.5 mt-0.5">
                    <span className="material-symbols-outlined text-secondary text-[18px]">
                      gavel
                    </span>
                    <span>{checklist.ownerPolicySource || checklist.complianceFramework}</span>
                  </div>
                </div>

                <div className="p-4 rounded-xl bg-surface-container border border-surface-container-high space-y-1">
                  <span className="text-[11px] text-outline font-semibold uppercase tracking-wider">
                    Applicable Boundary (applicable_)
                  </span>
                  <div className="text-sm font-semibold text-on-surface flex items-center gap-1.5 mt-0.5">
                    <span className="material-symbols-outlined text-primary text-[18px]">
                      domain
                    </span>
                    <span>{checklist.applicableScope || 'All Project Environments'}</span>
                  </div>
                </div>

                <div className="p-4 rounded-xl bg-surface-container border border-surface-container-high space-y-1">
                  <span className="text-[11px] text-outline font-semibold uppercase tracking-wider">
                    Default Pre-selection (default_sel)
                  </span>
                  <div className="text-sm font-bold text-on-surface flex items-center gap-1.5 mt-0.5">
                    <span
                      className={`w-2.5 h-2.5 rounded-full ${
                        checklist.defaultSelected ? 'bg-secondary' : 'bg-outline'
                      }`}
                    />
                    <span>
                      {checklist.defaultSelected
                        ? 'YES — Auto-armed for all new targets'
                        : 'NO — Optional / Custom Target Profile'}
                    </span>
                  </div>
                </div>

                <div className="p-4 rounded-xl bg-surface-container border border-surface-container-high space-y-1">
                  <span className="text-[11px] text-outline font-semibold uppercase tracking-wider">
                    Active Selection Status (selected)
                  </span>
                  <div className="text-sm font-bold text-on-surface flex items-center gap-1.5 mt-0.5">
                    <span
                      className={`w-2.5 h-2.5 rounded-full ${
                        checklist.selected ? 'bg-primary' : 'bg-outline'
                      }`}
                    />
                    <span>
                      {checklist.selected
                        ? 'YES — Armed in Active Scanner Fleet'
                        : 'NO — Disabled'}
                    </span>
                  </div>
                </div>
              </div>

              {/* Timestamps Card */}
              <div className="grid grid-cols-2 gap-4 p-4 rounded-xl bg-surface-container-low border border-surface-container-high text-xs">
                <div>
                  <span className="text-outline text-[11px] block">Created Date (created_at):</span>
                  <span className="font-mono text-on-surface font-semibold text-xs mt-0.5 block">
                    {checklist.createdAt || '2026-08-15'}
                  </span>
                </div>
                <div>
                  <span className="text-outline text-[11px] block">Last Revised (updated_at):</span>
                  <span className="font-mono text-on-surface font-semibold text-xs mt-0.5 block">
                    {checklist.updatedAt || '2026-10-02'}
                  </span>
                </div>
              </div>
            </div>
          )}

          {/* TAB 2: CONTROLS */}
          {activeTab === 'controls' && (
            <div className="space-y-4">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-bold uppercase tracking-wider text-on-surface flex items-center gap-2">
                  <span className="material-symbols-outlined text-secondary text-base">
                    checklist
                  </span>
                  <span>Required Verification Criteria</span>
                </h3>
                <span className="text-xs text-outline">
                  {checklist.controls.length} checks calibrated
                </span>
              </div>

              <div className="space-y-3">
                {checklist.controls.map((ctrl, index) => (
                  <div
                    key={ctrl.id || index}
                    className="p-4 rounded-xl bg-surface-container border border-surface-container-high/80 hover:border-surface-container-highest transition-all space-y-3"
                  >
                    <div className="flex items-start justify-between gap-3">
                      <div className="flex items-start gap-2.5">
                        <span className="px-2 py-0.5 rounded bg-surface-container-highest text-primary font-mono text-[11px] font-bold border border-primary/20 shrink-0">
                          {ctrl.id || `CTRL-0${index + 1}`}
                        </span>
                        <div>
                          <h4 className="text-sm font-semibold text-on-surface leading-snug">
                            {ctrl.title}
                          </h4>
                        </div>
                      </div>

                      <div className="flex items-center gap-2 shrink-0">
                        <span
                          className={`px-2 py-0.5 rounded text-[11px] font-semibold border ${getMethodBadge(
                            ctrl.method
                          )}`}
                        >
                          {ctrl.method}
                        </span>
                      </div>
                    </div>

                    {/* Rule Binding */}
                    {ctrl.ruleBinding && (
                      <div className="flex items-center justify-between gap-2 px-3 py-2 rounded-lg bg-surface-container-lowest border border-surface-container-high font-mono text-xs">
                        <div className="flex items-center gap-2 text-outline truncate">
                          <span className="material-symbols-outlined text-[15px] text-primary">
                            code
                          </span>
                          <span className="text-outline text-[11px]">Scanner Rule:</span>
                          <span className="text-secondary font-semibold">
                            {ctrl.ruleBinding}
                          </span>
                        </div>
                        <button
                          onClick={() => handleCopy(ctrl.ruleBinding!, ctrl.ruleBinding!)}
                          className="px-2 py-1 rounded bg-surface-container-high hover:bg-surface-bright text-xs text-on-surface transition-colors flex items-center gap-1 shrink-0"
                          title="Copy Rule ID"
                        >
                          <span className="material-symbols-outlined text-[13px]">
                            {copiedRule === ctrl.ruleBinding ? 'check' : 'content_copy'}
                          </span>
                          <span className="text-[11px]">
                            {copiedRule === ctrl.ruleBinding ? 'Copied' : 'Copy'}
                          </span>
                        </button>
                      </div>
                    )}

                    {/* Pass Criteria */}
                    <div className="text-xs space-y-1">
                      <div className="text-outline font-medium flex items-center gap-1">
                        <span className="material-symbols-outlined text-[14px] text-secondary">
                          task_alt
                        </span>
                        <span>Pass Criteria:</span>
                      </div>
                      <p className="text-on-surface pl-5 text-[12px] bg-secondary/5 p-2 rounded border border-secondary/15">
                        {ctrl.passCriteria}
                      </p>
                    </div>

                    {/* Remediation Guidance */}
                    {ctrl.remediationGuidance && (
                      <div className="text-xs space-y-1">
                        <div className="text-outline font-medium flex items-center gap-1">
                          <span className="material-symbols-outlined text-[14px] text-primary">
                            build_circle
                          </span>
                          <span>Remediation Guidance:</span>
                        </div>
                        <p className="text-on-surface-variant pl-5 text-[12px] bg-surface-container-low p-2 rounded border border-surface-container/60">
                          {ctrl.remediationGuidance}
                        </p>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* TAB 3: EVIDENCE ATTESTATION SIMULATOR */}
          {activeTab === 'evidence' && (
            <div className="space-y-4">
              <div className="p-4 rounded-xl bg-surface-container border border-surface-container-high space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold uppercase tracking-wider text-secondary flex items-center gap-1.5">
                    <span className="material-symbols-outlined text-base">verified</span>
                    <span>Live Evidence Attestation Proof</span>
                  </span>
                  <div className="flex items-center gap-1">
                    <button
                      type="button"
                      onClick={() => setAttestationStatus('VERIFIED')}
                      className={`px-2.5 py-1 rounded-lg text-xs font-bold transition-colors ${
                        attestationStatus === 'VERIFIED'
                          ? 'bg-secondary text-on-secondary'
                          : 'bg-surface-container-high text-outline'
                      }`}
                    >
                      Verified
                    </button>
                    <button
                      type="button"
                      onClick={() => setAttestationStatus('PENDING')}
                      className={`px-2.5 py-1 rounded-lg text-xs font-bold transition-colors ${
                        attestationStatus === 'PENDING'
                          ? 'bg-sky-500 text-black'
                          : 'bg-surface-container-high text-outline'
                      }`}
                    >
                      Pending Proof
                    </button>
                    <button
                      type="button"
                      onClick={() => setAttestationStatus('WAIVED')}
                      className={`px-2.5 py-1 rounded-lg text-xs font-bold transition-colors ${
                        attestationStatus === 'WAIVED'
                          ? 'bg-purple-500 text-white'
                          : 'bg-surface-container-high text-outline'
                      }`}
                    >
                      Waived
                    </button>
                  </div>
                </div>

                <div className="p-3 rounded-lg bg-surface-container-low border border-surface-container-high text-xs space-y-1">
                  <div className="text-outline text-[11px] font-semibold">Mandated Evidence Requirement:</div>
                  <div className="font-mono text-secondary font-semibold">
                    {checklist.requiredEvidence}
                  </div>
                </div>

                {/* Evidence Artifact Console */}
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-outline font-semibold">Scanner Output / Proof Artifact Payload:</span>
                    <button
                      type="button"
                      onClick={() => handleCopy(simulatedProof, 'Evidence Proof')}
                      className="text-[11px] text-primary hover:underline"
                    >
                      Copy Proof JSON
                    </button>
                  </div>
                  <textarea
                    rows={6}
                    value={simulatedProof}
                    onChange={(e) => setSimulatedProof(e.target.value)}
                    className="w-full p-3 rounded-xl bg-surface-container-lowest font-mono text-[11px] text-outline border border-surface-container-high focus:outline-none focus:border-secondary resize-none"
                  />
                </div>

                {/* Reviewer / Auditor Notes */}
                <div className="space-y-1.5">
                  <label className="text-xs text-outline font-semibold block">
                    Auditor / SecOps Attestation Notes:
                  </label>
                  <input
                    type="text"
                    value={auditorNotes}
                    onChange={(e) => setAuditorNotes(e.target.value)}
                    placeholder="Enter compliance sign-off or waiver justification..."
                    className="w-full px-3 py-2 rounded-xl bg-surface-container-low border border-surface-container-high text-xs text-on-surface focus:outline-none focus:border-secondary"
                  />
                </div>

                {/* Save Attestation Button */}
                {canManage && (
                  <div className="flex justify-end pt-2">
                    <button
                      type="button"
                      onClick={handleSaveAttestation}
                      className="px-4 py-2 rounded-xl bg-secondary text-on-secondary hover:bg-secondary-fixed text-xs font-bold transition-all shadow-md flex items-center gap-1.5 cursor-pointer"
                    >
                      <span className="material-symbols-outlined text-[16px]">how_to_reg</span>
                      <span>Record Attestation Sign-off</span>
                    </button>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* TAB 4: APPLICABLE PROJECT TYPES & SCOPE */}
          {activeTab === 'scope' && (
            <div className="space-y-4">
              <div className="p-4 rounded-xl bg-surface-container border border-surface-container-high">
                <div className="text-xs font-bold uppercase tracking-wider text-outline mb-1">
                  Enforcement Scope
                </div>
                <p className="text-xs text-on-surface">
                  This checklist is mandated across {linkedTypes.length} registered project architectures under the{' '}
                  <strong className="text-primary">{checklist.applicableScope || 'Production & Staging'}</strong> boundary:
                </p>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {linkedTypes.map((pt) => (
                  <div
                    key={pt.id}
                    className="p-4 rounded-xl bg-surface-container border border-surface-container-high space-y-2"
                  >
                    <div className="flex items-center justify-between">
                      <span className="px-2 py-0.5 rounded bg-surface-container-highest font-mono text-[11px] text-primary font-bold">
                        {pt.code}
                      </span>
                      <span className="text-[10px] px-2 py-0.5 rounded bg-primary/10 text-primary border border-primary/30">
                        {pt.riskTier.split(' - ')[0]}
                      </span>
                    </div>
                    <h4 className="text-sm font-bold text-on-surface">{pt.name}</h4>
                    <p className="text-xs text-outline line-clamp-2">{pt.description}</p>
                    <div className="flex flex-wrap gap-1 pt-1">
                      {pt.techStackTags.map((tag) => (
                        <span
                          key={tag}
                          className="px-1.5 py-0.5 rounded bg-surface-container-low text-[10px] text-outline font-mono"
                        >
                          #{tag}
                        </span>
                      ))}
                    </div>
                  </div>
                ))}

                {linkedTypes.length === 0 && (
                  <div className="col-span-2 p-6 rounded-xl bg-surface-container text-center text-outline text-xs">
                    No specific project types currently bound to this checklist.
                  </div>
                )}
              </div>

              {/* Linked Module Card */}
              {linkedModule && (
                <div className="p-4 rounded-xl bg-surface-container border border-primary/30 mt-4">
                  <div className="text-xs font-bold uppercase tracking-wider text-primary mb-2 flex items-center gap-1.5">
                    <span className="material-symbols-outlined text-[16px]">extension</span>
                    <span>Execution Module Engine</span>
                  </div>
                  <div className="flex items-center justify-between flex-wrap gap-2">
                    <div>
                      <h4 className="text-sm font-bold text-on-surface">
                        {linkedModule.name} ({linkedModule.code})
                      </h4>
                      <p className="text-xs text-outline mt-0.5">
                        Engine: <span className="text-secondary font-mono">{linkedModule.scannerEngine}</span>
                      </p>
                    </div>
                    <span className="px-2.5 py-1 rounded bg-secondary/15 text-secondary text-xs font-semibold border border-secondary/30">
                      SLA: {linkedModule.defaultSla}
                    </span>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* TAB 5: RAW SCHEMA */}
          {activeTab === 'raw' && (
            <div className="space-y-4">
              <div className="p-4 rounded-xl bg-surface-container border border-surface-container-high space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold uppercase tracking-wider text-outline">
                    Complete Model Schema (Including all GRC fields)
                  </span>
                  <button
                    onClick={() =>
                      handleCopy(JSON.stringify(checklist, null, 2), 'Checklist JSON')
                    }
                    className="px-2.5 py-1 rounded bg-surface-container-highest hover:bg-surface-bright text-xs text-primary transition-colors flex items-center gap-1"
                  >
                    <span className="material-symbols-outlined text-xs">code</span>
                    <span>Copy JSON</span>
                  </button>
                </div>
                <pre className="p-3 rounded-lg bg-surface-container-lowest text-[11px] font-mono text-outline overflow-x-auto max-h-96 border border-surface-container-high">
                  {JSON.stringify(checklist, null, 2)}
                </pre>
              </div>
            </div>
          )}
        </div>

        {/* Drawer Bottom Actions Footer */}
        <div className="p-4 bg-surface-container border-t border-surface-container-high/60 flex items-center justify-between gap-3">
          <button
            onClick={onClose}
            className="px-4 py-2 rounded-xl bg-surface-container-high hover:bg-surface-bright text-xs font-semibold text-on-surface transition-colors"
          >
            Close View
          </button>

          <div className="flex items-center gap-2">
            {canManage ? (
              <>
                {onClone && (
                  <button
                    onClick={() => onClone(checklist)}
                    className="px-3 py-2 rounded-xl bg-surface-container-high hover:bg-surface-bright text-xs font-semibold text-on-surface border border-surface-container-highest transition-colors flex items-center gap-1.5 cursor-pointer"
                  >
                    <span className="material-symbols-outlined text-[16px]">content_copy</span>
                    <span>Clone as Variant</span>
                  </button>
                )}
                {onDelete && (
                  <button
                    onClick={() => onDelete(checklist)}
                    className="px-3.5 py-2 rounded-xl bg-error-container/20 hover:bg-error-container/40 text-error text-xs font-semibold border border-error/30 transition-colors flex items-center gap-1.5 cursor-pointer"
                  >
                    <span className="material-symbols-outlined text-[16px]">delete</span>
                    <span>Delete</span>
                  </button>
                )}
                {onEdit && (
                  <button
                    onClick={() => onEdit(checklist)}
                    className="px-4 py-2 rounded-xl bg-primary text-on-primary hover:bg-primary-fixed text-xs font-bold transition-all shadow-md flex items-center gap-1.5 cursor-pointer"
                  >
                    <span className="material-symbols-outlined text-[16px]">edit</span>
                    <span>Edit Checklist</span>
                  </button>
                )}
              </>
            ) : (
              <div
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-surface-container-highest text-outline text-xs font-medium cursor-not-allowed border border-outline/20"
                title="Only System Admin and Security Admin can edit or delete checklists"
              >
                <span className="material-symbols-outlined text-[15px]">lock</span>
                <span>Modifications Locked (View-Only)</span>
              </div>
            )}
          </div>
        </div>
      </div>
    </>
  );
};
