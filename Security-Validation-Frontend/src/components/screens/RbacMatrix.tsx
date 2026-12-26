import React, { useState, useEffect } from 'react';
import { ScreenId, RbacCapability } from '../../types';
import { userService } from '../../services/userService';

interface RbacMatrixProps {
  onNavigate: (screen: ScreenId) => void;
}

export const RbacMatrix: React.FC<RbacMatrixProps> = ({ onNavigate }) => {
  const [capabilities, setCapabilities] = useState<RbacCapability[]>([]);
  const [activeRoleFilter, setActiveRoleFilter] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [commitMessage, setCommitMessage] = useState<string | null>(null);

  useEffect(() => {
    userService
      .getRbacMatrix()
      .then((data) => {
        if (data && Array.isArray(data) && data.length > 0) {
          setCapabilities(data);
        }
      })
      .catch((err) => console.warn('[RbacMatrix] Failed to load capabilities:', err));
  }, []);

  const handleCommit = () => {
    setCommitMessage('Policy changes successfully compiled to OPA bundle sha256:88fa2b');
    setTimeout(() => setCommitMessage(null), 3500);
  };

  const filteredCapabilities = capabilities.filter((cap) => {
    if (!searchQuery.trim()) return true;
    const q = searchQuery.toLowerCase();
    return (
      cap.name.toLowerCase().includes(q) ||
      cap.code.toLowerCase().includes(q) ||
      cap.scopeGroup.toLowerCase().includes(q)
    );
  });

  // Group capabilities by scopeGroup
  const groups = Array.from(new Set(filteredCapabilities.map((c) => c.scopeGroup)));

  return (
    <div className="flex flex-col w-full text-on-surface pb-16">
      {/* Toast */}
      {commitMessage && (
        <div className="fixed top-20 right-6 z-50 bg-surface-container-high border border-secondary px-5 py-3 rounded-xl shadow-2xl flex items-center gap-3 animate-in fade-in slide-in-from-top-2">
          <span className="material-symbols-outlined text-secondary text-[22px]">
            verified
          </span>
          <span className="font-code-sm text-code-sm text-on-surface font-semibold">
            {commitMessage}
          </span>
        </div>
      )}

      {/* Sub-header Breadcrumb */}
      <div className="w-full px-space-md lg:px-space-lg py-space-sm flex items-center justify-between bg-surface-container-lowest border-b border-surface-container/40">
        <div className="flex items-center gap-space-xs text-outline font-body-sm text-body-sm">
          <button
            onClick={() => onNavigate('system-admin')}
            className="hover:text-on-surface transition-colors flex items-center gap-1 cursor-pointer"
          >
            <span className="material-symbols-outlined text-[16px]">terminal</span>
            <span>System Admin Console</span>
          </button>
          <span className="text-outline-variant">/</span>
          <span className="text-outline">Access Control</span>
          <span className="text-outline-variant">/</span>
          <span className="text-on-surface font-medium">ROLES &amp; PERMISSIONS MATRIX</span>
        </div>
        <div className="flex items-center gap-space-md">
          <span className="font-code-sm text-code-sm text-secondary flex items-center gap-1">
            <span className="w-2 h-2 rounded-full bg-secondary"></span>
            OPA Engine Enforcing
          </span>
        </div>
      </div>

      <div className="w-full px-space-md lg:px-space-lg py-space-md">
        {/* Header Title & Policy Actions */}
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-space-md mb-space-md">
          <div>
            <div className="font-code-sm text-xs text-outline mb-1">
              SYSTEM ADMINISTRATION / ACCESS CONTROL / ROLES &amp; PERMISSIONS MATRIX
            </div>
            <div className="flex items-center gap-3">
              <div className="p-2 rounded-xl bg-surface-container-high text-primary">
                <span className="material-symbols-outlined text-[24px]">lock_person</span>
              </div>
              <h1 className="font-headline-lg text-headline-lg font-bold text-on-surface">
                Role-Based Access Control (RBAC) &amp; Permission Matrix
              </h1>
            </div>
            <p className="font-body-md text-outline mt-1.5 max-w-4xl text-sm">
              Cryptographically enforced capability gates across the Sentinel runtime environment.
              Configure granular entitlement matrices, view immutable platform baseline profiles,
              and audit privilege mutations in real-time.
            </p>
          </div>

          <div className="flex items-center gap-2 flex-wrap">
            <button
              onClick={() => alert('View reset to default')}
              className="px-3 py-2 rounded-xl bg-surface-container-high hover:bg-surface-bright text-on-surface font-body-sm text-xs font-semibold border border-surface-container transition-colors cursor-pointer flex items-center gap-1"
            >
              <span className="material-symbols-outlined text-[16px]">restart_alt</span>
              <span>RESET VIEW</span>
            </button>
            <button
              onClick={() => alert('Downloading Rego policy files')}
              className="px-3 py-2 rounded-xl bg-surface-container-high hover:bg-surface-bright text-on-surface font-body-sm text-xs font-semibold border border-surface-container transition-colors cursor-pointer flex items-center gap-1"
            >
              <span className="material-symbols-outlined text-[16px]">download</span>
              <span>EXPORT OPA POLICY</span>
            </button>
            <button
              onClick={handleCommit}
              className="px-4 py-2 rounded-xl bg-primary text-on-primary font-body-sm text-xs font-semibold hover:bg-primary-container hover:text-on-primary-container transition-all shadow-md cursor-pointer flex items-center gap-1.5"
            >
              <span className="material-symbols-outlined text-[18px]">verified</span>
              <span>COMMIT POLICY CHANGES</span>
            </button>
          </div>
        </div>

        {/* Enforcement Notice Banner */}
        <div className="p-space-md rounded-xl bg-surface-container-lowest border border-secondary/30 mb-space-lg flex items-center justify-between gap-space-md flex-wrap">
          <div className="flex items-center gap-3">
            <span className="material-symbols-outlined text-secondary text-[22px] flex-shrink-0">
              shield
            </span>
            <div className="font-body-sm text-xs text-outline leading-relaxed">
              <strong className="text-secondary font-bold uppercase">ENFORCEMENT NOTICE:</strong>{' '}
              System Admin permissions are system-enforced and immutable. Changes to Security
              Admin, Security User, and User roles will generate an immutable audit log entry
              (SEC-AUDIT-2026) and require dual-key administrative confirmation before propagation.
            </div>
          </div>
          <span className="font-code-sm text-xs px-2.5 py-1 rounded bg-surface-container text-secondary font-bold flex-shrink-0">
            OPA ENGINE: ENFORCING
          </span>
        </div>

        {/* 4 Role Posture Cards */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-space-md mb-space-lg">
          {/* Card 1: System Admin */}
          <div className="kpi-card bg-surface-container-lowest p-space-md rounded-xl border border-surface-container/50 dark:border-primary shadow-sm flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between mb-1">
                <span className="font-label-caps text-[10px] text-tertiary-fixed-dim uppercase">
                  ROOT AUTHORITY
                </span>
                <span className="material-symbols-outlined text-outline text-[16px]">lock</span>
              </div>
              <div className="font-headline-sm text-base font-bold text-on-surface">
                System Admin
              </div>
              <div className="flex items-baseline gap-1 my-2">
                <span className="font-headline-xl text-2xl font-bold text-on-surface">3</span>
                <span className="font-code-sm text-xs text-outline">Active Users</span>
              </div>
              <p className="font-body-sm text-outline text-xs line-clamp-2">
                Platform-wide root execution, crypto keys orchestration, core cluster boundaries.
              </p>
            </div>
            <div className="flex items-center justify-between font-code-sm text-[11px] text-outline pt-2 border-t border-surface-container/40 mt-3">
              <span>Immutable Base</span>
              <span className="text-primary font-bold">Hardcoded v4.19</span>
            </div>
          </div>

          {/* Card 2: Security Admin */}
          <div className="kpi-card bg-surface-container-lowest p-space-md rounded-xl border border-primary/40 dark:border-primary shadow-sm flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between mb-1">
                <span className="font-label-caps text-[10px] text-primary uppercase">
                  SECOPS LEAD
                </span>
                <span className="material-symbols-outlined text-primary text-[16px]">
                  security
                </span>
              </div>
              <div className="font-headline-sm text-base font-bold text-on-surface">
                Security Admin
              </div>
              <div className="flex items-baseline gap-1 my-2">
                <span className="font-headline-xl text-2xl font-bold text-primary">8</span>
                <span className="font-code-sm text-xs text-outline">Active Users</span>
              </div>
              <p className="font-body-sm text-outline text-xs line-clamp-2">
                Full vulnerability management, scan pipeline authority, policy exceptions.
              </p>
            </div>
            <div className="flex items-center justify-between font-code-sm text-[11px] text-outline pt-2 border-t border-surface-container/40 mt-3">
              <span>Policy Updated</span>
              <span className="text-secondary font-bold">3d ago (09:15 UTC)</span>
            </div>
          </div>

          {/* Card 3: Security User */}
          <div className="kpi-card bg-surface-container-lowest p-space-md rounded-xl border border-surface-container/50 dark:border-primary shadow-sm flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between mb-1">
                <span className="font-label-caps text-[10px] text-secondary uppercase">
                  ANALYST TIER
                </span>
                <span className="material-symbols-outlined text-secondary text-[16px]">
                  shield_person
                </span>
              </div>
              <div className="font-headline-sm text-base font-bold text-on-surface">
                Security User
              </div>
              <div className="flex items-baseline gap-1 my-2">
                <span className="font-headline-xl text-2xl font-bold text-secondary">24</span>
                <span className="font-code-sm text-xs text-outline">Active Users</span>
              </div>
              <p className="font-body-sm text-outline text-xs line-clamp-2">
                Scoped scan triggers, vulnerability triaging, checklist signoffs, bug verification.
              </p>
            </div>
            <div className="flex items-center justify-between font-code-sm text-[11px] text-outline pt-2 border-t border-surface-container/40 mt-3">
              <span>Policy Updated</span>
              <span className="text-secondary font-bold">Yesterday 16:30 UTC</span>
            </div>
          </div>

          {/* Card 4: User / Auditor */}
          <div className="kpi-card bg-surface-container-lowest p-space-md rounded-xl border border-surface-container/50 dark:border-primary shadow-sm flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between mb-1">
                <span className="font-label-caps text-[10px] text-outline uppercase">
                  CONSUMER TIER
                </span>
                <span className="material-symbols-outlined text-outline text-[16px]">
                  visibility
                </span>
              </div>
              <div className="font-headline-sm text-base font-bold text-on-surface">
                User / Auditor
              </div>
              <div className="flex items-baseline gap-1 my-2">
                <span className="font-headline-xl text-2xl font-bold text-on-surface">110</span>
                <span className="font-code-sm text-xs text-outline">Active Users</span>
              </div>
              <p className="font-body-sm text-outline text-xs line-clamp-2">
                Strict read-only oversight for compliance verification, audit reports download.
              </p>
            </div>
            <div className="flex items-center justify-between font-code-sm text-[11px] text-outline pt-2 border-t border-surface-container/40 mt-3">
              <span>Policy Updated</span>
              <span className="text-outline font-bold">14d ago</span>
            </div>
          </div>
        </div>

        {/* Filter Bar & Scope Legend */}
        <div className="bg-surface-container-low p-space-sm rounded-xl border border-surface-container/50 mb-space-md flex flex-col sm:flex-row items-center justify-between gap-space-sm">
          <div className="relative w-full sm:w-80">
            <span className="material-symbols-outlined absolute left-3 top-2 text-outline text-[18px]">
              search
            </span>
            <input
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search capability or code identifier..."
              className="w-full bg-surface-container-lowest text-on-surface placeholder:text-outline pl-9 pr-3 py-1.5 rounded-lg text-body-sm border border-surface-container/60 focus:ring-1 focus:ring-primary"
            />
          </div>

          <div className="flex items-center gap-space-md text-code-sm text-xs text-outline flex-wrap">
            <span className="flex items-center gap-1">
              <span className="w-2 h-2 rounded-full bg-secondary"></span>
              <span>Green = Granted</span>
            </span>
            <span className="flex items-center gap-1">
              <span className="w-2 h-2 rounded-full bg-tertiary-container"></span>
              <span>Red = Denied</span>
            </span>
            <span className="flex items-center gap-1">
              <span className="material-symbols-outlined text-[14px]">lock</span>
              <span>Immutable Gate</span>
            </span>
            <span className="text-on-surface font-semibold">
              Scope Mode: Strict Role Inheritance (RBAC v2.4)
            </span>
          </div>
        </div>

        {/* Deep Granular CRUDX Entitlement Table */}
        <div className="bg-surface-container-lowest rounded-xl border border-surface-container/50 shadow-md overflow-hidden mb-space-lg">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-surface-container-low text-outline font-label-caps text-label-caps uppercase tracking-wider border-b border-surface-container/50">
                  <th className="py-space-sm px-space-md">CAPABILITY / RESOURCE GROUP</th>
                  <th className="py-space-sm px-space-md text-center">SYSTEM ADMIN</th>
                  <th className="py-space-sm px-space-md text-center">SECURITY ADMIN</th>
                  <th className="py-space-sm px-space-md text-center">SECURITY USER</th>
                  <th className="py-space-sm px-space-md text-center">AUDITOR / USER</th>
                  <th className="py-space-sm px-space-md text-right">GRANULAR CRUDX</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-surface-container/30 text-body-sm font-body-sm">
                {groups.map((group) => {
                  const groupItems = filteredCapabilities.filter((c) => c.scopeGroup === group);
                  return (
                    <React.Fragment key={group}>
                      {/* Group Header Banner */}
                      <tr className="bg-surface-container-low/70">
                        <td
                          colSpan={6}
                          className="py-2 px-space-md font-label-caps text-xs text-primary uppercase font-bold tracking-wider"
                        >
                          <div className="flex items-center justify-between">
                            <span className="flex items-center gap-2">
                              <span className="material-symbols-outlined text-[18px]">folder</span>
                              <span>{group}</span>
                            </span>
                            <span className="text-outline font-normal lowercase text-[11px]">
                              {groupItems.length} operational scopes
                            </span>
                          </div>
                        </td>
                      </tr>

                      {groupItems.map((item, idx) => (
                        <tr
                          key={idx}
                          className="hover:bg-surface-container-low/50 transition-colors"
                        >
                          {/* Capability Name & Code */}
                          <td className="py-space-sm px-space-md">
                            <div className="flex flex-col">
                              <span className="font-body-md font-semibold text-on-surface">
                                {item.name}
                              </span>
                              <span className="font-code-sm text-outline text-xs mt-0.5">
                                {item.code}
                              </span>
                            </div>
                          </td>

                          {/* System Admin */}
                          <td className="py-space-sm px-space-md text-center">
                            <span
                              className={`font-code-sm text-xs px-2 py-0.5 rounded font-bold ${
                                item.systemAdmin === 'NONE'
                                  ? 'bg-surface-container text-outline'
                                  : 'bg-secondary/20 text-secondary'
                              }`}
                            >
                              {item.systemAdmin}
                            </span>
                          </td>

                          {/* Security Admin */}
                          <td className="py-space-sm px-space-md text-center">
                            <span
                              className={`font-code-sm text-xs px-2 py-0.5 rounded font-bold ${
                                item.securityAdmin === 'NONE'
                                  ? 'bg-surface-container text-outline'
                                  : 'bg-secondary/20 text-secondary'
                              }`}
                            >
                              {item.securityAdmin}
                            </span>
                          </td>

                          {/* Security User */}
                          <td className="py-space-sm px-space-md text-center">
                            <span
                              className={`font-code-sm text-xs px-2 py-0.5 rounded font-bold ${
                                item.securityUser === 'NONE'
                                  ? 'bg-surface-container text-outline'
                                  : item.securityUser === 'READ'
                                  ? 'bg-primary/20 text-primary'
                                  : 'bg-secondary/20 text-secondary'
                              }`}
                            >
                              {item.securityUser}
                            </span>
                          </td>

                          {/* Auditor User */}
                          <td className="py-space-sm px-space-md text-center">
                            <span
                              className={`font-code-sm text-xs px-2 py-0.5 rounded font-bold ${
                                item.auditorUser === 'NONE'
                                  ? 'bg-surface-container text-outline'
                                  : 'bg-surface-container text-primary font-semibold'
                              }`}
                            >
                              {item.auditorUser}
                            </span>
                          </td>

                          {/* Action Tags */}
                          <td className="py-space-sm px-space-md text-right">
                            <div className="flex items-center justify-end gap-1 flex-wrap">
                              {item.actionTags.map((tag, tIdx) => (
                                <span
                                  key={tIdx}
                                  className="font-code-sm text-[10px] px-1.5 py-0.5 rounded bg-surface-container text-outline font-semibold"
                                >
                                  {tag}
                                </span>
                              ))}
                            </div>
                          </td>
                        </tr>
                      ))}
                    </React.Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        {/* Cryptographic Permission Audit Trail */}
        <div className="bg-surface-container-lowest p-space-lg rounded-xl border border-surface-container/50 shadow-md">
          <div className="flex items-center justify-between pb-space-sm border-b border-surface-container/40 mb-space-md">
            <div className="flex items-center gap-2">
              <span className="material-symbols-outlined text-primary text-[20px]">
                receipt_long
              </span>
              <div>
                <h3 className="font-headline-sm text-base font-semibold text-on-surface">
                  Recent Permission Audit Trail
                </h3>
                <span className="font-code-sm text-xs text-outline">
                  Cryptographically witnessed RBAC delta operations (SHA-256 Chained)
                </span>
              </div>
            </div>
            <button
              onClick={() => alert('Full audit log stream opened')}
              className="font-code-sm text-xs text-primary hover:underline flex items-center gap-1 cursor-pointer"
            >
              <span>OPEN FULL AUDIT LOG</span>
              <span className="material-symbols-outlined text-[14px]">arrow_forward</span>
            </button>
          </div>

          <div className="space-y-space-sm font-code-sm text-xs">
            {/* Trail 1 */}
            <div className="p-space-sm rounded-xl bg-surface-container-low border border-surface-container/40 flex items-center justify-between gap-space-sm">
              <div className="flex items-center gap-3">
                <span className="material-symbols-outlined text-secondary text-[20px]">
                  verified_user
                </span>
                <div>
                  <div className="text-on-surface">
                    <strong>Elena Vance</strong> (SecOps Lead) modified Security User{' '}
                    <span className="text-primary font-bold">&quot;Execute Scans&quot;</span> permission
                    on project scope
                  </div>
                  <div className="text-outline text-[11px] mt-0.5">
                    TX_ID: 0x9f4a...e12a • Scope: Target Cluster US-EAST • Reason: RFC-881 Automated
                    pipeline delegation
                  </div>
                </div>
              </div>
              <span className="text-outline text-right whitespace-nowrap">Yesterday 16:30 UTC</span>
            </div>

            {/* Trail 2 */}
            <div className="p-space-sm rounded-xl bg-surface-container-low border border-surface-container/40 flex items-center justify-between gap-space-sm">
              <div className="flex items-center gap-3">
                <span className="material-symbols-outlined text-primary text-[20px]">group_add</span>
                <div>
                  <div className="text-on-surface">
                    <strong>Marcus Holloway</strong> (Platform Owner) bound 2 new users to{' '}
                    <span className="text-secondary font-bold">&quot;User (Auditor / Read-Only)&quot;</span>{' '}
                    role
                  </div>
                  <div className="text-outline text-[11px] mt-0.5">
                    TX_ID: 0x3d8c...7b04 • Identities: auditor.soc2@acme.corp, compliance@acme.corp
                  </div>
                </div>
              </div>
              <span className="text-outline text-right whitespace-nowrap">Oct 24, 09:12 UTC</span>
            </div>

            {/* Trail 3 */}
            <div className="p-space-sm rounded-xl bg-surface-container-low border border-surface-container/40 flex items-center justify-between gap-space-sm">
              <div className="flex items-center gap-3">
                <span className="material-symbols-outlined text-tertiary text-[20px]">gavel</span>
                <div>
                  <div className="text-on-surface">
                    <strong>Elena Vance</strong> (SecOps Lead) enacted Decision Gate signoff
                    prerequisite for{' '}
                    <span className="text-tertiary font-bold">&quot;Production High-Risk Suppress&quot;</span>
                  </div>
                  <div className="text-outline text-[11px] mt-0.5">
                    TX_ID: 0x11b9...ca90 • Mandatory dual-approval protocol verified
                  </div>
                </div>
              </div>
              <span className="text-outline text-right whitespace-nowrap">Oct 22, 14:05 UTC</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
