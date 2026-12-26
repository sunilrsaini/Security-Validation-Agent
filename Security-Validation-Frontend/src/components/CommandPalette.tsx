import React, { useState, useEffect } from 'react';
import { ScreenId } from '../types';

interface CommandPaletteProps {
  isOpen: boolean;
  onClose: () => void;
  onNavigate: (screen: ScreenId) => void;
  onOpenAddProject?: () => void;
}

export const CommandPalette: React.FC<CommandPaletteProps> = ({
  isOpen,
  onClose,
  onNavigate,
  onOpenAddProject,
}) => {
  const [query, setQuery] = useState('');

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        if (isOpen) onClose();
      }
      if (e.key === 'Escape' && isOpen) {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  const items = [
    {
      id: 'cmd-add-prj',
      type: 'Action',
      title: 'Onboard New Target Project',
      desc: 'Register VCS repository, baseline scores & validation engines',
      screen: 'security-admin' as ScreenId,
      icon: 'create_new_folder',
      action: onOpenAddProject,
    },
    {
      id: 'sc-catalog',
      type: 'Catalog',
      title: 'Modules, Project Types & Checklists',
      desc: 'Unified single-page management for security modules, archetypes & checklists',
      screen: 'security-catalog' as ScreenId,
      icon: 'rule_folder',
    },
    {
      id: 'sc-admin',
      type: 'Dashboard',
      title: 'Security Posture Oversight',
      desc: 'Security Admin Control Gate & KPI Fleet',
      screen: 'security-admin' as ScreenId,
      icon: 'admin_panel_settings',
    },
    {
      id: 'sc-sys-admin',
      type: 'Dashboard',
      title: 'System Admin Console & Infrastructure',
      desc: 'Platform owner control plane, cluster worker nodes, user accounts & scanner engines',
      screen: 'system-admin' as ScreenId,
      icon: 'terminal',
    },
    {
      id: 'sc-users',
      type: 'Identity',
      title: 'User Management & IAM Directory',
      desc: 'Provision human identities, service accounts, MFA challenges and API tokens',
      screen: 'user-management' as ScreenId,
      icon: 'group',
    },
    {
      id: 'sc-audit',
      type: 'Audit',
      title: 'Cryptographic Audit Logs & Project Ledger',
      desc: 'Immutable temporal audit trails filterable across target projects and decision gates',
      screen: 'audit-logs' as ScreenId,
      icon: 'receipt_long',
    },
    {
      id: 'sc-launch',
      type: 'Operations',
      title: 'Validation Input & Launch',
      desc: 'Orchestrate ephemeral penetration, SAST, DAST, SCA pipelines',
      screen: 'scan-launcher' as ScreenId,
      icon: 'rocket_launch',
    },
    {
      id: 'sc-live',
      type: 'Execution',
      title: 'Live Validation Progress (SCAN-2026-0942)',
      desc: 'Active container runner logs, fuzzing worker pool, and telemetry',
      screen: 'live-progress' as ScreenId,
      icon: 'radar',
    },
    {
      id: 'sc-hist',
      type: 'Ledger',
      title: 'Complete Scan History & Differential Benchmark',
      desc: 'Temporal scan ledger and dual-scan differential comparison',
      screen: 'scan-history' as ScreenId,
      icon: 'history_edu',
    },
    {
      id: 'sc-det',
      type: 'Audit',
      title: 'Scan Details & Triage',
      desc: 'Insecure Deserialization, GraphQL introspection findings',
      screen: 'scan-details' as ScreenId,
      icon: 'compare',
    },
    {
      id: 'sc-gate',
      type: 'Governance',
      title: 'Decision Gate: Compliance Attestation',
      desc: 'Formal signing gate, WAF compensating controls, CISO approval',
      screen: 'decision-gate' as ScreenId,
      icon: 'gavel',
    },
    {
      id: 'sc-compliance',
      type: 'Compliance',
      title: 'Compliance Audit & Attestation Hub',
      desc: 'Regulatory oversight across PCI-DSS, SOC 2, ISO 27001, and NIST frameworks',
      screen: 'compliance-audit' as ScreenId,
      icon: 'verified_user',
    },
    {
      id: 'sc-reports',
      type: 'Governance',
      title: 'Security & Compliance Report Center',
      desc: 'Executive summaries, regulatory attestation dossiers, and cryptographic evidence seals',
      screen: 'report-center' as ScreenId,
      icon: 'summarize',
    },
    {
      id: 'sc-user',
      type: 'Workspace',
      title: 'Operational Security Engineer View',
      desc: 'Assigned active projects, priority triage queue, SLA timers',
      screen: 'security-user' as ScreenId,
      icon: 'shield_person',
    },
    {
      id: 'sc-rbac',
      type: 'Security',
      title: 'Roles & Permissions Matrix (RBAC v2.4)',
      desc: 'Cryptographic capability gates and SHA-256 permission audit trail',
      screen: 'rbac-matrix' as ScreenId,
      icon: 'lock_person',
    },
    {
      id: 'cve-1',
      type: 'Finding',
      title: 'CVE-2026-4192: Ingress RCE (CVSS 9.8)',
      desc: 'Critical threat surface breaching SLAs in k8s-ingress-prod',
      screen: 'scan-details' as ScreenId,
      icon: 'crisis_alert',
    },
  ];

  const filtered = items.filter(
    (i) =>
      i.title.toLowerCase().includes(query.toLowerCase()) ||
      i.desc.toLowerCase().includes(query.toLowerCase()) ||
      i.type.toLowerCase().includes(query.toLowerCase())
  );

  return (
    <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-xs flex items-start justify-center pt-20 px-4">
      <div
        className="w-full max-w-2xl bg-surface-container-lowest rounded-2xl border border-surface-container-high shadow-2xl overflow-hidden animate-in fade-in zoom-in-95 duration-150"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center px-4 py-3 border-b border-surface-container-high/60 gap-3">
          <span className="material-symbols-outlined text-outline text-[22px]">
            search
          </span>
          <input
            autoFocus
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Type a screen name, CVE, project or command..."
            className="flex-1 bg-transparent text-on-surface placeholder:text-outline text-body-md focus:outline-none"
          />
          <button
            onClick={onClose}
            className="px-2 py-0.5 rounded bg-surface-container text-outline text-code-sm hover:text-on-surface"
          >
            ESC
          </button>
        </div>

        <div className="max-h-96 overflow-y-auto p-2 space-y-1">
          {filtered.length === 0 ? (
            <div className="p-8 text-center text-outline font-code-sm text-sm">
              No matching security components or CVEs found.
            </div>
          ) : (
            filtered.map((item) => (
              <button
                key={item.id}
                onClick={() => {
                  if (item.action) {
                    item.action();
                  } else {
                    onNavigate(item.screen);
                  }
                  onClose();
                }}
                className="w-full flex items-center justify-between p-3 rounded-xl hover:bg-surface-container-high text-left transition-colors group cursor-pointer"
              >
                <div className="flex items-center gap-3">
                  <div className="w-8 h-8 rounded-lg bg-surface-container flex items-center justify-center text-primary group-hover:bg-primary group-hover:text-on-primary transition-colors flex-shrink-0">
                    <span className="material-symbols-outlined text-[18px]">
                      {item.icon}
                    </span>
                  </div>
                  <div>
                    <div className="font-body-md text-on-surface font-semibold group-hover:text-primary transition-colors">
                      {item.title}
                    </div>
                    <div className="font-body-sm text-outline text-xs">
                      {item.desc}
                    </div>
                  </div>
                </div>
                <span className="font-label-caps text-label-caps px-2 py-0.5 rounded bg-surface-container-low text-outline uppercase">
                  {item.type}
                </span>
              </button>
            ))
          )}
        </div>

        <div className="px-4 py-2 bg-surface-container-low text-outline text-code-sm text-xs flex items-center justify-between border-t border-surface-container/40">
          <span>Use arrow keys or click to navigate</span>
          <span>Sentinel Fast Search v4.19</span>
        </div>
      </div>
    </div>
  );
};
