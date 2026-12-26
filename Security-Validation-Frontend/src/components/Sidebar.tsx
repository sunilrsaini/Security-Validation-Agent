import React from 'react';
import { ScreenId, UserRole, UserProfile } from '../types';
import { SentinelLogo } from './SentinelLogo';
import { isScreenAllowedForRole, getRolePermissions } from '../utils/permissions';

interface SidebarProps {
  currentScreen: ScreenId;
  onNavigate: (screen: ScreenId) => void;
  isOpen: boolean;
  userRole?: UserRole;
  currentUser?: UserProfile;
  onLogout?: () => void;
  isSimulating?: boolean;
  onRevertToSystemAdmin?: () => void;
  onCloseMobile?: () => void;
  onOpenAddProject?: () => void;
  theme?: 'dark' | 'light';
  onToggleTheme?: () => void;
}

export const Sidebar: React.FC<SidebarProps> = ({
  currentScreen,
  onNavigate,
  isOpen,
  userRole = 'system-admin',
  currentUser,
  onLogout,
  isSimulating = false,
  onRevertToSystemAdmin,
  onCloseMobile,
  onOpenAddProject,
  theme = 'light',
  onToggleTheme,
}) => {
  const handleNav = (screen: ScreenId) => {
    onNavigate(screen);
    if (onCloseMobile) onCloseMobile();
  };

  const navItemClass = (isActive: boolean) =>
    `flex items-center gap-space-sm px-space-sm py-2 rounded-xl transition-all cursor-pointer text-left w-full ${
      isActive
        ? 'bg-[#38bdf8]/15 text-[#38bdf8] font-bold border-l-4 border-[#38bdf8] rounded-l-none shadow-xs'
        : 'text-[#d1d5db] hover:bg-[#1a1a1a] hover:text-white'
    }`;

  const perms = getRolePermissions(userRole);

  return (
    <>
      {/* Mobile Backdrop */}
      {isOpen && (
        <div
          className="fixed inset-0 bg-black/60 backdrop-blur-xs z-40 lg:hidden"
          onClick={onCloseMobile}
        />
      )}

      <aside
        data-bs-theme="dark"
        className={`fixed left-0 top-0 h-full w-72 bg-[#000000] text-white z-50 flex flex-col shadow-[2px_0_12px_rgba(0,0,0,0.35)] transition-transform duration-200 border-r border-[#262626] ${
          isOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'
        }`}
      >
        {/* Brand Header */}
        <div className="h-16 px-space-lg flex items-center justify-between bg-[#000000] border-b border-[#262626]">
          <div
            className="flex items-center gap-space-sm cursor-pointer"
            onClick={() => handleNav('security-admin')}
          >
            {/* Sentinel Logo */}
            <SentinelLogo className="h-8 w-8 object-contain shrink-0" size={32} />
            <div className="flex flex-col">
              <span className="font-headline-sm text-headline-sm text-white tracking-tight leading-none font-bold">
                SENTINEL
              </span>
              <span className="font-label-caps text-label-caps text-[#38bdf8] tracking-wider uppercase font-bold text-[10px]">
                Security Validation
              </span>
            </div>
          </div>
          <button
            className="text-[#9ca3af] hover:text-white p-space-xs transition-colors rounded-lg hover:bg-[#1f1f1f]"
            type="button"
            title="Toggle Console View"
            onClick={() => handleNav('security-admin')}
          >
            <span className="material-symbols-outlined text-[18px]">
              dock_to_right
            </span>
          </button>
        </div>

        {/* Node Status Pill */}
        <div className="px-space-md py-space-sm">
          <div className="flex items-center justify-between px-space-sm py-space-xs rounded-xl bg-[#141414] border border-[#2b2b2b]">
            <div className="flex items-center gap-space-sm">
              <span className="w-2 h-2 rounded-full bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.7)] animate-pulse"></span>
              <span className="font-code-sm text-code-sm text-white font-medium">
                PROD-EAST-01
              </span>
            </div>
            <span className="font-label-caps text-label-caps px-2 py-0.5 rounded-md bg-[#202020] text-emerald-400 font-code-sm font-bold border border-emerald-500/30">
              ONLINE
            </span>
          </div>
        </div>

        {/* Scrollable Navigation Tree */}
        <nav className="flex-1 overflow-y-auto px-space-md py-space-sm pb-8 space-y-space-md text-body-md">
          {/* Dashboards */}
          <div className="space-y-space-xs">
            <div className="px-space-sm font-label-caps text-label-caps uppercase text-[#888888] tracking-wider flex items-center justify-between">
              <span>Dashboards</span>
              <span className="text-[10px] font-mono text-emerald-400 font-bold uppercase">{userRole.replace('-', ' ')}</span>
            </div>

            {/* System Admin Dashboard: system-admin only */}
            {isScreenAllowedForRole('system-admin', userRole) && (
              <button
                onClick={() => handleNav('system-admin')}
                className={navItemClass(currentScreen === 'system-admin')}
              >
                <span className={`material-symbols-outlined text-[20px] ${currentScreen === 'system-admin' ? 'text-[#38bdf8]' : 'text-[#9ca3af]'}`}>
                  terminal
                </span>
                <span>System Admin</span>
              </button>
            )}

            {/* Security Admin Dashboard: system-admin and security-admin */}
            {isScreenAllowedForRole('security-admin', userRole) && (
              <button
                onClick={() => handleNav('security-admin')}
                className={navItemClass(currentScreen === 'security-admin')}
              >
                <span className={`material-symbols-outlined text-[20px] ${currentScreen === 'security-admin' ? 'text-[#38bdf8]' : 'text-[#9ca3af]'}`}>
                  admin_panel_settings
                </span>
                <span>Security Admin</span>
              </button>
            )}

            {/* Security User Dashboard: system-admin, security-admin, security-user */}
            {isScreenAllowedForRole('security-user', userRole) && (
              <button
                onClick={() => handleNav('security-user')}
                className={navItemClass(currentScreen === 'security-user')}
              >
                <span className={`material-symbols-outlined text-[20px] ${currentScreen === 'security-user' ? 'text-[#38bdf8]' : 'text-[#9ca3af]'}`}>
                  shield_person
                </span>
                <span>Operator Workspace</span>
              </button>
            )}

            {/* Auditor Dashboard: auditor */}
            {userRole === 'auditor' && (
              <button
                onClick={() => handleNav('scan-history')}
                className={navItemClass(currentScreen === 'scan-history')}
              >
                <span className={`material-symbols-outlined text-[20px] ${currentScreen === 'scan-history' ? 'text-[#38bdf8]' : 'text-[#9ca3af]'}`}>
                  analytics
                </span>
                <span>Auditor Findings Ledger</span>
              </button>
            )}
          </div>

          {/* Security Operations */}
          <div className="space-y-space-xs">
            <div className="px-space-sm font-label-caps text-label-caps uppercase text-[#888888] tracking-wider">
              Security Operations
            </div>
            <div className="flex items-center justify-between group">
              <button
                onClick={() => handleNav(userRole === 'security-user' ? 'security-user' : userRole === 'auditor' ? 'scan-history' : 'security-admin')}
                className={navItemClass(false)}
              >
                <span className="material-symbols-outlined text-[20px] text-[#9ca3af]">
                  folder_special
                </span>
                <span className="flex-1">Projects Portfolio</span>
              </button>
              {onOpenAddProject && (userRole === 'system-admin' || userRole === 'security-admin') && (
                <button
                  onClick={(e) => {
                    e.stopPropagation();
                    onOpenAddProject();
                  }}
                  className="p-1 rounded-md text-[#9ca3af] hover:text-[#38bdf8] hover:bg-[#1f1f1f] transition-colors cursor-pointer mr-1"
                  title="Onboard New Target Project (Admin Only)"
                  type="button"
                >
                  <span className="material-symbols-outlined text-[16px]">add</span>
                </button>
              )}
            </div>

            {/* Modules, Project Types & Checklists Single-Page Option */}
            {isScreenAllowedForRole('security-catalog', userRole) && (
              <button
                onClick={() => handleNav('security-catalog')}
                className={navItemClass(currentScreen === 'security-catalog')}
              >
                <span className={`material-symbols-outlined text-[20px] ${currentScreen === 'security-catalog' ? 'text-[#38bdf8]' : 'text-[#9ca3af]'}`}>
                  rule_folder
                </span>
                <span className="flex-1 text-left">Modules & Checklists</span>
                <span className="px-1.5 py-0.2 rounded text-[10px] bg-emerald-500/15 text-emerald-400 font-mono font-semibold border border-emerald-500/30">
                  Catalog
                </span>
              </button>
            )}

            {/* Launch Scan - Allowed for non-auditors */}
            {isScreenAllowedForRole('scan-launcher', userRole) ? (
              <button
                onClick={() => handleNav('scan-launcher')}
                className={navItemClass(currentScreen === 'scan-launcher')}
              >
                <span className={`material-symbols-outlined text-[20px] ${currentScreen === 'scan-launcher' ? 'text-[#38bdf8]' : 'text-[#9ca3af]'}`}>
                  rocket_launch
                </span>
                <span>Launch Scan</span>
              </button>
            ) : userRole === 'auditor' ? (
              <div
                className="flex items-center gap-space-sm px-space-sm py-space-xs text-[#555555] cursor-not-allowed select-none"
                title="Scan Execution is restricted for Auditor role per RBAC policy"
              >
                <span className="material-symbols-outlined text-[20px]">
                  lock
                </span>
                <span className="flex-1">Launch Scan</span>
                <span className="text-[10px] font-mono uppercase bg-[#202020] px-1 py-0.2 rounded text-[#888888]">Locked</span>
              </div>
            ) : null}

            {/* Findings Workspace / Scan History */}
            {isScreenAllowedForRole('scan-history', userRole) && (
              <button
                onClick={() => handleNav('scan-history')}
                className={navItemClass(currentScreen === 'scan-history')}
              >
                <span className={`material-symbols-outlined text-[20px] ${currentScreen === 'scan-history' ? 'text-[#38bdf8]' : 'text-[#9ca3af]'}`}>
                  biotech
                </span>
                <span>Findings Workspace</span>
              </button>
            )}

            {/* Scan Management / Details */}
            {isScreenAllowedForRole('scan-details', userRole) && (
              <button
                onClick={() => handleNav('scan-details')}
                className={navItemClass(
                  currentScreen === 'scan-details' || currentScreen === 'live-progress'
                )}
              >
                <span className={`material-symbols-outlined text-[20px] ${currentScreen === 'scan-details' || currentScreen === 'live-progress' ? 'text-[#38bdf8]' : 'text-[#9ca3af]'}`}>
                  radar
                </span>
                <span>Scan Management</span>
              </button>
            )}
          </div>

          {/* Governance & Reports */}
          <div className="space-y-space-xs">
            <div className="px-space-sm font-label-caps text-label-caps uppercase text-[#888888] tracking-wider">
              Governance & Reports
            </div>
            
            {/* Report Center */}
            {isScreenAllowedForRole('report-center', userRole) && (
              <button
                onClick={() => handleNav('report-center')}
                className={navItemClass(currentScreen === 'report-center')}
              >
                <span className={`material-symbols-outlined text-[20px] ${currentScreen === 'report-center' ? 'text-[#38bdf8]' : 'text-[#9ca3af]'}`}>
                  summarize
                </span>
                <span>Report Center</span>
              </button>
            )}

            {/* Decision Gate - Restricted for regular Security Users */}
            {isScreenAllowedForRole('decision-gate', userRole) && (
              <button
                onClick={() => handleNav('decision-gate')}
                className={navItemClass(currentScreen === 'decision-gate')}
              >
                <span className={`material-symbols-outlined text-[20px] ${currentScreen === 'decision-gate' ? 'text-[#38bdf8]' : 'text-[#9ca3af]'}`}>
                  gavel
                </span>
                <span>Decision Gate</span>
              </button>
            )}

            {/* Compliance Audit */}
            {isScreenAllowedForRole('compliance-audit', userRole) && (
              <button
                onClick={() => handleNav('compliance-audit')}
                className={navItemClass(currentScreen === 'compliance-audit')}
              >
                <span className={`material-symbols-outlined text-[20px] ${currentScreen === 'compliance-audit' ? 'text-[#38bdf8]' : 'text-[#9ca3af]'}`}>
                  verified_user
                </span>
                <span>Compliance Audit</span>
              </button>
            )}
          </div>

          {/* System & Admin - Filtered strictly by permissions */}
          {(isScreenAllowedForRole('system-admin', userRole) ||
            isScreenAllowedForRole('user-management', userRole) ||
            isScreenAllowedForRole('rbac-matrix', userRole) ||
            isScreenAllowedForRole('audit-logs', userRole)) && (
            <div className="space-y-space-xs">
              <div className="px-space-sm font-label-caps text-label-caps uppercase text-[#888888] tracking-wider">
                System & Admin
              </div>

              {/* Platform Console (system-admin only) */}
              {isScreenAllowedForRole('system-admin', userRole) && (
                <button
                  onClick={() => handleNav('system-admin')}
                  className={navItemClass(currentScreen === 'system-admin')}
                >
                  <span className={`material-symbols-outlined text-[20px] ${currentScreen === 'system-admin' ? 'text-[#38bdf8]' : 'text-[#9ca3af]'}`}>
                    terminal
                  </span>
                  <span>Platform Console</span>
                </button>
              )}

              {/* User Management (system-admin only) */}
              {isScreenAllowedForRole('user-management', userRole) && (
                <button
                  onClick={() => handleNav('user-management')}
                  className={navItemClass(currentScreen === 'user-management')}
                >
                  <span className={`material-symbols-outlined text-[20px] ${currentScreen === 'user-management' ? 'text-[#38bdf8]' : 'text-[#9ca3af]'}`}>
                    group
                  </span>
                  <span>User Management</span>
                </button>
              )}

              {/* Roles & Permissions RBAC */}
              {isScreenAllowedForRole('rbac-matrix', userRole) && (
                <button
                  onClick={() => handleNav('rbac-matrix')}
                  className={navItemClass(currentScreen === 'rbac-matrix')}
                >
                  <span className={`material-symbols-outlined text-[20px] ${currentScreen === 'rbac-matrix' ? 'text-[#38bdf8]' : 'text-[#9ca3af]'}`}>
                    lock_person
                  </span>
                  <span>Roles & Permissions</span>
                </button>
              )}

              {/* Audit Logs */}
              {isScreenAllowedForRole('audit-logs', userRole) && (
                <button
                  onClick={() => handleNav('audit-logs')}
                  className={navItemClass(currentScreen === 'audit-logs')}
                >
                  <span className={`material-symbols-outlined text-[20px] ${currentScreen === 'audit-logs' ? 'text-[#38bdf8]' : 'text-[#9ca3af]'}`}>
                    receipt_long
                  </span>
                  <span>Audit Logs</span>
                </button>
              )}
            </div>
          )}
        </nav>

        {/* Role Simulation Indicator Badge in Sidebar */}
        {isSimulating && (
          <div className="mx-space-md my-2 p-2.5 rounded-xl bg-sky-500/10 border border-sky-500/30 text-sky-200">
            <div className="flex items-center justify-between text-xs font-semibold mb-1">
              <span className="flex items-center gap-1 text-[11px]">
                <span className="material-symbols-outlined text-[14px] text-sky-400">visibility</span>
                <span>Simulating Role</span>
              </span>
              <span className="text-[10px] uppercase font-mono px-1.5 py-0.5 rounded bg-sky-500/20 text-sky-300">
                {userRole.replace('-', ' ')}
              </span>
            </div>
            {onRevertToSystemAdmin && (
              <button
                onClick={onRevertToSystemAdmin}
                className="w-full text-center py-1 mt-1 rounded-lg bg-[#252525] hover:bg-[#333333] text-[11px] text-[#38bdf8] font-bold transition-colors cursor-pointer"
              >
                Exit Simulation ↗
              </button>
            )}
          </div>
        )}
      </aside>
    </>
  );
};
