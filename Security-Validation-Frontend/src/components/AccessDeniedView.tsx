import React from 'react';
import { ScreenId, UserRole } from '../types';
import { getRolePermissions, getDefaultScreenForRole } from '../utils/permissions';

interface AccessDeniedViewProps {
  attemptedScreen: ScreenId;
  userRole: UserRole;
  onNavigate: (screen: ScreenId) => void;
  canSwitchRole?: boolean;
  onSwitchRole?: (role: UserRole) => void;
}

export const AccessDeniedView: React.FC<AccessDeniedViewProps> = ({
  attemptedScreen,
  userRole,
  onNavigate,
  canSwitchRole,
  onSwitchRole,
}) => {
  const perms = getRolePermissions(userRole);
  const fallbackScreen = getDefaultScreenForRole(userRole);

  const getScreenTitle = (screen: ScreenId) => {
    switch (screen) {
      case 'system-admin':
        return 'System Administration Console';
      case 'security-admin':
        return 'Security Admin Dashboard';
      case 'decision-gate':
        return 'Compliance Decision Gate';
      case 'scan-launcher':
        return 'Scan Execution Engine';
      case 'rbac-matrix':
        return 'Roles & Permissions Matrix';
      default:
        return screen;
    }
  };

  return (
    <div className="flex flex-col items-center justify-center min-h-[calc(100vh-8rem)] p-6 text-center animate-in fade-in zoom-in-95">
      <div className="max-w-lg w-full bg-surface-container-lowest border border-error/30 rounded-2xl p-8 shadow-2xl relative overflow-hidden">
        {/* Warning Accent Banner */}
        <div className="absolute top-0 left-0 right-0 h-1 bg-gradient-to-r from-error via-sky-500 to-error" />

        <div className="w-16 h-16 rounded-2xl bg-error/10 border border-error/20 text-error flex items-center justify-center mx-auto mb-4">
          <span className="material-symbols-outlined text-[36px]">gpp_bad</span>
        </div>

        <span className="px-3 py-1 rounded-full text-xs font-mono font-bold uppercase tracking-wider bg-error/15 text-error border border-error/30">
          403 Forbidden • Access Restricted
        </span>

        <h2 className="font-headline-lg text-xl font-bold text-on-surface mt-4 mb-2">
          Insufficient Role Entitlement
        </h2>

        <p className="font-body-md text-sm text-outline mb-6 leading-relaxed">
          Your current role (<strong className="text-on-surface">{perms.displayName}</strong>) is not granted permission to access{' '}
          <strong className="text-on-surface">{getScreenTitle(attemptedScreen)}</strong> under Sentinel&apos;s cryptographically enforced RBAC policy.
        </p>

        {/* Security Policy Details Card */}
        <div className="p-3.5 rounded-xl bg-surface-container-low border border-surface-container text-left mb-6 space-y-2 text-xs">
          <div className="flex items-center justify-between">
            <span className="text-outline">Active Role:</span>
            <span className="font-mono font-bold text-on-surface uppercase">{userRole}</span>
          </div>
          <div className="flex items-center justify-between">
            <span className="text-outline">Required Permission:</span>
            <span className="font-mono text-error font-semibold">
              {attemptedScreen === 'system-admin'
                ? 'admin:system.root_control'
                : attemptedScreen === 'security-admin'
                ? 'admin:secops.fleet_oversight'
                : 'gate:compliance.approval_lock'}
            </span>
          </div>
          <div className="flex items-center justify-between">
            <span className="text-outline">Role Change Policy:</span>
            <span className="font-mono text-outline">
              {canSwitchRole ? 'System Admin Impersonation Allowed' : 'Strict Lock • Managed by System Admin'}
            </span>
          </div>
        </div>

        <div className="flex flex-col sm:flex-row items-center justify-center gap-3">
          <button
            onClick={() => onNavigate(fallbackScreen)}
            className="w-full sm:w-auto px-5 py-2.5 rounded-xl bg-primary hover:bg-primary/90 text-on-primary font-body-sm text-xs font-bold transition-all shadow-md cursor-pointer flex items-center justify-center gap-2"
          >
            <span className="material-symbols-outlined text-[18px]">arrow_back</span>
            <span>Return to Allowed Workspace</span>
          </button>

          {canSwitchRole && onSwitchRole && (
            <button
              onClick={() => onSwitchRole('system-admin')}
              className="w-full sm:w-auto px-4 py-2.5 rounded-xl bg-surface-container hover:bg-surface-container-high text-on-surface font-body-sm text-xs font-semibold border border-surface-container-high transition-colors cursor-pointer flex items-center justify-center gap-1.5"
            >
              <span className="material-symbols-outlined text-[18px] text-secondary">admin_panel_settings</span>
              <span>Revert to System Admin</span>
            </button>
          )}
        </div>
      </div>
    </div>
  );
};
