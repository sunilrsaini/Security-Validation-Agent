import { ScreenId, UserRole } from '../types';

export interface RolePermissions {
  role: UserRole;
  displayName: string;
  roleTitle: string;
  canSwitchRolesRuntime: boolean;
  allowedScreens: ScreenId[];
  canManageCatalog: boolean;
  canLaunchScan: boolean;
  canApproveDecisionGate: boolean;
  canAccessSystemAdmin: boolean;
  canManageUsers: boolean;
  canEditRbac: boolean;
  canSuppressFindings: boolean;
}

export const ROLE_PERMISSIONS_CONFIG: Record<UserRole, RolePermissions> = {
  'system-admin': {
    role: 'system-admin',
    displayName: 'System Admin',
    roleTitle: 'Platform Owner & Infrastructure Root',
    canSwitchRolesRuntime: true, // Only System Admin can change roles at runtime!
    allowedScreens: [
      'system-admin',
      'security-admin',
      'security-user',
      'security-catalog',
      'scan-launcher',
      'live-progress',
      'scan-history',
      'scan-details',
      'decision-gate',
      'rbac-matrix',
      'user-management',
      'audit-logs',
      'compliance-audit',
      'report-center',
    ],
    canManageCatalog: true,
    canLaunchScan: true,
    canApproveDecisionGate: true,
    canAccessSystemAdmin: true,
    canManageUsers: true,
    canEditRbac: true,
    canSuppressFindings: true,
  },
  'security-admin': {
    role: 'security-admin',
    displayName: 'Security Admin',
    roleTitle: 'SecOps Lead & Gate Approver',
    canSwitchRolesRuntime: false, // Non-system admins cannot switch roles
    allowedScreens: [
      'security-admin',
      'security-catalog',
      'scan-launcher',
      'live-progress',
      'scan-history',
      'scan-details',
      'decision-gate',
      'rbac-matrix',
      'audit-logs',
      'compliance-audit',
      'report-center',
    ],
    canManageCatalog: true,
    canLaunchScan: true,
    canApproveDecisionGate: true,
    canAccessSystemAdmin: false, // Forbidden
    canManageUsers: false,
    canEditRbac: false,
    canSuppressFindings: true,
  },
  'security-user': {
    role: 'security-user',
    displayName: 'Security User',
    roleTitle: 'AppSec Engineer',
    canSwitchRolesRuntime: false, // Non-system admins cannot switch roles
    allowedScreens: [
      'security-user',
      'security-catalog',
      'scan-launcher',
      'live-progress',
      'scan-history',
      'scan-details',
      'compliance-audit',
      'report-center',
    ],
    canManageCatalog: false, // Read-only
    canLaunchScan: true,
    canApproveDecisionGate: false, // Forbidden
    canAccessSystemAdmin: false, // Forbidden
    canManageUsers: false,
    canEditRbac: false,
    canSuppressFindings: false,
  },
  'auditor': {
    role: 'auditor',
    displayName: 'User / Auditor',
    roleTitle: 'Principal Compliance Auditor',
    canSwitchRolesRuntime: false, // Non-system admins cannot switch roles
    allowedScreens: [
      'scan-history',
      'scan-details',
      'security-catalog',
      'decision-gate', // Read-only report view
      'rbac-matrix', // Read-only matrix
      'audit-logs',
      'compliance-audit',
      'report-center',
    ],
    canManageCatalog: false, // Read-only
    canLaunchScan: false, // Cannot execute scans
    canApproveDecisionGate: false, // Read-only, cannot approve/reject
    canAccessSystemAdmin: false, // Forbidden
    canManageUsers: false,
    canEditRbac: false,
    canSuppressFindings: false,
  },
};

export function getRolePermissions(role: UserRole): RolePermissions {
  return ROLE_PERMISSIONS_CONFIG[role] || ROLE_PERMISSIONS_CONFIG['security-user'];
}

export function isScreenAllowedForRole(screen: ScreenId, role: UserRole): boolean {
  const perms = getRolePermissions(role);
  return perms.allowedScreens.includes(screen);
}

export function getDefaultScreenForRole(role: UserRole): ScreenId {
  switch (role) {
    case 'system-admin':
      return 'system-admin';
    case 'security-admin':
      return 'security-admin';
    case 'security-user':
      return 'security-user';
    case 'auditor':
      return 'scan-history';
    default:
      return 'security-catalog';
  }
}
