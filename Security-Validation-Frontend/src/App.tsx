/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useState, useEffect, useCallback } from 'react';
import { ScreenId, UserRole, MonitoredProject, SecurityModule, ProjectType, SecurityChecklist, UserProfile, SystemUser, ScanRecord, SecurityReport, Finding } from './types';
import { isScreenAllowedForRole, getDefaultScreenForRole, getRolePermissions } from './utils/permissions';
import { AccessDeniedView } from './components/AccessDeniedView';
import { Sidebar } from './components/Sidebar';
import { Header } from './components/Header';
import { Footer } from './components/Footer';
import { CommandPalette } from './components/CommandPalette';
import { AddProjectModal } from './components/AddProjectModal';
import { SecurityAdminDashboard } from './components/screens/SecurityAdminDashboard';
import { ScanLauncher } from './components/screens/ScanLauncher';
import { LiveValidationProgress } from './components/screens/LiveValidationProgress';
import { ScanHistory } from './components/screens/ScanHistory';
import { ScanDetails } from './components/screens/ScanDetails';
import { DecisionGate } from './components/screens/DecisionGate';
import { SecurityUserDashboard } from './components/screens/SecurityUserDashboard';
import { RbacMatrix } from './components/screens/RbacMatrix';
import { SecurityCatalog } from './components/screens/SecurityCatalog';
import { SystemAdminDashboard } from './components/screens/SystemAdminDashboard';
import { UserManagement } from './components/screens/UserManagement';
import { AuditLogs } from './components/screens/AuditLogs';
import { ComplianceAudit } from './components/screens/ComplianceAudit';
import { ReportCenter } from './components/screens/ReportCenter';
import { LoginScreen } from './components/LoginScreen';
import { userService } from './services/userService';
import { projectService } from './services/projectService';
import { checklistService } from './services/checklistService';
import { scanService } from './services/scanService';
import { authService } from './services/authService';
import {
  useIdleTimeout,
  IDLE_STORAGE_KEY,
  DEFAULT_IDLE_TIMEOUT_MS,
  DEFAULT_WARNING_DURATION_MS,
} from './hooks/useIdleTimeout';
import { IdleTimeoutModal } from './components/IdleTimeoutModal';

export default function App() {
  const [isAuthenticated, setIsAuthenticated] = useState<boolean>(() => {
    try {
      const token = localStorage.getItem('sentinel_access_token');
      const saved = localStorage.getItem('sentinel_is_authenticated');
      if (!token || saved !== 'true') return false;

      // Inactivity expiration check: verify if inactive for > 5 min before reload
      const lastActivity = localStorage.getItem(IDLE_STORAGE_KEY);
      if (lastActivity) {
        const elapsed = Date.now() - parseInt(lastActivity, 10);
        if (elapsed > DEFAULT_IDLE_TIMEOUT_MS) {
          authService.logout('timeout');
          return false;
        }
      }
      return true;
    } catch {
      return false;
    }
  });

  // Sentinel Boosted Light & Dark Mode (Persisted in localStorage & synced to HTML data-bs-theme)
  const [theme, setTheme] = useState<'dark' | 'light'>(() => {
    try {
      const initialized = localStorage.getItem('sentinel_theme_default_v3');
      if (!initialized) {
        localStorage.setItem('sentinel_theme_default_v3', 'true');
        localStorage.setItem('sentinel_theme', 'dark');
        return 'dark';
      }
      const saved = localStorage.getItem('sentinel_theme');
      if (saved === 'light' || saved === 'dark') return saved;
      return 'dark'; // Sentinel dark mode default
    } catch {
      return 'dark';
    }
  });

  useEffect(() => {
    try {
      localStorage.setItem('sentinel_theme', theme);
    } catch (e) {
      console.error(e);
    }
    const root = document.documentElement;
    root.setAttribute('data-bs-theme', theme);
    if (theme === 'dark') {
      root.classList.add('dark');
      root.classList.remove('light');
    } else {
      root.classList.add('light');
      root.classList.remove('dark');
    }
  }, [theme]);

  const toggleTheme = () => {
    setTheme((prev) => {
      const next = prev === 'dark' ? 'light' : 'dark';
      setProjectToast(`Switched to Sentinel Boosted ${next === 'dark' ? 'Dark' : 'Light'} Mode`);
      setTimeout(() => setProjectToast(null), 2500);
      return next;
    });
  };

  const MALE_AVATAR_URL = 'https://images.unsplash.com/photo-1507003211169-0a1dd7228f2d?w=150&auto=format&fit=crop&q=80';

  const defaultPlatformUser: UserProfile = {
    name: 'Sunil Saini',
    email: 'admin@sentinel.local',
    role: 'system-admin',
    roleTitle: 'Platform Owner',
    avatarUrl: MALE_AVATAR_URL,
    username: 'LWCG2390',
  };

  const [currentScreen, setCurrentScreen] = useState<ScreenId>('system-admin');
  
  // The primary authenticated user account (Platform Owner / system-admin)
  const [primaryUser, setPrimaryUser] = useState<UserProfile>(defaultPlatformUser);
  
  // Active operating profile (can be switched runtime ONLY by System Admin)
  const [user, setUser] = useState<UserProfile>(defaultPlatformUser);
  
  const [projects, setProjects] = useState<MonitoredProject[]>([]);
  const [systemUsers, setSystemUsers] = useState<SystemUser[]>([]);

  // Fetch active session user from backend API
  useEffect(() => {
    const token = localStorage.getItem('sentinel_access_token');
    if (!token) {
      setIsAuthenticated(false);
      return;
    }

    authService
      .getMe()
      .then((me) => {
        if (me) {
          const isLwcgOrSunil =
            me.username?.toLowerCase() === 'lwcg2390' ||
            me.name?.toLowerCase().includes('sunil');
          const resolvedAvatar =
            me.avatarUrl ||
            (isLwcgOrSunil ? MALE_AVATAR_URL : defaultPlatformUser.avatarUrl);

          const profile: UserProfile = {
            name: me.name,
            email: me.email,
            role: (me.role as UserRole) || 'system-admin',
            roleTitle: me.roleTitle || 'Security Specialist',
            avatarUrl: resolvedAvatar,
            username: me.username,
          };
          setPrimaryUser(profile);
          setUser(profile);
          setIsAuthenticated(true);
        }
      })
      .catch((err) => {
        console.warn('Session verification failed, destroying session:', err);
        authService.logout('token_invalid');
        setIsAuthenticated(false);
      });
  }, []);

  // Sync directory users from backend database on initial mount
  useEffect(() => {
    userService
      .listUsers()
      .then((data) => {
        if (data && Array.isArray(data)) {
          setSystemUsers(data);
        }
      })
      .catch((err) => {
        console.warn('Backend user directory initial sync fallback:', err);
      });
  }, []);

  // Sync fleet projects from backend database on initial mount
  useEffect(() => {
    projectService
      .listProjects()
      .then((data) => {
        if (data && Array.isArray(data)) {
          setProjects(data);
        }
      })
      .catch((err) => {
        console.warn('Backend project fleet initial sync fallback:', err);
      });
  }, []);

  // Sync security checklists dynamically from backend database on initial mount
  useEffect(() => {
    checklistService
      .listChecklists()
      .then((data) => {
        if (data && Array.isArray(data)) {
          setChecklists(data);
        }
      })
      .catch((err) => {
        console.error('Failed to load checklists from database:', err);
      });
  }, []);

  const [modules, setModules] = useState<SecurityModule[]>([]);
  const [projectTypes, setProjectTypes] = useState<ProjectType[]>([]);

  // Sync security catalog modules and project archetypes dynamically from backend
  useEffect(() => {
    checklistService
      .listModules()
      .then((data) => {
        if (Array.isArray(data) && data.length > 0) setModules(data);
      })
      .catch(console.warn);

    checklistService
      .listProjectTypes()
      .then((data) => {
        if (Array.isArray(data) && data.length > 0) setProjectTypes(data);
      })
      .catch(console.warn);
  }, []);

  const [checklists, setChecklists] = useState<SecurityChecklist[]>([]);
  const [isAddProjectOpen, setIsAddProjectOpen] = useState(false);
  const [projectToast, setProjectToast] = useState<string | null>(() => {
    try {
      const saved = localStorage.getItem('sentinel_is_authenticated');
      const lastActivity = localStorage.getItem(IDLE_STORAGE_KEY);
      if (saved === 'false' && lastActivity) {
        const elapsed = Date.now() - parseInt(lastActivity, 10);
        if (elapsed > DEFAULT_IDLE_TIMEOUT_MS) {
          return 'Session expired due to 5 minutes of inactivity. Please sign in again.';
        }
      }
    } catch {
      // ignore
    }
    return null;
  });

  // Auto-dismiss initial or queued toast notices
  useEffect(() => {
    if (projectToast) {
      const timer = setTimeout(() => setProjectToast(null), 4500);
      return () => clearTimeout(timer);
    }
  }, [projectToast]);

  const [isSearchOpen, setIsSearchOpen] = useState(false);
  const [isMobileSidebarOpen, setIsMobileSidebarOpen] = useState(false);

  // Centralized Scans & Security Reports state
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [reports, setReports] = useState<SecurityReport[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [selectedProjectIdForScanHistory, setSelectedProjectIdForScanHistory] = useState<string>('ALL');
  const [selectedScanIdForDetails, setSelectedScanIdForDetails] = useState<string>('');
  const [activeScanConfig, setActiveScanConfig] = useState<{
    projectId: string;
    projectName: string;
    branch: string;
    commit: string;
    profile: string;
    engines: string[];
    selected_agents?: string[];
    repo_url?: string;
    gitlab_url?: string;
    compliance_frameworks?: string[];
    compliance_suite?: string[];
    gate_threshold?: number;
    audit_mode?: string;
    auto_create_jira?: boolean;
    token?: string;
  } | null>(null);

  // Hydrate scans dynamically from backend database
  useEffect(() => {
    scanService.getScans().then((dbScans) => {
      if (dbScans && Array.isArray(dbScans)) {
        setScans(dbScans);
        setSelectedScanIdForDetails(dbScans[0]?.id || '');
      }
    });
  }, []);

  // Hydrate reports dynamically from backend database
  useEffect(() => {
    scanService.getReports().then((dbReports) => {
      if (dbReports && Array.isArray(dbReports)) {
        setReports(dbReports);
      }
    });
  }, []);

  // Hydrate findings dynamically from backend database
  useEffect(() => {
    scanService.getFindings().then((dbFindings) => {
      if (dbFindings && Array.isArray(dbFindings)) {
        setFindings(dbFindings);
      }
    });
  }, []);

  const handleAddScan = (newScan: ScanRecord, newReport?: SecurityReport) => {
    setScans((prev) => [newScan, ...prev]);
    if (newReport) {
      setReports((prev) => [newReport, ...prev]);
    }
    if (newScan.projectId) {
      setSelectedProjectIdForScanHistory(newScan.projectId);
    }
    setSelectedScanIdForDetails(newScan.id);
    setProjectToast(`New scan ${newScan.id} completed for ${newScan.projectName || 'project'}! Marked as LATEST.`);
    setTimeout(() => setProjectToast(null), 4000);
  };

  // Runtime Role Switching Eligibility Check:
  // Role switching and runtime role simulation is strictly restricted to System Admin (username: LWCG2390) ONLY!
  const isLwcgSystemAdmin =
    primaryUser.role === 'system-admin' &&
    (primaryUser.username?.trim().toUpperCase() === 'LWCG2390' ||
      (primaryUser.name?.toLowerCase().includes('sunil') &&
        (!primaryUser.username || primaryUser.username.trim().toUpperCase() === 'LWCG2390')));

  const canSwitchRole = isLwcgSystemAdmin;
  const isSimulatingRole = isLwcgSystemAdmin && user.role !== 'system-admin';

  const handleRoleChange = (newRole: UserRole) => {
    if (!canSwitchRole) {
      setProjectToast('Permission Denied: Role switching is allowed for System Admin (LWCG2390) username only.');
      setTimeout(() => setProjectToast(null), 4000);
      return;
    }

    const perms = getRolePermissions(newRole);
    setUser((prev) => ({
      ...prev,
      role: newRole,
      roleTitle: perms.roleTitle,
    }));

    // If the currently viewed screen is not allowed for the new role, automatically navigate to that role's default screen
    if (!isScreenAllowedForRole(currentScreen, newRole)) {
      const fallbackScreen = getDefaultScreenForRole(newRole);
      setCurrentScreen(fallbackScreen);
      setProjectToast(`Role switched to ${perms.displayName}. Navigated to ${fallbackScreen} per RBAC policy.`);
    } else {
      setProjectToast(`Role switched to ${perms.displayName}. Enforcing permissions.`);
    }
    setTimeout(() => setProjectToast(null), 3500);
  };

  const handleNavigate = (screen: ScreenId) => {
    setCurrentScreen(screen);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handleAddProject = (newProject: MonitoredProject) => {
    setProjects((prev) => [newProject, ...prev.filter((p) => p.id !== newProject.id)]);
    setProjectToast(`Target "${newProject.name}" (${newProject.id}) successfully onboarded and armed in backend database!`);
    setTimeout(() => setProjectToast(null), 4000);
    // Navigate to Security Admin dashboard to see the new project in the fleet
    setCurrentScreen('security-admin');
  };

  const handleLogin = (authedUser: SystemUser) => {
    const role = (authedUser.role === 'service-account' ? 'security-user' : authedUser.role) as UserRole;
    const perms = getRolePermissions(role);
    const isLwcgOrSunil =
      authedUser.username?.toLowerCase() === 'lwcg2390' ||
      authedUser.name?.toLowerCase().includes('sunil');

    const mappedProfile: UserProfile = {
      name: authedUser.name,
      roleTitle: authedUser.roleTitle || perms.roleTitle,
      role: role,
      avatarUrl: authedUser.avatarUrl || MALE_AVATAR_URL,
      email: authedUser.email,
      username: authedUser.username,
    };

    setPrimaryUser(mappedProfile);
    setUser(mappedProfile);
    setIsAuthenticated(true);
    try {
      localStorage.setItem('sentinel_is_authenticated', 'true');
      localStorage.setItem('sentinel_authed_user_id', authedUser.id);
      localStorage.setItem(IDLE_STORAGE_KEY, Date.now().toString());
    } catch (e) {
      console.error(e);
    }

    // Role-based landing page redirect!
    const defaultScreen = getDefaultScreenForRole(role);
    setCurrentScreen(defaultScreen);

    setProjectToast(`Authenticated as ${authedUser.name} (${perms.displayName}). Role policies activated.`);
    setTimeout(() => setProjectToast(null), 4000);
  };

  const handleLogout = useCallback((customMessage?: string, reason: string = 'user_logout') => {
    authService.logout(reason);
    setIsAuthenticated(false);
    setUser(defaultPlatformUser);
    setPrimaryUser(defaultPlatformUser);
    try {
      localStorage.setItem('sentinel_is_authenticated', 'false');
      localStorage.removeItem('sentinel_access_token');
      localStorage.removeItem('sentinel_authed_user_id');
      localStorage.removeItem(IDLE_STORAGE_KEY);
      sessionStorage.clear();
    } catch (e) {
      console.error(e);
    }
    setProjectToast(customMessage || 'You have been securely signed out of Sentinel. Session destroyed.');
  }, []);

  // 5-Minute Inactivity Auto-Logout Handler
  const handleAutoLogout = useCallback(() => {
    handleLogout('Session expired due to 5 minutes of inactivity. Session destroyed.', 'timeout');
  }, [handleLogout]);

  // Hook for 5-minute inactivity tracking & 60-second warning dialog
  const { isWarningOpen, remainingSeconds, resetTimer } = useIdleTimeout({
    timeoutMs: DEFAULT_IDLE_TIMEOUT_MS, // 5 minutes
    warningDurationMs: DEFAULT_WARNING_DURATION_MS, // 60 seconds warning
    enabled: isAuthenticated,
    onTimeout: handleAutoLogout,
  });

  // Cross-tab synchronization & session expiration event listener
  useEffect(() => {
    const handleStorage = (e: StorageEvent) => {
      if (e.key === 'sentinel_is_authenticated' && e.newValue === 'false') {
        setIsAuthenticated(false);
      }
    };
    const handleExpired = () => {
      handleLogout('Session has expired or credentials have been revoked. Session destroyed.', 'session_expired');
    };

    window.addEventListener('storage', handleStorage);
    window.addEventListener('sentinel_session_expired', handleExpired);
    return () => {
      window.removeEventListener('storage', handleStorage);
      window.removeEventListener('sentinel_session_expired', handleExpired);
    };
  }, [handleLogout]);

  // Check if current screen is allowed for active role
  const isCurrentScreenAllowed = isScreenAllowedForRole(currentScreen, user.role);

  // If unauthenticated, show the Sentinel Login Screen
  if (!isAuthenticated) {
    return (
      <>
        {projectToast && (
          <div className="fixed top-6 right-6 z-50 flex items-center gap-3 px-4 py-3 bg-surface-container-highest text-on-surface rounded-xl shadow-2xl border border-secondary animate-in fade-in slide-in-from-top-3">
            <span className="material-symbols-outlined text-secondary text-[22px]">
              verified
            </span>
            <span className="font-body-sm text-body-sm font-semibold">
              {projectToast}
            </span>
          </div>
        )}
        <LoginScreen
          onLogin={handleLogin}
          systemUsers={systemUsers}
          theme={theme}
          onToggleTheme={toggleTheme}
        />
      </>
    );
  }

  return (
    <div className="min-h-screen bg-background text-on-surface antialiased flex">
      {/* Toast Notification */}
      {projectToast && (
        <div className="fixed top-20 right-6 z-50 flex items-center gap-3 px-4 py-3 bg-surface-container-highest text-on-surface rounded-xl shadow-2xl border border-secondary animate-in fade-in slide-in-from-top-3">
          <span className="material-symbols-outlined text-secondary text-[22px]">
            verified
          </span>
          <span className="font-body-sm text-body-sm font-semibold">
            {projectToast}
          </span>
        </div>
      )}

      {/* Left Sidebar with RBAC filtered navigation */}
      <Sidebar
        currentScreen={currentScreen}
        onNavigate={handleNavigate}
        isOpen={isMobileSidebarOpen}
        userRole={user.role}
        currentUser={user}
        onLogout={handleLogout}
        isSimulating={isSimulatingRole}
        onRevertToSystemAdmin={() => handleRoleChange('system-admin')}
        onCloseMobile={() => setIsMobileSidebarOpen(false)}
        onOpenAddProject={() => setIsAddProjectOpen(true)}
        theme={theme}
        onToggleTheme={toggleTheme}
      />

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0 lg:pl-72">
        {/* Top Header */}
        <Header
          user={user}
          onRoleChange={handleRoleChange}
          onOpenSearch={() => setIsSearchOpen(true)}
          onNavigate={handleNavigate}
          onToggleMobileSidebar={() => setIsMobileSidebarOpen(!isMobileSidebarOpen)}
          canSwitchRole={canSwitchRole}
          isSimulatingRole={isSimulatingRole}
          onLogout={handleLogout}
          theme={theme}
          onToggleTheme={toggleTheme}
        />

        {/* System Admin Active Role Simulation Banner */}
        {isSimulatingRole && (
          <div className="fixed top-16 left-0 lg:left-72 right-0 z-30 bg-sky-500/15 border-b border-sky-500/30 backdrop-blur-md px-space-md lg:px-space-lg py-2 flex items-center justify-between text-xs text-sky-200 animate-in slide-in-from-top-2">
            <div className="flex items-center gap-2">
              <span className="material-symbols-outlined text-[18px] text-sky-400 animate-pulse">
                visibility
              </span>
              <span>
                <strong>System Admin Impersonation Mode:</strong> Viewing platform as <strong>{user.role}</strong> ({user.roleTitle}). Role-based page access and action boundaries are strictly enforced.
              </span>
            </div>
            <button
              onClick={() => handleRoleChange('system-admin')}
              className="px-3 py-1 rounded-lg bg-surface-container-high hover:bg-surface-bright text-primary font-bold text-xs transition-colors flex items-center gap-1.5 shadow-sm cursor-pointer"
            >
              <span className="material-symbols-outlined text-[15px]">restart_alt</span>
              <span>Exit Simulation &amp; Revert to System Admin</span>
            </button>
          </div>
        )}

        {/* Dynamic Screen Viewport */}
        <main className={`flex-1 ${isSimulatingRole ? 'pt-26' : 'pt-16'} min-h-[calc(100vh-4rem)]`}>
          {!isCurrentScreenAllowed ? (
            <AccessDeniedView
              attemptedScreen={currentScreen}
              userRole={user.role}
              onNavigate={handleNavigate}
              canSwitchRole={canSwitchRole}
              onSwitchRole={handleRoleChange}
            />
          ) : (
            <>
              {currentScreen === 'system-admin' && (
                <SystemAdminDashboard
                  onNavigate={handleNavigate}
                  userRole={user.role}
                  onRoleChange={handleRoleChange}
                  systemUsers={systemUsers}
                  setSystemUsers={setSystemUsers}
                />
              )}

              {currentScreen === 'user-management' && (
                <UserManagement
                  onNavigate={handleNavigate}
                  userRole={user.role}
                  systemUsers={systemUsers}
                  setSystemUsers={setSystemUsers}
                />
              )}

              {currentScreen === 'audit-logs' && (
                <AuditLogs
                  onNavigate={handleNavigate}
                  userRole={user.role}
                  projects={projects}
                />
              )}

              {currentScreen === 'security-admin' && (
                <SecurityAdminDashboard
                  onNavigate={handleNavigate}
                  projects={projects}
                  onOpenAddProject={() => setIsAddProjectOpen(true)}
                  userRole={user.role}
                  scans={scans}
                  reports={reports}
                  findings={findings}
                  onSelectProjectForScanHistory={(projId) => {
                    setSelectedProjectIdForScanHistory(projId);
                    setCurrentScreen('scan-history');
                  }}
                  onTriggerScan={(projId) => {
                    setSelectedProjectIdForScanHistory(projId);
                    setCurrentScreen('scan-launcher');
                  }}
                  onAddScan={handleAddScan}
                  onSelectScan={(scanId) => {
                    setSelectedScanIdForDetails(scanId);
                    handleNavigate('scan-details');
                  }}
                />
              )}

              {currentScreen === 'scan-launcher' && (
                <ScanLauncher
                  onNavigate={handleNavigate}
                  userRole={user.role}
                  projects={projects}
                  initialProjectId={selectedProjectIdForScanHistory !== 'ALL' ? selectedProjectIdForScanHistory : (projects[0]?.id || '')}
                  onOpenAddProject={() => setIsAddProjectOpen(true)}
                  onLaunchLive={(config) => {
                    setActiveScanConfig(config);
                    setCurrentScreen('live-progress');
                  }}
                  onAddScan={handleAddScan}
                />
              )}

              {currentScreen === 'live-progress' && (
                <LiveValidationProgress
                  onNavigate={handleNavigate}
                  targetProject={projects.find((p) => p.id === activeScanConfig?.projectId)}
                  activeScanConfig={activeScanConfig || undefined}
                  onCompleteScan={handleAddScan}
                />
              )}

              {currentScreen === 'scan-history' && (
                <ScanHistory
                  onNavigate={handleNavigate}
                  scans={scans}
                  reports={reports}
                  projects={projects}
                  initialProjectId={selectedProjectIdForScanHistory}
                  onSelectProject={setSelectedProjectIdForScanHistory}
                  onAddScan={handleAddScan}
                  onSelectScan={(scanId) => {
                    setSelectedScanIdForDetails(scanId);
                    handleNavigate('scan-details');
                  }}
                />
              )}

              {currentScreen === 'scan-details' && (
                <ScanDetails
                  onNavigate={handleNavigate}
                  scans={scans}
                  reports={reports}
                  findings={findings}
                  projects={projects}
                  selectedScanId={selectedScanIdForDetails}
                  onSelectScan={setSelectedScanIdForDetails}
                  currentUser={user}
                />
              )}

              {currentScreen === 'decision-gate' && (
                <DecisionGate
                  onNavigate={handleNavigate}
                  userRole={user.role}
                  projects={projects}
                  onOpenAddProject={() => setIsAddProjectOpen(true)}
                />
              )}

              {currentScreen === 'compliance-audit' && (
                <ComplianceAudit
                  onNavigate={handleNavigate}
                  userRole={user.role}
                  projects={projects}
                />
              )}

              {currentScreen === 'report-center' && (
                <ReportCenter
                  onNavigate={handleNavigate}
                  userRole={user.role}
                  projects={projects}
                  reports={reports}
                  initialProjectId={selectedProjectIdForScanHistory}
                />
              )}

              {currentScreen === 'security-user' && (
                <SecurityUserDashboard
                  onNavigate={handleNavigate}
                  projects={projects}
                  onOpenAddProject={() => setIsAddProjectOpen(true)}
                  userRole={user.role}
                  scans={scans}
                  reports={reports}
                  findings={findings}
                  onSelectProjectForScanHistory={(projId) => {
                    setSelectedProjectIdForScanHistory(projId);
                    setCurrentScreen('scan-history');
                  }}
                  onTriggerScan={(projId) => {
                    setSelectedProjectIdForScanHistory(projId);
                    setCurrentScreen('scan-launcher');
                  }}
                  onAddScan={handleAddScan}
                  onSelectScan={(scanId) => {
                    setSelectedScanIdForDetails(scanId);
                    handleNavigate('scan-details');
                  }}
                />
              )}

              {currentScreen === 'rbac-matrix' && (
                <RbacMatrix onNavigate={handleNavigate} />
              )}

              {currentScreen === 'security-catalog' && (
                <SecurityCatalog
                  onNavigate={handleNavigate}
                  userRole={user.role}
                  onRoleChange={canSwitchRole ? handleRoleChange : undefined}
                  modules={modules}
                  setModules={setModules}
                  projectTypes={projectTypes}
                  setProjectTypes={setProjectTypes}
                  checklists={checklists}
                  setChecklists={setChecklists}
                  projects={projects}
                />
              )}
            </>
          )}
        </main>

        {/* Official Sentinel Boosted Corporate Footer */}
        <Footer onNavigate={handleNavigate} />
      </div>

      {/* Global Command Palette Search */}
      <CommandPalette
        isOpen={isSearchOpen}
        onClose={() => setIsSearchOpen(false)}
        onNavigate={handleNavigate}
        onOpenAddProject={() => setIsAddProjectOpen(true)}
      />

      {/* Add Project Modal */}
      <AddProjectModal
        isOpen={isAddProjectOpen}
        onClose={() => setIsAddProjectOpen(false)}
        onAddProject={handleAddProject}
        userRole={user.role}
        onRoleChange={canSwitchRole ? handleRoleChange : undefined}
      />

      {/* 5-Minute Inactivity Warning Modal */}
      <IdleTimeoutModal
        isOpen={isWarningOpen}
        remainingSeconds={remainingSeconds}
        totalWarningSeconds={60}
        onStayLoggedIn={resetTimer}
        onLogout={() => handleLogout('You signed out from the inactivity warning.')}
      />
    </div>
  );
}
