import React, { useState, useRef, useEffect } from 'react';
import { UserProfile, UserRole, ScreenId } from '../types';
import { notificationWsService, NotificationItem } from '../services/notificationWsService';

interface HeaderProps {
  user: UserProfile;
  onRoleChange: (role: UserRole) => void;
  onOpenSearch: () => void;
  onNavigate: (screen: ScreenId) => void;
  onToggleMobileSidebar: () => void;
  canSwitchRole?: boolean;
  isSimulatingRole?: boolean;
  onLogout?: () => void;
  theme?: 'dark' | 'light';
  onToggleTheme?: () => void;
}

export const Header: React.FC<HeaderProps> = ({
  user,
  onRoleChange,
  onOpenSearch,
  onNavigate,
  onToggleMobileSidebar,
  canSwitchRole = true,
  isSimulatingRole = false,
  onLogout,
  theme = 'light',
  onToggleTheme,
}) => {
  const [notifOpen, setNotifOpen] = useState(false);
  const [userMenuOpen, setUserMenuOpen] = useState(false);
  const userMenuRef = useRef<HTMLDivElement>(null);
  const notifRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const handleClickOutside = (event: MouseEvent) => {
      if (userMenuRef.current && !userMenuRef.current.contains(event.target as Node)) {
        setUserMenuOpen(false);
      }
      if (notifRef.current && !notifRef.current.contains(event.target as Node)) {
        setNotifOpen(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => {
      document.removeEventListener('mousedown', handleClickOutside);
    };
  }, []);

  const [notifications, setNotifications] = useState<NotificationItem[]>([]);
  const [isWsConnected, setIsWsConnected] = useState(false);

  useEffect(() => {
    const unsubscribe = notificationWsService.subscribe((list) => {
      setNotifications(list);
      setIsWsConnected(notificationWsService.getStatus());
    });
    return () => unsubscribe();
  }, []);

  const handleSelectRole = (r: UserRole) => {
    onRoleChange(r);
    setUserMenuOpen(false);
    if (r === 'security-admin') onNavigate('security-admin');
    else if (r === 'security-user') onNavigate('security-user');
    else if (r === 'system-admin') onNavigate('system-admin');
    else if (r === 'auditor') onNavigate('scan-history');
  };

  return (
    <header
      role="banner"
      data-bs-theme="dark"
      className="fixed top-0 left-0 lg:left-72 right-0 h-16 bg-[#000000] text-white z-40 flex items-center justify-between px-space-md lg:px-space-lg shadow-[0_2px_12px_rgba(0,0,0,0.35)] border-b border-[#262626]"
    >
      {/* Mobile Toggle & Search */}
      <div className="flex items-center gap-space-sm flex-1 max-w-xl">
        <button
          onClick={onToggleMobileSidebar}
          className="lg:hidden p-2 rounded-xl text-[#d1d5db] hover:text-[#38bdf8] hover:bg-[#1f1f1f] transition-colors"
          type="button"
          aria-label="Open navigation menu"
        >
          <span className="material-symbols-outlined text-[24px]">menu</span>
        </button>

        {/* Mobile Brand Anchor (Sentinel Boosted 5.3 Standard) */}
        <div
          className="flex lg:hidden items-center gap-2 mr-2 cursor-pointer"
          onClick={() => onNavigate('security-admin')}
        >
          <img src="/sentinel-logo.svg" alt="Sentinel logo" className="h-7 w-7 object-contain rounded" />
          <span className="font-bold text-sm tracking-tight text-white font-headline-sm">SENTINEL</span>
        </div>

        <div className="relative w-full flex items-center">
          <span className="material-symbols-outlined absolute left-3 text-[#9ca3af] text-[20px] pointer-events-none">
            search
          </span>
          <input
            onClick={onOpenSearch}
            readOnly
            className="w-full bg-[#161616] text-[#ffffff] placeholder:text-[#888888] pl-10 pr-16 py-2 rounded-xl text-body-sm font-body-sm border border-[#2e2e2e] focus:outline-none focus:border-[#38bdf8] focus:ring-1 focus:ring-[#38bdf8] shadow-inner cursor-pointer hover:bg-[#202020] hover:border-[#404040] transition-colors"
            placeholder="Search projects, scans, findings, CVEs..."
            type="text"
          />
          <div
            onClick={onOpenSearch}
            className="absolute right-2 flex items-center gap-0.5 px-1.5 py-0.5 rounded-lg bg-[#252525] text-[#9ca3af] font-code-sm text-code-sm cursor-pointer hover:text-white"
          >
            <kbd className="font-code-sm text-[11px]">Ctrl</kbd>
            <span>+</span>
            <kbd className="font-code-sm text-[11px]">K</kbd>
          </div>
        </div>
      </div>

      {/* Right Actions */}
      <div className="flex items-center gap-space-sm sm:gap-space-md ml-space-sm">
        {/* Notifications & Help Icons */}
        <div className="flex items-center gap-1 sm:gap-space-sm relative" ref={notifRef}>
          <button
            onClick={() => setNotifOpen(!notifOpen)}
            className="relative p-2 rounded-xl text-[#d1d5db] hover:text-[#38bdf8] hover:bg-[#1f1f1f] transition-colors cursor-pointer"
            title="Notifications"
            type="button"
          >
            <span className="material-symbols-outlined text-[22px]">
              notifications
            </span>
            {notifications.length > 0 && (
              <span className="absolute top-1.5 right-1.5 flex h-4 w-4 items-center justify-center rounded-full bg-[#38bdf8] text-black font-code-sm text-[10px] font-bold">
                {notifications.length}
              </span>
            )}
          </button>

          {/* Notifications Drawer */}
          {notifOpen && (
            <div className="absolute right-0 top-12 w-80 sm:w-96 bg-[#121212] rounded-xl shadow-2xl border border-[#2e2e2e] z-50 p-space-sm animate-in fade-in slide-in-from-top-2 text-white">
              <div className="flex items-center justify-between pb-2 border-b border-[#262626] mb-2">
                <span className="font-headline-sm text-[14px] font-semibold text-white">
                  SecOps Telemetry Alerts
                </span>
                <span className="font-code-sm text-[11px] text-[#9ca3af] flex items-center gap-1.5 font-semibold">
                  <span className={`w-2 h-2 rounded-full ${isWsConnected ? 'bg-emerald-500 animate-pulse' : 'bg-[#6b7280]'}`} />
                  {isWsConnected ? 'LIVE WS' : 'SYNCED'} ({notifications.length})
                </span>
              </div>
              <div className="space-y-2 max-h-72 overflow-y-auto">
                {notifications.length === 0 ? (
                  <div className="py-6 text-center text-xs text-[#9ca3af] font-mono">
                    All telemetry alerts acknowledged
                  </div>
                ) : (
                  notifications.map((n) => (
                    <div
                      key={n.id}
                      onClick={() => {
                        setNotifOpen(false);
                        if (n.level === 'critical') onNavigate('scan-details');
                        else if (n.level === 'warning') onNavigate('decision-gate');
                      }}
                      className="p-2 rounded-lg bg-[#1c1c1c] hover:bg-[#262626] transition-colors cursor-pointer text-left border border-transparent hover:border-[#333333]"
                    >
                      <div className="flex items-center justify-between mb-1">
                        <span
                          className={`font-label-caps text-label-caps px-1 py-0.5 rounded ${
                            n.level === 'critical'
                              ? 'bg-red-500/20 text-red-400 font-bold'
                              : n.level === 'warning'
                              ? 'bg-[#38bdf8]/20 text-[#38bdf8] font-bold'
                              : 'bg-[#2b2b2b] text-[#9ca3af]'
                          }`}
                        >
                          {n.target}
                        </span>
                        <span className="font-code-sm text-[11px] text-[#9ca3af]">
                          {n.time}
                        </span>
                      </div>
                      <div className="font-body-sm text-white text-[12px] font-medium leading-tight">
                        {n.title}
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>
          )}

          {/* Help & Documentation Button */}
          <button
            onClick={() => onNavigate('scan-history')}
            className="p-2 rounded-xl text-[#d1d5db] hover:text-[#38bdf8] hover:bg-[#1f1f1f] transition-colors cursor-pointer"
            title="Help & Documentation"
            type="button"
          >
            <span className="material-symbols-outlined text-[22px]">help</span>
          </button>

          {/* Sentinel Boosted Theme Mode Toggle (Light/Dark Effect) */}
          {onToggleTheme && (
            <button
              onClick={onToggleTheme}
              className="p-2 rounded-xl text-[#d1d5db] hover:text-[#38bdf8] hover:bg-[#1f1f1f] transition-colors cursor-pointer"
              title={`Switch to Sentinel Boosted ${theme === 'dark' ? 'Light' : 'Dark'} Mode`}
              type="button"
              aria-label="Toggle theme color mode"
            >
              <span className="material-symbols-outlined text-[22px] text-[#38bdf8]">
                {theme === 'dark' ? 'light_mode' : 'dark_mode'}
              </span>
            </button>
          )}
        </div>

        {/* User Profile Pill & Profile Dropdown with Integrated Role-Based Switcher */}
        <div className="relative" ref={userMenuRef}>
          <button
            type="button"
            onClick={() => setUserMenuOpen(!userMenuOpen)}
            className="flex items-center gap-space-sm pl-space-xs sm:pl-space-sm cursor-pointer hover:opacity-90 transition-opacity focus:outline-none"
            aria-expanded={userMenuOpen}
            aria-haspopup="true"
          >
            <img
              alt={user.name}
              className="w-8 h-8 rounded-full object-cover ring-1 ring-[#383838]"
              src={user.avatarUrl}
              referrerPolicy="no-referrer"
              onError={(e) => {
                (e.currentTarget as HTMLImageElement).style.display = 'none';
              }}
            />
            <div className="hidden md:flex flex-col text-left">
              <span className="font-body-sm text-body-sm font-semibold text-white leading-tight">
                {user.name}
              </span>
              <span className="font-label-caps text-label-caps text-[#9ca3af] leading-none flex items-center gap-1">
                {isSimulatingRole && (
                  <span className="w-1.5 h-1.5 rounded-full bg-sky-400 animate-pulse" />
                )}
                {user.roleTitle}
              </span>
            </div>
            <span className="material-symbols-outlined text-[#9ca3af] text-[18px]">
              arrow_drop_down
            </span>
          </button>

          {userMenuOpen && (
            <div className="absolute right-0 mt-2 w-72 sm:w-80 max-h-[calc(100vh-5rem)] overflow-y-auto bg-[#121212] text-white rounded-2xl shadow-2xl border border-[#2e2e2e] p-3 z-50 animate-in fade-in slide-in-from-top-2">
              {/* User Identity Header */}
              <div className="flex items-start gap-3 pb-3 border-b border-[#262626] mb-3">
                <img
                  src={user.avatarUrl}
                  alt={user.name}
                  className="w-10 h-10 rounded-full object-cover ring-2 ring-[#38bdf8]/50 shrink-0"
                  onError={(e) => {
                    (e.currentTarget as HTMLImageElement).style.display = 'none';
                  }}
                />
                <div className="flex-1 min-w-0">
                  <div className="font-body-sm text-sm font-bold text-white truncate">
                    {user.name}
                  </div>
                  <div className="font-code-sm text-xs text-[#9ca3af] truncate">
                    {user.email}
                  </div>
                  <div className="flex items-center gap-1.5 mt-1">
                    <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 shrink-0" />
                    <span className="font-label-caps text-[10px] text-emerald-400 font-semibold">
                      HARDWARE SIGNATURE: ACTIVE
                    </span>
                  </div>
                </div>
              </div>

              {/* Role-Based Switcher Section (Integrated in Profile Dropdown) */}
              <div className="mb-3 p-2.5 rounded-xl bg-[#1a1a1a] border border-[#2b2b2b]">
                <div className="flex items-center justify-between mb-2">
                  <span className="font-label-caps text-[10px] text-[#9ca3af] font-code-sm uppercase tracking-wider">
                    {canSwitchRole ? 'ROLE SWITCHER (ADMIN: @LWCG2390)' : 'ASSIGNED ROLE'}
                  </span>
                  {isSimulatingRole ? (
                    <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-sky-500/20 text-sky-300 font-bold flex items-center gap-1">
                      <span className="material-symbols-outlined text-[12px]">visibility</span>
                      SIMULATING
                    </span>
                  ) : (
                    <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-[#292929] text-[#38bdf8] font-bold uppercase">
                      {user.role.replace('-', ' ')}
                    </span>
                  )}
                </div>

                {canSwitchRole ? (
                  <div className="space-y-1">
                    <div className="text-[11px] text-[#9ca3af] mb-1.5">
                      Select a role to preview workspace & enforce RBAC policies:
                    </div>

                    {[
                      {
                        role: 'system-admin' as UserRole,
                        title: 'System Admin',
                        subtitle: 'Platform Owner / Infra Root',
                        icon: 'shield',
                      },
                      {
                        role: 'security-admin' as UserRole,
                        title: 'Security Admin',
                        subtitle: 'SecOps Lead & Gate Approver',
                        icon: 'admin_panel_settings',
                      },
                      {
                        role: 'security-user' as UserRole,
                        title: 'Security User',
                        subtitle: 'AppSec Engineer (Assigned Scope)',
                        icon: 'engineering',
                      },
                      {
                        role: 'auditor' as UserRole,
                        title: 'Auditor',
                        subtitle: 'Compliance & Read-Only Audit',
                        icon: 'fact_check',
                      },
                    ].map((item) => {
                      const isSelected = user.role === item.role;
                      return (
                        <button
                          key={item.role}
                          type="button"
                          onClick={() => handleSelectRole(item.role)}
                          className={`w-full flex items-center justify-between p-2 rounded-lg text-left text-xs transition-all cursor-pointer ${
                            isSelected
                              ? 'bg-[#38bdf8]/15 text-[#38bdf8] border border-[#38bdf8]/40 font-semibold shadow-xs'
                              : 'text-white hover:bg-[#262626]'
                          }`}
                        >
                          <div className="flex items-center gap-2">
                            <span
                              className={`material-symbols-outlined text-[16px] ${
                                isSelected ? 'text-[#38bdf8]' : 'text-[#9ca3af]'
                              }`}
                            >
                              {item.icon}
                            </span>
                            <div>
                              <div className="font-semibold leading-tight">{item.title}</div>
                              <div className="text-[10px] text-[#9ca3af] font-normal">
                                {item.subtitle}
                              </div>
                            </div>
                          </div>
                          {isSelected && (
                            <span className="material-symbols-outlined text-[#38bdf8] text-[18px]">
                              check_circle
                            </span>
                          )}
                        </button>
                      );
                    })}

                    {isSimulatingRole && (
                      <button
                        type="button"
                        onClick={() => handleSelectRole('system-admin')}
                        className="w-full mt-2 py-1.5 px-2 rounded-lg bg-sky-500/10 hover:bg-sky-500/20 text-sky-300 border border-sky-500/30 text-xs font-bold transition-colors flex items-center justify-center gap-1.5 cursor-pointer"
                      >
                        <span className="material-symbols-outlined text-[16px]">restart_alt</span>
                        <span>Exit Simulation (Revert to System Admin)</span>
                      </button>
                    )}
                  </div>
                ) : (
                  <div className="p-2.5 rounded-lg bg-[#1e1e1e] border border-[#2e2e2e] flex flex-col gap-1 text-xs">
                    <div className="flex items-center gap-2 text-white font-semibold">
                      <span className="material-symbols-outlined text-[16px] text-[#38bdf8]">lock</span>
                      <span>Active Role: <strong className="capitalize">{user.role.replace('-', ' ')}</strong></span>
                    </div>
                    <p className="text-[11px] text-[#9ca3af] leading-tight">
                      Role switching is restricted to System Admin (<strong className="text-white">LWCG2390</strong>) username only.
                    </p>
                  </div>
                )}
              </div>

              {/* Navigation Links */}
              <div className="space-y-1 mb-2">
                <div className="px-2 py-1 text-[10px] font-mono text-[#9ca3af] uppercase tracking-wider">
                  Quick Access
                </div>
                <button
                  type="button"
                  onClick={() => {
                    setUserMenuOpen(false);
                    onNavigate('security-user');
                  }}
                  className="w-full flex items-center gap-2 text-left px-2 py-1.5 rounded-lg text-body-sm text-xs text-white hover:bg-[#262626] transition-colors cursor-pointer"
                >
                  <span className="material-symbols-outlined text-[16px] text-[#9ca3af]">terminal</span>
                  <span>Operator Workspace</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setUserMenuOpen(false);
                    onNavigate('rbac-matrix');
                  }}
                  className="w-full flex items-center gap-2 text-left px-2 py-1.5 rounded-lg text-body-sm text-xs text-white hover:bg-[#262626] transition-colors cursor-pointer"
                >
                  <span className="material-symbols-outlined text-[16px] text-[#9ca3af]">policy</span>
                  <span>RBAC Access Matrix</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setUserMenuOpen(false);
                    onNavigate('decision-gate');
                  }}
                  className="w-full flex items-center gap-2 text-left px-2 py-1.5 rounded-lg text-body-sm text-xs text-white hover:bg-[#262626] transition-colors cursor-pointer"
                >
                  <span className="material-symbols-outlined text-[16px] text-[#9ca3af]">verified</span>
                  <span>Pending Decision Gates</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setUserMenuOpen(false);
                    onNavigate('report-center');
                  }}
                  className="w-full flex items-center gap-2 text-left px-2 py-1.5 rounded-lg text-body-sm text-xs text-white hover:bg-[#262626] transition-colors cursor-pointer"
                >
                  <span className="material-symbols-outlined text-[16px] text-[#9ca3af]">description</span>
                  <span>Security Report Center</span>
                </button>

                {/* Sentinel Boosted Theme Mode Toggle in Profile Dropdown */}
                {onToggleTheme && (
                  <button
                    type="button"
                    onClick={() => {
                      onToggleTheme();
                    }}
                    className="w-full flex items-center justify-between px-2 py-1.5 rounded-lg text-body-sm text-xs text-white hover:bg-[#262626] transition-colors cursor-pointer"
                    title={`Switch to Sentinel Boosted ${theme === 'dark' ? 'Light' : 'Dark'} Mode`}
                  >
                    <div className="flex items-center gap-2">
                      <span className="material-symbols-outlined text-[16px] text-[#38bdf8]">
                        {theme === 'dark' ? 'light_mode' : 'dark_mode'}
                      </span>
                      <span>App Theme Mode</span>
                    </div>
                    <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-[#262626] text-[#38bdf8] font-bold">
                      {theme === 'dark' ? 'Dark Mode' : 'Light Mode'}
                    </span>
                  </button>
                )}

                {/* Session Inactivity Auto-Logout Indicator */}
                <div className="flex items-center justify-between px-2 py-1.5 rounded-lg text-body-sm text-xs text-white bg-[#1a1a1a] border border-[#2a2a2a]">
                  <div className="flex items-center gap-2">
                    <span className="material-symbols-outlined text-[16px] text-emerald-400">
                      timer
                    </span>
                    <span className="text-[#d1d5db] font-medium">Session Policy</span>
                  </div>
                  <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-400 font-bold" title="Inactivity auto-logout configured to 5 minutes">
                    5m auto-logout
                  </span>
                </div>
              </div>

              {/* Sign Out Button */}
              {onLogout && (
                <div className="pt-2 border-t border-[#262626]">
                  <button
                    type="button"
                    onClick={() => {
                      setUserMenuOpen(false);
                      onLogout();
                    }}
                    className="w-full text-left px-2 py-2 rounded-xl text-xs text-red-400 hover:bg-red-500/15 font-semibold transition-colors flex items-center gap-2 cursor-pointer border border-transparent hover:border-red-500/30"
                  >
                    <span className="material-symbols-outlined text-[18px]">logout</span>
                    <span>Sign Out of Sentinel</span>
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </header>
  );
};
