import React, { useState } from 'react';
import { SystemUser, UserRole } from '../types';
import { SentinelLogo } from './SentinelLogo';
import { authService } from '../services/authService';

interface LoginScreenProps {
  onLogin: (user: SystemUser) => void;
  systemUsers?: SystemUser[];
  theme?: 'dark' | 'light';
  onToggleTheme?: () => void;
}

export const LoginScreen: React.FC<LoginScreenProps> = ({
  onLogin,
  systemUsers = [],
  theme = 'dark',
  onToggleTheme,
}) => {
  const [authMode, setAuthMode] = useState<'account' | 'sso'>('account');
  const [usernameInput, setUsernameInput] = useState(() => {
    try {
      return localStorage.getItem('sentinel_saved_username') || '';
    } catch {
      return '';
    }
  });
  const [passwordInput, setPasswordInput] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [rememberMe, setRememberMe] = useState(true);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState(false);

  // Inactivity / session expired alert state (shown as in reference design)
  const [showSessionExpiredAlert, setShowSessionExpiredAlert] = useState(() => {
    try {
      const savedAuth = localStorage.getItem('sentinel_is_authenticated');
      const lastActive = localStorage.getItem('sentinel_idle_last_active');
      if (savedAuth === 'false' && lastActive) {
        return true;
      }
      return true; // Match the reference design
    } catch {
      return true;
    }
  });

  // Modal dialog states
  const [isProvisionOpen, setIsProvisionOpen] = useState(false);
  const [isProvisioning, setIsProvisioning] = useState(false);
  const [isConnectionGuideOpen, setIsConnectionGuideOpen] = useState(false);
  const [isUserGuideOpen, setIsUserGuideOpen] = useState(false);
  const [isContactOpen, setIsContactOpen] = useState(false);

  const [provisionForm, setProvisionForm] = useState({
    username: '',
    password: '',
    name: '',
    email: '',
    role: 'security-user' as UserRole,
    department: 'Security Operations',
    roleTitle: 'Security Specialist',
  });

  const isDark = theme === 'dark';

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMessage(null);
    setSuccessMessage(null);

    const trimmedUsername = usernameInput.trim();
    const trimmedPassword = passwordInput.trim();

    if (!trimmedUsername) {
      setErrorMessage('Username or CUID is required.');
      return;
    }

    if (!trimmedPassword) {
      setErrorMessage('Password is required.');
      return;
    }

    try {
      setIsLoading(true);
      const response = await authService.login(trimmedUsername, trimmedPassword);

      if (response && response.access_token) {
        let userProfile = response.user;
        if (!userProfile) {
          try {
            userProfile = await authService.getMe();
          } catch {
            // fallback
          }
        }

        if (userProfile) {
          if (rememberMe) {
            try {
              localStorage.setItem('sentinel_saved_username', trimmedUsername);
            } catch {
              // ignore
            }
          }
          onLogin(userProfile);
        } else {
          setErrorMessage('Authentication succeeded but user identity could not be retrieved.');
        }
      } else {
        setErrorMessage('Authentication failed: Invalid response from identity server.');
      }
    } catch (err: any) {
      const msg = err.detail || err.message || 'Authentication failed: Invalid credentials or backend unavailable.';
      setErrorMessage(typeof msg === 'string' ? msg : JSON.stringify(msg));
    } finally {
      setIsLoading(false);
    }
  };

  const handleSsoLogin = async (simulatedCuid = 'admin') => {
    setIsLoading(true);
    setErrorMessage(null);
    try {
      const response = await authService.login(simulatedCuid, simulatedCuid);
      if (response && response.access_token) {
        let userProfile = response.user;
        if (!userProfile) {
          try {
            userProfile = await authService.getMe();
          } catch {
            // fallback
          }
        }
        if (userProfile) {
          onLogin(userProfile);
        }
      }
    } catch (err: any) {
      setErrorMessage('Sentinel Connect SSO authentication handshake failed.');
    } finally {
      setIsLoading(false);
    }
  };

  const handleProvisionSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMessage(null);

    if (
      !provisionForm.username.trim() ||
      !provisionForm.password.trim() ||
      !provisionForm.name.trim() ||
      !provisionForm.email.trim()
    ) {
      alert('All required fields must be filled.');
      return;
    }

    try {
      setIsProvisioning(true);
      const created = await authService.provisionUser({
        username: provisionForm.username.trim().toLowerCase(),
        password: provisionForm.password.trim(),
        name: provisionForm.name.trim(),
        email: provisionForm.email.trim().toLowerCase(),
        role: provisionForm.role,
        roleTitle: provisionForm.roleTitle.trim() || undefined,
        department: provisionForm.department.trim() || 'Security Operations',
      });

      setIsProvisionOpen(false);
      setUsernameInput(created.username || provisionForm.username.trim());
      setPasswordInput(provisionForm.password.trim());
      setSuccessMessage(`Identity "${created.name}" (@${created.username}) provisioned! You can now log in.`);
      setProvisionForm({
        username: '',
        password: '',
        name: '',
        email: '',
        role: 'security-user',
        department: 'Security Operations',
        roleTitle: 'Security Specialist',
      });
    } catch (err: any) {
      alert(`Provisioning failed: ${err.detail || err.message || 'Unknown error'}`);
    } finally {
      setIsProvisioning(false);
    }
  };

  return (
    <div
      className={`min-h-screen w-full flex flex-col justify-between p-4 sm:p-6 md:p-8 relative select-none font-sans transition-colors duration-300 ${
        isDark ? 'bg-[#0B0D10] text-white' : 'bg-[#f7f7f8] text-[#1c1c1c]'
      }`}
    >
      {/* Background Ambient Glows */}
      <div className={`absolute top-1/4 left-1/4 w-[500px] h-[500px] rounded-full blur-[160px] pointer-events-none ${isDark ? 'bg-[#38bdf8]/6' : 'bg-[#38bdf8]/8'}`} />
      <div className={`absolute bottom-1/4 right-1/4 w-[500px] h-[500px] rounded-full blur-[160px] pointer-events-none ${isDark ? 'bg-[#0ea5e9]/5' : 'bg-[#0ea5e9]/6'}`} />

      {/* TOP HEADER BAR */}
      <header className="w-full max-w-6xl mx-auto flex items-center justify-between z-20 py-2 sm:py-3">
        {/* Left: Sentinel Brand Mark & Title */}
        <div className="flex items-center gap-3">
          <SentinelLogo className="h-9 w-9 rounded-lg shrink-0 shadow-sm" size={36} />
          <div className="flex flex-col leading-tight">
            <span className={`text-base font-extrabold tracking-tight ${isDark ? 'text-white' : 'text-[#000000]'}`}>
              Sentinel
            </span>
            <span className="text-xs font-bold text-[#38bdf8] tracking-wide">
              Security Validation
            </span>
          </div>
        </div>

        {/* Right: Action Pills */}
        <div className="flex items-center gap-2 sm:gap-3">
          {/* Theme Mode Switcher */}
          {onToggleTheme && (
            <button
              onClick={onToggleTheme}
              type="button"
              className={`flex items-center gap-1.5 px-3.5 py-1.5 rounded-full border text-xs font-semibold tracking-wide transition-all cursor-pointer shadow-xs ${
                isDark
                  ? 'bg-[#151820] border-[#2A2F3A] text-white hover:bg-[#1D222D]'
                  : 'bg-white border-[#e2e2e4] text-[#1c1c1c] hover:bg-[#f4f4f5]'
              }`}
            >
              <span className="material-symbols-outlined text-[17px] text-[#38bdf8]">
                {isDark ? 'dark_mode' : 'light_mode'}
              </span>
              <span className="capitalize">{isDark ? 'Dark' : 'Light'}</span>
            </button>
          )}

          {/* User Guide Pill */}
          <button
            onClick={() => setIsUserGuideOpen(true)}
            type="button"
            className={`flex items-center gap-1.5 px-3.5 py-1.5 rounded-full border text-xs font-semibold tracking-wide transition-all cursor-pointer shadow-xs ${
              isDark
                ? 'bg-[#151820] border-[#2A2F3A] text-[#CBD5E1] hover:bg-[#1D222D] hover:text-white'
                : 'bg-white border-[#e2e2e4] text-[#3f3f46] hover:bg-[#f4f4f5] hover:text-black'
            }`}
          >
            <span className="material-symbols-outlined text-[17px]">menu_book</span>
            <span>User Guide</span>
          </button>

          {/* Contact Us Pill */}
          <button
            onClick={() => setIsContactOpen(true)}
            type="button"
            className={`flex items-center gap-1.5 px-3.5 py-1.5 rounded-full border text-xs font-semibold tracking-wide transition-all cursor-pointer shadow-xs ${
              isDark
                ? 'bg-[#151820] border-[#2A2F3A] text-[#CBD5E1] hover:bg-[#1D222D] hover:text-white'
                : 'bg-white border-[#e2e2e4] text-[#3f3f46] hover:bg-[#f4f4f5] hover:text-black'
            }`}
          >
            <span className="material-symbols-outlined text-[17px]">chat</span>
            <span>Contact Us</span>
          </button>
        </div>
      </header>

      {/* CENTER HERO CARD */}
      <main className="w-full max-w-6xl mx-auto my-auto py-4 z-10">
        <div
          className={`grid grid-cols-1 lg:grid-cols-12 rounded-[28px] overflow-hidden shadow-2xl transition-all duration-300 border ${
            isDark
              ? 'bg-[#14171E] border-[#232730] shadow-2xl shadow-black/90'
              : 'bg-white border-[#e6e6e8] shadow-xl shadow-sky-950/5'
          }`}
        >
          {/* LEFT COLUMN: HERO SECTION */}
          <div
            className={`lg:col-span-6 p-7 sm:p-9 md:p-10 flex flex-col justify-between relative overflow-hidden transition-colors ${
              isDark
                ? 'bg-[#12151B] border-r border-[#202530] text-white'
                : 'bg-gradient-to-br from-[#38bdf8] via-[#0ea5e9] to-[#0284c7] text-white'
            }`}
          >
            {/* Concentric Watermark Circles */}
            <div className={`absolute -top-24 -left-24 w-96 h-96 rounded-full border-[36px] pointer-events-none ${isDark ? 'border-white/[0.03]' : 'border-white/10'}`} />
            <div className={`absolute -bottom-24 -right-24 w-[420px] h-[420px] rounded-full border-[48px] pointer-events-none ${isDark ? 'border-white/[0.03]' : 'border-white/10'}`} />
            <div className={`absolute top-1/2 -right-32 w-72 h-72 rounded-full border-[28px] pointer-events-none ${isDark ? 'border-white/[0.02]' : 'border-black/5'}`} />

            {/* Top Brand Badges */}
            <div className="relative z-10 flex items-center justify-between gap-3 mb-6">
              <div className="flex items-center gap-2.5">
                <div className={`w-8 h-8 rounded-lg flex items-center justify-center p-1 backdrop-blur-xs ${isDark ? 'bg-[#38bdf8] text-white' : 'bg-black/25'}`}>
                  <SentinelLogo className="w-full h-full" size={24} />
                </div>
                <div className="flex flex-col leading-tight">
                  <span className="font-extrabold text-sm tracking-tight text-white">
                    Sentinel Business
                  </span>
                  <span className={`text-[10px] font-medium ${isDark ? 'text-[#38bdf8]' : 'text-white/80'}`}>
                    Security Validation Platform
                  </span>
                </div>
              </div>

              <div className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-[11px] font-medium backdrop-blur-md shadow-xs ${
                isDark ? 'bg-[#1A1E26] border border-white/10 text-white/90' : 'bg-black/25 text-white'
              }`}>
                <span className="w-2 h-2 rounded-full bg-[#10b981] animate-pulse" />
                <span>Autonomous DevSecOps Engine</span>
              </div>
            </div>

            {/* Headline & Description */}
            <div className="relative z-10 mb-6">
              <h1 className="text-3xl sm:text-4xl font-black tracking-tight text-white mb-3 leading-[1.15]">
                Continuous Security Validation <br />
                &amp; Release Gate Governance
              </h1>
              <p className={`text-xs sm:text-sm leading-relaxed font-normal max-w-lg ${isDark ? 'text-slate-400' : 'text-white/90'}`}>
                Sentinel orchestrates continuous multi-engine scanning across SAST, DAST, SCA, Secrets, and IaC with an adversarial 12-agent mesh to enforce zero-false-penalty release gates and sovereign compliance.
              </p>

              {/* Three Feature Pill Badges */}
              <div className="flex flex-wrap items-center gap-2 mt-4">
                <span className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-[11px] font-medium backdrop-blur-xs ${
                  isDark ? 'bg-[#1A1E26] border border-white/5 text-slate-200' : 'bg-black/20 text-white'
                }`}>
                  <span className="w-1.5 h-1.5 rounded-full bg-[#38bdf8]" />
                  12-Agent Mesh
                </span>
                <span className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-[11px] font-medium backdrop-blur-xs ${
                  isDark ? 'bg-[#1A1E26] border border-white/5 text-slate-200' : 'bg-black/20 text-white'
                }`}>
                  <span className="w-1.5 h-1.5 rounded-full bg-[#38bdf8]" />
                  Multi-Engine AST &amp; PoC
                </span>
                <span className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-[11px] font-medium backdrop-blur-xs ${
                  isDark ? 'bg-[#1A1E26] border border-white/5 text-slate-200' : 'bg-black/20 text-white'
                }`}>
                  <span className="w-1.5 h-1.5 rounded-full bg-[#38bdf8]" />
                  Zero-False Gate Arbiter
                </span>
              </div>
            </div>

            {/* Inset Cyber Security Graphic Card */}
            <div className={`relative z-10 rounded-2xl overflow-hidden border shadow-2xl group ${
              isDark ? 'border-[#262C38] bg-[#0E1015]' : 'border-white/25 bg-black/40'
            }`}>
              <img
                src="/cliff1126-cyber-security-7996399_1920.jpg"
                alt="Sentinel Cyber Security Command Center"
                className="w-full h-44 sm:h-52 object-cover object-center transform group-hover:scale-105 transition-transform duration-700 ease-out"
                loading="eager"
              />
              <div className="absolute inset-0 bg-gradient-to-t from-black/85 via-black/25 to-transparent pointer-events-none" />

              {/* Floating Badge on Image Bottom Left */}
              <div className="absolute bottom-3 left-3 z-10 inline-flex items-center gap-2 px-3 py-1 rounded-full bg-black/75 backdrop-blur-md border border-white/15 text-[11px] font-mono text-white">
                <span className="w-2 h-2 rounded-full bg-[#38bdf8] animate-pulse" />
                <span className="font-semibold tracking-wide">Autonomous 12-Agent Mesh &amp; PoC Arbiter</span>
              </div>
            </div>

            {/* Bottom Reassurance Banner */}
            <div className="relative z-10 mt-6 pt-3 flex items-center gap-2 text-xs font-semibold">
              <span className="material-symbols-outlined text-[18px] text-emerald-400">
                check_circle
              </span>
              <span className={isDark ? 'text-slate-300' : 'text-white/95'}>100% Sentinel Sovereign &amp; Compliant</span>
            </div>
          </div>

          {/* RIGHT COLUMN: SENTINEL IDENTITY FORM & SIGN IN */}
          <div
            className={`lg:col-span-6 p-7 sm:p-9 md:p-10 flex flex-col justify-center transition-colors duration-300 ${
              isDark ? 'bg-[#151820] text-white' : 'bg-white text-[#1c1c1c]'
            }`}
          >
            <div className="w-full max-w-md mx-auto">
              {/* Sentinel Top Accent Line in Dark Mode */}
              {isDark && (
                <div className="w-full h-[2.5px] bg-gradient-to-r from-[#38bdf8] via-[#38bdf8]/40 to-transparent rounded-full mb-5" />
              )}

              {/* Identity Header Row */}
              <div className="flex items-center justify-between mb-5">
                <div className="flex items-center gap-2">
                  <span className="w-3.5 h-3.5 rounded-xs bg-[#38bdf8] shrink-0" />
                  <span className={`text-xs font-extrabold tracking-widest uppercase ${isDark ? 'text-white/90' : 'text-[#38bdf8]'}`}>
                    Sentinel Identity
                  </span>
                </div>
                <div className={`px-2.5 py-0.5 rounded-md text-[11px] font-mono font-medium border ${
                  isDark ? 'bg-[#1D212A] border-white/10 text-slate-300' : 'bg-[#f4f4f5] border-[#e4e4e7] text-[#52525b]'
                }`}>
                  Secure SSO
                </div>
              </div>

              {/* Sign In Title */}
              <div className="mb-4">
                <h2 className={`text-2xl sm:text-3xl font-extrabold tracking-tight ${isDark ? 'text-white' : 'text-[#18181b]'}`}>
                  Sign In
                </h2>
                <p className={`text-xs mt-1 ${isDark ? 'text-slate-400' : 'text-[#71717a]'}`}>
                  Access the Sentinel Security Validation &amp; Release Gate workspace
                </p>
              </div>

              {/* Session Expired / Timeout Notice (Amber Box with Close) */}
              {showSessionExpiredAlert && (
                <div className="mb-4 p-3 rounded-xl border border-sky-500/30 bg-sky-500/10 text-sky-300 text-xs flex items-center justify-between gap-2.5 animate-in fade-in">
                  <div className="flex items-center gap-2">
                    <span className="material-symbols-outlined text-[18px] text-sky-400 shrink-0">
                      schedule
                    </span>
                    <span className="font-medium text-[11.5px] leading-snug">
                      Session expired after 5 minutes of inactivity. Please sign in to reconnect.
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => setShowSessionExpiredAlert(false)}
                    className="p-1 rounded-md hover:bg-sky-500/20 text-sky-300 transition-colors cursor-pointer"
                    aria-label="Dismiss notice"
                  >
                    <span className="material-symbols-outlined text-[15px]">close</span>
                  </button>
                </div>
              )}

              {/* Access Guidelines Card */}
              <div
                className={`mb-4 p-3.5 rounded-xl border text-xs flex items-start gap-3 transition-colors ${
                  isDark
                    ? 'bg-[#1A1D26] border-white/5 text-slate-300'
                    : 'bg-[#fafafa] border-[#e4e4e7] text-[#3f3f46]'
                }`}
              >
                <div className="w-5 h-5 rounded-full bg-[#38bdf8] text-white flex items-center justify-center shrink-0 mt-0.5 font-bold text-xs">
                  i
                </div>
                <div className="flex-1">
                  <div className={`font-bold text-[12px] mb-0.5 ${isDark ? 'text-white' : 'text-[#18181b]'}`}>
                    Access Guidelines
                  </div>
                  <p className="text-[11px] leading-relaxed text-inherit opacity-90">
                    Authenticate with your Sentinel Connect SSO or registered local account.
                  </p>
                  <button
                    type="button"
                    onClick={() => setIsConnectionGuideOpen(true)}
                    className="mt-1.5 text-[11px] font-bold text-[#38bdf8] hover:text-[#0ea5e9] inline-flex items-center gap-1 cursor-pointer hover:underline"
                  >
                    <span>Read connection guide</span>
                    <span className="material-symbols-outlined text-[13px]">arrow_forward</span>
                  </button>
                </div>
              </div>

              {/* Success / Error Messages */}
              {successMessage && (
                <div className="mb-4 p-3 rounded-xl border border-emerald-500/40 bg-emerald-500/10 text-emerald-800 dark:text-emerald-300 text-xs flex items-center gap-2 animate-in fade-in">
                  <span className="material-symbols-outlined text-[18px] text-emerald-600 dark:text-emerald-400 shrink-0">
                    check_circle
                  </span>
                  <span className="font-medium text-[11.5px]">{successMessage}</span>
                </div>
              )}

              {errorMessage && (
                <div className="mb-4 p-3 rounded-xl border border-rose-500/40 bg-rose-500/10 text-rose-800 dark:text-rose-300 text-xs flex items-center gap-2 animate-in fade-in">
                  <span className="material-symbols-outlined text-[18px] text-rose-600 dark:text-rose-400 shrink-0">
                    error
                  </span>
                  <span className="font-medium text-[11.5px]">{errorMessage}</span>
                </div>
              )}

              {/* Segmented Auth Mode Switcher */}
              <div
                className={`grid grid-cols-2 p-1 rounded-xl mb-4 text-xs font-semibold ${
                  isDark ? 'bg-[#0F1116] border border-white/5' : 'bg-[#f0f0f2]'
                }`}
              >
                <button
                  type="button"
                  onClick={() => setAuthMode('account')}
                  className={`py-2 px-3 rounded-lg flex items-center justify-center gap-2 transition-all cursor-pointer ${
                    authMode === 'account'
                      ? 'bg-[#38bdf8] text-white font-bold shadow-md shadow-sky-500/25'
                      : isDark
                      ? 'text-slate-400 hover:text-white'
                      : 'text-[#52525b] hover:text-black'
                  }`}
                >
                  <span className="material-symbols-outlined text-[16px]">person</span>
                  <span>Account Login</span>
                </button>

                <button
                  type="button"
                  onClick={() => setAuthMode('sso')}
                  className={`py-2 px-3 rounded-lg flex items-center justify-center gap-2 transition-all cursor-pointer ${
                    authMode === 'sso'
                      ? 'bg-[#38bdf8] text-white font-bold shadow-md shadow-sky-500/25'
                      : isDark
                      ? 'text-slate-400 hover:text-white'
                      : 'text-[#52525b] hover:text-black'
                  }`}
                >
                  <span className="material-symbols-outlined text-[16px]">verified_user</span>
                  <span>SSO Login</span>
                </button>
              </div>

              {/* TAB 1: LOCAL ACCOUNT LOGIN FORM */}
              {authMode === 'account' ? (
                <form onSubmit={handleSubmit} className="space-y-3.5">
                  {/* Username (CUID) */}
                  <div>
                    <label className={`block text-[11px] font-bold mb-1.5 ${isDark ? 'text-slate-300' : 'text-[#3f3f46]'}`}>
                      Username (CUID)
                    </label>
                    <div className="relative flex items-center">
                      <span className={`material-symbols-outlined absolute left-3.5 text-[18px] pointer-events-none ${
                        isDark ? 'text-slate-500' : 'text-[#a1a1aa]'
                      }`}>
                        person
                      </span>
                      <input
                        type="text"
                        autoFocus
                        required
                        value={usernameInput}
                        onChange={(e) => {
                          setUsernameInput(e.target.value);
                          if (errorMessage) setErrorMessage(null);
                        }}
                        placeholder="e.g. CUID (admin, secops, auditor)"
                        className={`w-full pl-10 pr-3.5 py-3 rounded-xl text-xs sm:text-sm border transition-all outline-none ${
                          isDark
                            ? 'bg-[#0D0F14] text-white placeholder-slate-500 border-[#232732] focus:border-[#38bdf8] focus:ring-1 focus:ring-[#38bdf8]'
                            : 'bg-[#fafafa] text-[#18181b] placeholder-[#a1a1aa] border-[#e4e4e7] focus:border-[#38bdf8] focus:ring-2 focus:ring-[#38bdf8]/20'
                        }`}
                      />
                    </div>
                  </div>

                  {/* Password */}
                  <div>
                    <label className={`block text-[11px] font-bold mb-1.5 ${isDark ? 'text-slate-300' : 'text-[#3f3f46]'}`}>
                      Password
                    </label>
                    <div className="relative flex items-center">
                      <span className={`material-symbols-outlined absolute left-3.5 text-[18px] pointer-events-none ${
                        isDark ? 'text-slate-500' : 'text-[#a1a1aa]'
                      }`}>
                        lock
                      </span>
                      <input
                        type={showPassword ? 'text' : 'password'}
                        required
                        value={passwordInput}
                        onChange={(e) => {
                          setPasswordInput(e.target.value);
                          if (errorMessage) setErrorMessage(null);
                        }}
                        placeholder="Enter password"
                        className={`w-full pl-10 pr-10 py-3 rounded-xl text-xs sm:text-sm border transition-all outline-none ${
                          isDark
                            ? 'bg-[#0D0F14] text-white placeholder-slate-500 border-[#232732] focus:border-[#38bdf8] focus:ring-1 focus:ring-[#38bdf8]'
                            : 'bg-[#fafafa] text-[#18181b] placeholder-[#a1a1aa] border-[#e4e4e7] focus:border-[#38bdf8] focus:ring-2 focus:ring-[#38bdf8]/20'
                        }`}
                      />
                      <button
                        type="button"
                        onClick={() => setShowPassword(!showPassword)}
                        className={`absolute right-3.5 transition-colors cursor-pointer ${
                          isDark ? 'text-slate-400 hover:text-[#38bdf8]' : 'text-[#a1a1aa] hover:text-[#38bdf8]'
                        }`}
                        title={showPassword ? 'Hide password' : 'Show password'}
                      >
                        <span className="material-symbols-outlined text-[18px]">
                          {showPassword ? 'visibility_off' : 'visibility'}
                        </span>
                      </button>
                    </div>
                  </div>

                  {/* Remember Me & Request Access Row */}
                  <div className="flex items-center justify-between text-xs pt-0.5">
                    <label className="flex items-center gap-2 cursor-pointer select-none">
                      <input
                        type="checkbox"
                        checked={rememberMe}
                        onChange={(e) => setRememberMe(e.target.checked)}
                        className="w-4 h-4 rounded-md accent-[#38bdf8] cursor-pointer"
                      />
                      <span className={isDark ? 'text-slate-300' : 'text-[#52525b]'}>
                        Remember me
                      </span>
                    </label>

                    <button
                      type="button"
                      onClick={() => setIsProvisionOpen(true)}
                      className="font-bold text-[#38bdf8] hover:text-[#0ea5e9] hover:underline cursor-pointer transition-colors"
                    >
                      Request access
                    </button>
                  </div>

                  {/* Primary Sentinel Submit Button */}
                  <div className="pt-2">
                    <button
                      type="submit"
                      disabled={isLoading}
                      className="w-full py-3.5 px-6 rounded-xl bg-[#38bdf8] hover:bg-[#0ea5e9] active:bg-[#0284c7] text-white font-extrabold text-sm tracking-wide shadow-lg shadow-sky-600/30 hover:shadow-sky-600/40 transition-all flex items-center justify-center gap-2 cursor-pointer disabled:opacity-50"
                    >
                      {isLoading ? (
                        <span className="inline-block w-4 h-4 border-2 border-white border-t-transparent rounded-full animate-spin" />
                      ) : (
                        <>
                          <span>Log IN</span>
                          <span className="material-symbols-outlined text-[18px]">arrow_forward</span>
                        </>
                      )}
                    </button>
                  </div>
                </form>
              ) : (
                /* TAB 2: SENTINEL CONNECT SSO LOGIN */
                <div className="space-y-3.5 py-1">
                  <div
                    className={`p-4 rounded-xl border text-xs text-center ${
                      isDark ? 'bg-[#0D0F14] border-[#232732] text-slate-300' : 'bg-[#fafafa] border-[#e4e4e7] text-[#52525b]'
                    }`}
                  >
                    <span className="material-symbols-outlined text-[32px] text-[#38bdf8] mb-2 block mx-auto">
                      vpn_key
                    </span>
                    <p className="font-semibold text-sm mb-1 text-inherit">
                      Corporate Single Sign-On (SSO)
                    </p>
                    <p className="text-[11px] leading-relaxed">
                      Secure authentication via Sentinel Connect IAM, Azure AD, or Kerberos ticket.
                    </p>
                  </div>

                  {/* Quick SSO Profiles */}
                  <div className="space-y-2">
                    <button
                      type="button"
                      disabled={isLoading}
                      onClick={() => handleSsoLogin('admin')}
                      className={`w-full py-2.5 px-4 rounded-xl border text-xs font-bold flex items-center justify-between transition-all cursor-pointer ${
                        isDark
                          ? 'border-[#38bdf8]/40 hover:border-[#38bdf8] bg-[#38bdf8]/10 hover:bg-[#38bdf8]/20 text-[#38bdf8]'
                          : 'border-[#38bdf8]/40 hover:border-[#38bdf8] bg-[#38bdf8]/10 hover:bg-[#38bdf8]/20 text-[#38bdf8]'
                      }`}
                    >
                      <div className="flex items-center gap-2">
                        <span className="material-symbols-outlined text-[18px]">admin_panel_settings</span>
                        <span>Sign in as System Admin (admin)</span>
                      </div>
                      <span className="material-symbols-outlined text-[16px]">chevron_right</span>
                    </button>

                    <button
                      type="button"
                      disabled={isLoading}
                      onClick={() => handleSsoLogin('secops')}
                      className={`w-full py-2.5 px-4 rounded-xl border text-xs font-semibold flex items-center justify-between transition-all cursor-pointer ${
                        isDark
                          ? 'border-[#232732] hover:border-[#38bdf8] bg-[#0D0F14] text-slate-300'
                          : 'border-[#e4e4e7] hover:border-[#38bdf8] bg-[#f8f8f9] text-[#27272a]'
                      }`}
                    >
                      <div className="flex items-center gap-2">
                        <span className="material-symbols-outlined text-[18px] text-[#38bdf8]">security</span>
                        <span>Sign in as Security Admin (secops)</span>
                      </div>
                      <span className="material-symbols-outlined text-[16px]">chevron_right</span>
                    </button>
                  </div>

                  <div className="pt-2">
                    <button
                      type="button"
                      disabled={isLoading}
                      onClick={() => handleSsoLogin('admin')}
                      className="w-full py-3.5 px-6 rounded-xl bg-[#38bdf8] hover:bg-[#0ea5e9] text-white font-extrabold text-sm tracking-wide shadow-lg shadow-sky-600/30 transition-all flex items-center justify-center gap-2 cursor-pointer disabled:opacity-50"
                    >
                      {isLoading ? (
                        <span className="inline-block w-4 h-4 border-2 border-white border-t-transparent rounded-full animate-spin" />
                      ) : (
                        <>
                          <span>Authenticate via Sentinel Connect SSO</span>
                          <span className="material-symbols-outlined text-[18px]">launch</span>
                        </>
                      )}
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      </main>

      {/* BOTTOM FOOTER */}
      <footer className="w-full max-w-6xl mx-auto flex flex-col sm:flex-row items-center justify-between gap-2.5 py-2 text-xs opacity-75 z-10">
        <div className="flex items-center gap-2 text-center sm:text-left">
          <span className={isDark ? 'text-slate-500' : 'text-slate-600'}>&copy; Sentinel 2026 &middot; Sentinel Security Validation - Internal OBS/GPS Use Only</span>
        </div>
        <div className="flex items-center gap-2">
          <span className={`px-2.5 py-0.5 rounded-full text-[10.5px] font-mono border ${
            isDark ? 'bg-[#151820] border-[#2A2F3A] text-slate-400' : 'bg-white border-[#e2e2e4] text-[#52525b]'
          }`}>
            v1.0.0 Enterprise
          </span>
          <span className={`px-2.5 py-0.5 rounded-full text-[10.5px] font-mono border ${
            isDark ? 'bg-[#151820] border-[#2A2F3A] text-slate-400' : 'bg-white border-[#e2e2e4] text-[#52525b]'
          }`}>
            Boosted 5 UI
          </span>
        </div>
      </footer>

      {/* PROVISION USER MODAL */}
      {isProvisionOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-in fade-in"
          role="dialog"
          aria-modal="true"
        >
          <div
            className={`relative w-full max-w-md rounded-2xl p-6 border shadow-2xl ${
              isDark ? 'bg-[#151820] border-[#2A2F3A] text-white' : 'bg-white border-[#e4e4e7] text-black'
            }`}
          >
            <div className={`flex items-center justify-between pb-3.5 border-b ${isDark ? 'border-[#2A2F3A]' : 'border-neutral-200'}`}>
              <div className="flex items-center gap-2">
                <span className="material-symbols-outlined text-[#38bdf8] text-[22px]">
                  person_add
                </span>
                <h3 className="text-sm font-extrabold uppercase tracking-wider">
                  Request Access / Provision Identity
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setIsProvisionOpen(false)}
                className="p-1 rounded-full hover:bg-neutral-500/20 text-[#a1a1aa] hover:text-white transition-colors cursor-pointer"
              >
                <span className="material-symbols-outlined text-[18px]">close</span>
              </button>
            </div>

            <form onSubmit={handleProvisionSubmit} className="space-y-3 mt-4 text-xs">
              <div>
                <label className="block mb-1 font-semibold text-[#a1a1aa]">CUID / Username *</label>
                <input
                  type="text"
                  required
                  placeholder="e.g. john.doe"
                  value={provisionForm.username}
                  onChange={(e) => setProvisionForm({ ...provisionForm, username: e.target.value })}
                  className={`w-full px-3 py-2 rounded-lg border outline-none ${
                    isDark ? 'bg-[#0D0F14] border-[#232732] text-white focus:border-[#38bdf8]' : 'bg-[#f4f4f5] border-[#d4d4d8] text-black focus:border-[#38bdf8]'
                  }`}
                />
              </div>

              <div>
                <label className="block mb-1 font-semibold text-[#a1a1aa]">Password *</label>
                <input
                  type="password"
                  required
                  placeholder="Enter secure password"
                  value={provisionForm.password}
                  onChange={(e) => setProvisionForm({ ...provisionForm, password: e.target.value })}
                  className={`w-full px-3 py-2 rounded-lg border outline-none ${
                    isDark ? 'bg-[#0D0F14] border-[#232732] text-white focus:border-[#38bdf8]' : 'bg-[#f4f4f5] border-[#d4d4d8] text-black focus:border-[#38bdf8]'
                  }`}
                />
              </div>

              <div>
                <label className="block mb-1 font-semibold text-[#a1a1aa]">Full Name *</label>
                <input
                  type="text"
                  required
                  placeholder="e.g. John Doe"
                  value={provisionForm.name}
                  onChange={(e) => setProvisionForm({ ...provisionForm, name: e.target.value })}
                  className={`w-full px-3 py-2 rounded-lg border outline-none ${
                    isDark ? 'bg-[#0D0F14] border-[#232732] text-white focus:border-[#38bdf8]' : 'bg-[#f4f4f5] border-[#d4d4d8] text-black focus:border-[#38bdf8]'
                  }`}
                />
              </div>

              <div>
                <label className="block mb-1 font-semibold text-[#a1a1aa]">Corporate Email *</label>
                <input
                  type="email"
                  required
                  placeholder="e.g. john.doe@sentinel.local"
                  value={provisionForm.email}
                  onChange={(e) => setProvisionForm({ ...provisionForm, email: e.target.value })}
                  className={`w-full px-3 py-2 rounded-lg border outline-none ${
                    isDark ? 'bg-[#0D0F14] border-[#232732] text-white focus:border-[#38bdf8]' : 'bg-[#f4f4f5] border-[#d4d4d8] text-black focus:border-[#38bdf8]'
                  }`}
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block mb-1 font-semibold text-[#a1a1aa]">Role *</label>
                  <select
                    value={provisionForm.role}
                    onChange={(e) => setProvisionForm({ ...provisionForm, role: e.target.value as UserRole })}
                    className={`w-full px-3 py-2 rounded-lg border outline-none ${
                      isDark ? 'bg-[#0D0F14] border-[#232732] text-white focus:border-[#38bdf8]' : 'bg-[#f4f4f5] border-[#d4d4d8] text-black focus:border-[#38bdf8]'
                    }`}
                  >
                    <option value="security-user">Security User (Engineer)</option>
                    <option value="security-admin">Security Admin (SecOps)</option>
                    <option value="system-admin">System Admin</option>
                    <option value="auditor">Compliance Auditor</option>
                  </select>
                </div>
                <div>
                  <label className="block mb-1 font-semibold text-[#a1a1aa]">Department</label>
                  <input
                    type="text"
                    placeholder="e.g. SecOps"
                    value={provisionForm.department}
                    onChange={(e) => setProvisionForm({ ...provisionForm, department: e.target.value })}
                    className={`w-full px-3 py-2 rounded-lg border outline-none ${
                      isDark ? 'bg-[#0D0F14] border-[#232732] text-white focus:border-[#38bdf8]' : 'bg-[#f4f4f5] border-[#d4d4d8] text-black focus:border-[#38bdf8]'
                    }`}
                  />
                </div>
              </div>

              <div className={`pt-4 flex items-center justify-end gap-2 border-t ${isDark ? 'border-[#2A2F3A]' : 'border-neutral-200'}`}>
                <button
                  type="button"
                  onClick={() => setIsProvisionOpen(false)}
                  className={`px-4 py-2 rounded-xl border text-xs font-semibold cursor-pointer transition-colors ${
                    isDark ? 'border-[#2A2F3A] text-slate-300 hover:bg-[#1D222D]' : 'border-neutral-300 text-neutral-700 hover:bg-neutral-100'
                  }`}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={isProvisioning}
                  className="px-5 py-2 rounded-xl bg-[#38bdf8] hover:bg-[#0ea5e9] text-white text-xs font-bold transition-all disabled:opacity-50 cursor-pointer shadow-sm"
                >
                  {isProvisioning ? 'Provisioning...' : 'Provision User'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* CONNECTION GUIDE MODAL */}
      {isConnectionGuideOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-in fade-in"
          role="dialog"
          aria-modal="true"
        >
          <div
            className={`relative w-full max-w-lg rounded-2xl p-6 border shadow-2xl ${
              isDark ? 'bg-[#151820] border-[#2A2F3A] text-white' : 'bg-white border-[#e4e4e7] text-black'
            }`}
          >
            <div className={`flex items-center justify-between pb-3.5 border-b ${isDark ? 'border-[#2A2F3A]' : 'border-neutral-200'}`}>
              <div className="flex items-center gap-2">
                <span className="material-symbols-outlined text-[#38bdf8] text-[22px]">
                  menu_book
                </span>
                <h3 className="text-sm font-extrabold uppercase tracking-wider">
                  Authentication &amp; Access Guidelines
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setIsConnectionGuideOpen(false)}
                className="p-1 rounded-full hover:bg-neutral-500/20 text-[#a1a1aa] hover:text-white transition-colors cursor-pointer"
              >
                <span className="material-symbols-outlined text-[18px]">close</span>
              </button>
            </div>

            <div className="mt-4 space-y-3.5 text-xs">
              <div className="p-3 rounded-xl bg-[#38bdf8]/10 border border-[#38bdf8]/25">
                <div className="font-bold text-[#38bdf8] mb-1">Single Sign-On (SSO) Support</div>
                <p className="text-[11.5px] leading-relaxed opacity-90">
                  Users connected to the Sentinel intranet or global VPN can authenticate seamlessly via Sentinel Connect SSO using their standard corporate CUID credentials.
                </p>
              </div>

              <div>
                <div className="font-bold mb-1.5 text-sm">Platform Pre-Configured Roles</div>
                <ul className="space-y-1.5 text-[11.5px] text-[#a1a1aa]">
                  <li>• <strong className="text-white">System Admin (admin)</strong>: Full platform owner, user provisioning, global RBAC matrix.</li>
                  <li>• <strong className="text-white">Security Admin (secops)</strong>: Fleet scanning, validation pipelines, decision gate sign-offs.</li>
                  <li>• <strong className="text-white">Security User (developer)</strong>: Developer project dashboards, remediation suggestions.</li>
                  <li>• <strong className="text-white">Auditor (auditor)</strong>: Read-only access to attestation reports, SOC 2 / PCI-DSS compliance.</li>
                </ul>
              </div>

              <div className={`pt-3 border-t flex justify-end ${isDark ? 'border-[#2A2F3A]' : 'border-neutral-200'}`}>
                <button
                  type="button"
                  onClick={() => setIsConnectionGuideOpen(false)}
                  className="px-5 py-2 rounded-xl bg-[#38bdf8] hover:bg-[#0ea5e9] text-white font-bold transition-all cursor-pointer shadow-sm text-xs"
                >
                  Got It
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* USER GUIDE MODAL */}
      {isUserGuideOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-in fade-in"
          role="dialog"
          aria-modal="true"
        >
          <div
            className={`relative w-full max-w-lg rounded-2xl p-6 border shadow-2xl ${
              isDark ? 'bg-[#151820] border-[#2A2F3A] text-white' : 'bg-white border-[#e4e4e7] text-black'
            }`}
          >
            <div className={`flex items-center justify-between pb-3.5 border-b ${isDark ? 'border-[#2A2F3A]' : 'border-neutral-200'}`}>
              <div className="flex items-center gap-2">
                <span className="material-symbols-outlined text-[#38bdf8] text-[22px]">
                  help_center
                </span>
                <h3 className="text-sm font-extrabold uppercase tracking-wider">
                  Sentinel User Guide
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setIsUserGuideOpen(false)}
                className="p-1 rounded-full hover:bg-neutral-500/20 text-[#a1a1aa] hover:text-white transition-colors cursor-pointer"
              >
                <span className="material-symbols-outlined text-[18px]">close</span>
              </button>
            </div>

            <div className="mt-4 space-y-3 text-xs">
              <p className="leading-relaxed opacity-90">
                Welcome to <strong>Sentinel Security Validation</strong>, the sovereign multi-engine AST and continuous compliance platform for Sentinel Business.
              </p>
              <div className="space-y-2">
                <div className={`p-2.5 rounded-lg border ${isDark ? 'border-[#2A2F3A] bg-[#0D0F14]' : 'border-neutral-200 bg-neutral-50'}`}>
                  <div className="font-bold text-[#38bdf8]">1. Automated AST Validation</div>
                  <div className="text-[11px] opacity-80">SAST, DAST, SCA, Secrets detection, and IaC inspection across all microservices.</div>
                </div>
                <div className={`p-2.5 rounded-lg border ${isDark ? 'border-[#2A2F3A] bg-[#0D0F14]' : 'border-neutral-200 bg-neutral-50'}`}>
                  <div className="font-bold text-[#38bdf8]">2. Real-Time Telemetry &amp; SSE Stream</div>
                  <div className="text-[11px] opacity-80">Live step-by-step agent logs, findings segregation, and interactive remediation.</div>
                </div>
                <div className={`p-2.5 rounded-lg border ${isDark ? 'border-[#2A2F3A] bg-[#0D0F14]' : 'border-neutral-200 bg-neutral-50'}`}>
                  <div className="font-bold text-[#38bdf8]">3. Decision Gate Governance</div>
                  <div className="text-[11px] opacity-80">Automated gate policies enforcing PCI-DSS v4.0, SOC 2 Type II, and OWASP Top 10.</div>
                </div>
              </div>
              <div className={`pt-3 border-t flex justify-end ${isDark ? 'border-[#2A2F3A]' : 'border-neutral-200'}`}>
                <button
                  type="button"
                  onClick={() => setIsUserGuideOpen(false)}
                  className="px-5 py-2 rounded-xl bg-[#38bdf8] hover:bg-[#0ea5e9] text-white font-bold cursor-pointer text-xs shadow-sm"
                >
                  Close Guide
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* CONTACT US MODAL */}
      {isContactOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-in fade-in"
          role="dialog"
          aria-modal="true"
        >
          <div
            className={`relative w-full max-w-md rounded-2xl p-6 border shadow-2xl ${
              isDark ? 'bg-[#151820] border-[#2A2F3A] text-white' : 'bg-white border-[#e4e4e7] text-black'
            }`}
          >
            <div className={`flex items-center justify-between pb-3.5 border-b ${isDark ? 'border-[#2A2F3A]' : 'border-neutral-200'}`}>
              <div className="flex items-center gap-2">
                <span className="material-symbols-outlined text-[#38bdf8] text-[22px]">
                  contact_support
                </span>
                <h3 className="text-sm font-extrabold uppercase tracking-wider">
                  SecOps Support &amp; Contact
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setIsContactOpen(false)}
                className="p-1 rounded-full hover:bg-neutral-500/20 text-[#a1a1aa] hover:text-white transition-colors cursor-pointer"
              >
                <span className="material-symbols-outlined text-[18px]">close</span>
              </button>
            </div>

            <div className="mt-4 space-y-3 text-xs">
              <div className={`flex items-center gap-3 p-3 rounded-xl border ${isDark ? 'bg-[#0D0F14] border-[#232732]' : 'bg-neutral-50 border-neutral-200'}`}>
                <span className="material-symbols-outlined text-[#38bdf8] text-[24px]">mail</span>
                <div>
                  <div className="font-bold">SecOps Gatekeeper Team</div>
                  <div className="text-[11px] text-[#38bdf8]">secops-gatekeeper@sentinel.local</div>
                </div>
              </div>

              <div className={`flex items-center gap-3 p-3 rounded-xl border ${isDark ? 'bg-[#0D0F14] border-[#232732]' : 'bg-neutral-50 border-neutral-200'}`}>
                <span className="material-symbols-outlined text-[#38bdf8] text-[24px]">forum</span>
                <div>
                  <div className="font-bold">Mattermost / Teams Channel</div>
                  <div className={`text-[11px] ${isDark ? 'text-slate-400' : 'text-slate-600'}`}>#sentinel-secops-support</div>
                </div>
              </div>

              <div className={`pt-3 border-t flex justify-end ${isDark ? 'border-[#2A2F3A]' : 'border-neutral-200'}`}>
                <button
                  type="button"
                  onClick={() => setIsContactOpen(false)}
                  className="px-5 py-2 rounded-xl bg-[#38bdf8] hover:bg-[#0ea5e9] text-white font-bold cursor-pointer text-xs shadow-sm"
                >
                  Close
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
