import React from 'react';
import { ScreenId } from '../types';

interface FooterProps {
  onNavigate?: (screen: ScreenId) => void;
}

export const Footer: React.FC<FooterProps> = ({ onNavigate }) => {
  return (
    <footer
      role="contentinfo"
      data-bs-theme="dark"
      className="w-full bg-[#000000] text-[#d1d5db] border-t border-[#262626] py-6 px-4 sm:px-6 lg:px-8 xl:px-12 mt-auto z-10"
    >
      <div className="w-full flex flex-col gap-6">
        {/* Top Row: Official Sentinel Business Brand & Governance Classification */}
        <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 pb-4 border-b border-[#222222]">
          <div className="flex items-center gap-3">
            <img
              src="/sentinel-logo.svg"
              alt="Sentinel logo"
              className="h-8 w-8 object-contain rounded shrink-0"
              width={32}
              height={32}
            />
            <div className="flex flex-col leading-tight">
              <div className="flex items-center gap-2">
                <span className="font-extrabold text-white text-base tracking-tight font-headline-sm">
                  Business
                </span>
                <span className="text-xs text-[#888888] font-mono hidden sm:inline">
                  | Sentinel Security Validation Platform
                </span>
              </div>
              <span className="text-[11px] text-[#38bdf8] font-semibold tracking-wide">
                Sentinel Group CyberDefense &amp; SecOps Governance
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#1c1c1c] border border-[#38bdf8]/40 text-[#38bdf8] text-[10px] font-mono font-bold tracking-wider uppercase">
              <span className="w-1.5 h-1.5 rounded-full bg-[#38bdf8] animate-pulse" />
              RESTRICTED — INTERNAL GOVERNANCE ONLY
            </span>
          </div>
        </div>

        {/* Bottom Row: Mandatory Boosted 5.3 Corporate Footer Links & Copyright */}
        <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-4 text-xs text-[#888888]">
          <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
            <span>&copy; Sentinel 2026</span>
            <button
              type="button"
              onClick={() => onNavigate && onNavigate('compliance-audit')}
              className="hover:text-[#38bdf8] transition-colors cursor-pointer"
            >
              Accessibility: WCAG 2.1 AA Compliant
            </button>
            <button
              type="button"
              onClick={() => onNavigate && onNavigate('decision-gate')}
              className="hover:text-[#38bdf8] transition-colors cursor-pointer"
            >
              Sentinel Security Baseline v4.2
            </button>
            <button
              type="button"
              onClick={() => onNavigate && onNavigate('report-center')}
              className="hover:text-[#38bdf8] transition-colors cursor-pointer"
            >
              Cryptographic Attestation
            </button>
            <button
              type="button"
              onClick={() => onNavigate && onNavigate('scan-history')}
              className="hover:text-[#38bdf8] transition-colors cursor-pointer"
            >
              Audit Records
            </button>
          </div>

          <div className="flex items-center gap-2 font-mono text-[11px] text-[#777777]">
            <span>Boosted 5.3 Design System</span>
            <span>&bull;</span>
            <span className="text-emerald-400 font-semibold">Mesh Engine Active</span>
          </div>
        </div>
      </div>
    </footer>
  );
};

