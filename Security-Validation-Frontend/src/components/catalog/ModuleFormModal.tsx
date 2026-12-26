import React, { useState, useEffect } from 'react';
import { SecurityModule } from '../../types';

interface ModuleFormModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSave: (module: SecurityModule) => void;
  initialData?: SecurityModule | null;
}

export const ModuleFormModal: React.FC<ModuleFormModalProps> = ({
  isOpen,
  onClose,
  onSave,
  initialData,
}) => {
  const isEditing = Boolean(initialData);

  const [code, setCode] = useState('');
  const [name, setName] = useState('');
  const [category, setCategory] = useState<SecurityModule['category']>('CODE_ANALYSIS');
  const [scannerEngine, setScannerEngine] = useState('');
  const [defaultSla, setDefaultSla] = useState('');
  const [description, setDescription] = useState('');
  const [isActive, setIsActive] = useState(true);

  useEffect(() => {
    if (initialData) {
      setCode(initialData.code);
      setName(initialData.name);
      setCategory(initialData.category);
      setScannerEngine(initialData.scannerEngine);
      setDefaultSla(initialData.defaultSla);
      setDescription(initialData.description);
      setIsActive(initialData.isActive);
    } else {
      const nextNum = Math.floor(Math.random() * 80 + 10);
      setCode(`MOD-SEC-${nextNum}`);
      setName('');
      setCategory('CODE_ANALYSIS');
      setScannerEngine('SonarQube Enterprise v10.4');
      setDefaultSla('24h Critical / 7d High / 30d Med');
      setDescription('');
      setIsActive(true);
    }
  }, [initialData, isOpen]);

  if (!isOpen) return null;

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim() || !code.trim() || !scannerEngine.trim()) return;

    const moduleToSave: SecurityModule = {
      id: initialData?.id || code.toLowerCase().replace(/[^a-z0-9]/g, '-'),
      code: code.trim(),
      name: name.trim(),
      category,
      scannerEngine: scannerEngine.trim(),
      defaultSla: defaultSla.trim() || '24h Critical / 7d High',
      description: description.trim() || 'Security engine module.',
      isActive,
      linkedProjectTypesCount: initialData?.linkedProjectTypesCount || 2,
      activeChecklistsCount: initialData?.activeChecklistsCount || 4,
    };

    onSave(moduleToSave);
    onClose();
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-sm animate-in fade-in">
      <div className="w-full max-w-xl bg-surface-container-low border border-surface-container-high rounded-2xl shadow-2xl flex flex-col max-h-[90vh] overflow-hidden">
        {/* Header */}
        <div className="p-6 bg-surface-container border-b border-surface-container-high/60 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-primary/10 border border-primary/30 flex items-center justify-center text-primary">
              <span className="material-symbols-outlined text-[24px]">
                {isEditing ? 'tune' : 'extension'}
              </span>
            </div>
            <div>
              <h2 className="text-lg font-headline font-bold text-on-surface">
                {isEditing ? 'Configure Security Module' : 'Register New Security Module'}
              </h2>
              <p className="text-xs text-outline">
                {isEditing
                  ? `Updating settings for ${initialData?.code}`
                  : 'Define a scanner engine, default SLA, and pipeline execution policy'}
              </p>
            </div>
          </div>

          <button
            onClick={onClose}
            className="p-1.5 rounded-lg text-outline hover:text-on-surface hover:bg-surface-container-high transition-colors"
          >
            <span className="material-symbols-outlined text-[20px]">close</span>
          </button>
        </div>

        {/* Form Body */}
        <form onSubmit={handleSubmit} className="p-6 space-y-4 overflow-y-auto">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label className="block text-xs font-semibold text-outline uppercase tracking-wider mb-1">
                Module Code *
              </label>
              <input
                type="text"
                required
                value={code}
                onChange={(e) => setCode(e.target.value.toUpperCase())}
                placeholder="MOD-SAST"
                className="w-full px-3 py-2 rounded-xl bg-surface-container border border-surface-container-high text-on-surface font-mono text-xs focus:outline-none focus:border-primary"
              />
            </div>

            <div className="sm:col-span-2">
              <label className="block text-xs font-semibold text-outline uppercase tracking-wider mb-1">
                Module Name *
              </label>
              <input
                type="text"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. Static Application Security Testing (SAST)"
                className="w-full px-3 py-2 rounded-xl bg-surface-container border border-surface-container-high text-on-surface text-xs focus:outline-none focus:border-primary"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-semibold text-outline uppercase tracking-wider mb-1">
                Scanner Category *
              </label>
              <select
                value={category}
                onChange={(e) =>
                  setCategory(e.target.value as SecurityModule['category'])
                }
                className="w-full px-3 py-2 rounded-xl bg-surface-container border border-surface-container-high text-on-surface text-xs focus:outline-none focus:border-primary"
              >
                <option value="CODE_ANALYSIS">Code Analysis (SAST)</option>
                <option value="DYNAMIC_TESTING">Dynamic Testing (DAST)</option>
                <option value="SUPPLY_CHAIN">Supply Chain & SBOM (SCA)</option>
                <option value="CREDENTIALS">Secrets & Credentials</option>
                <option value="INFRASTRUCTURE">Infrastructure as Code (IaC)</option>
                <option value="API_SECURITY">API Security & Fuzzing</option>
              </select>
            </div>

            <div>
              <label className="block text-xs font-semibold text-outline uppercase tracking-wider mb-1">
                Scanner Engine & Version *
              </label>
              <input
                type="text"
                required
                value={scannerEngine}
                onChange={(e) => setScannerEngine(e.target.value)}
                placeholder="e.g. SonarQube v10.4 + Semgrep Pro"
                className="w-full px-3 py-2 rounded-xl bg-surface-container border border-surface-container-high text-on-surface text-xs focus:outline-none focus:border-primary"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-semibold text-outline uppercase tracking-wider mb-1">
              Default Remediation SLA Window
            </label>
            <input
              type="text"
              value={defaultSla}
              onChange={(e) => setDefaultSla(e.target.value)}
              placeholder="e.g. 24h Critical / 7d High / 30d Med"
              className="w-full px-3 py-2 rounded-xl bg-surface-container border border-surface-container-high text-on-surface text-xs focus:outline-none focus:border-primary"
            />
          </div>

          <div>
            <label className="block text-xs font-semibold text-outline uppercase tracking-wider mb-1">
              Description & Scanning Scope
            </label>
            <textarea
              rows={3}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Describe the detection capabilities and pipeline hooks for this module..."
              className="w-full px-3 py-2 rounded-xl bg-surface-container border border-surface-container-high text-on-surface text-xs focus:outline-none focus:border-primary resize-none"
            />
          </div>

          {/* Active Status Toggle */}
          <div className="p-3 rounded-xl bg-surface-container border border-surface-container-high flex items-center justify-between">
            <div className="space-y-0.5">
              <span className="text-xs font-semibold text-on-surface block">
                Active in Validation Fleet
              </span>
              <span className="text-[11px] text-outline block">
                When active, project scans can arm this module
              </span>
            </div>
            <button
              type="button"
              onClick={() => setIsActive(!isActive)}
              className={`w-12 h-6 flex items-center rounded-full p-1 transition-colors ${
                isActive ? 'bg-secondary justify-end' : 'bg-surface-container-highest justify-start'
              }`}
            >
              <div className="w-4 h-4 rounded-full bg-surface-container-lowest shadow-md" />
            </button>
          </div>

          {/* Form Actions */}
          <div className="pt-3 border-t border-surface-container-high/60 flex items-center justify-end gap-3">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 rounded-xl bg-surface-container-high hover:bg-surface-bright text-xs font-semibold text-on-surface transition-colors"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-5 py-2 rounded-xl bg-primary text-on-primary hover:bg-primary-fixed text-xs font-bold transition-all shadow-md flex items-center gap-1.5"
            >
              <span className="material-symbols-outlined text-[16px]">save</span>
              <span>{isEditing ? 'Update Module' : 'Register Module'}</span>
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
