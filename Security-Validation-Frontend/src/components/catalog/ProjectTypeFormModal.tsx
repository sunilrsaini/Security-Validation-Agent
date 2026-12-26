import React, { useState, useEffect } from 'react';
import { ProjectType, SecurityModule } from '../../types';

interface ProjectTypeFormModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSave: (projectType: ProjectType) => void;
  initialData?: ProjectType | null;
  modules: SecurityModule[];
}

export const ProjectTypeFormModal: React.FC<ProjectTypeFormModalProps> = ({
  isOpen,
  onClose,
  onSave,
  initialData,
  modules,
}) => {
  const isEditing = Boolean(initialData);

  const [code, setCode] = useState('');
  const [name, setName] = useState('');
  const [riskTier, setRiskTier] =
    useState<ProjectType['riskTier']>('Tier 2 - Business Impact');
  const [requiredModuleIds, setRequiredModuleIds] = useState<string[]>([]);
  const [techStackInput, setTechStackInput] = useState('');
  const [description, setDescription] = useState('');

  useEffect(() => {
    if (initialData) {
      setCode(initialData.code);
      setName(initialData.name);
      setRiskTier(initialData.riskTier);
      setRequiredModuleIds(initialData.requiredModuleIds || []);
      setTechStackInput(initialData.techStackTags.join(', '));
      setDescription(initialData.description);
    } else {
      const nextNum = Math.floor(Math.random() * 80 + 10);
      setCode(`PRJTYP-ARCH-${nextNum}`);
      setName('');
      setRiskTier('Tier 1 - Mission Critical');
      setRequiredModuleIds(modules.slice(0, 3).map((m) => m.id));
      setTechStackInput('kubernetes, docker, golang, grpc');
      setDescription('');
    }
  }, [initialData, isOpen, modules]);

  if (!isOpen) return null;

  const toggleModule = (id: string) => {
    setRequiredModuleIds((prev) =>
      prev.includes(id) ? prev.filter((m) => m !== id) : [...prev, id]
    );
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim() || !code.trim()) return;

    const tags = techStackInput
      .split(',')
      .map((t) => t.trim().toLowerCase().replace(/^#/, ''))
      .filter(Boolean);

    const projectTypeToSave: ProjectType = {
      id: initialData?.id || code.toLowerCase().replace(/[^a-z0-9]/g, '-'),
      code: code.trim(),
      name: name.trim(),
      riskTier,
      requiredModuleIds,
      techStackTags: tags.length > 0 ? tags : ['cloud-native'],
      description: description.trim() || 'Architecture archetype.',
      baselineChecklistCount: initialData?.baselineChecklistCount || 12,
      activeProjectsCount: initialData?.activeProjectsCount || 3,
    };

    onSave(projectTypeToSave);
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
                {isEditing ? 'edit_square' : 'category'}
              </span>
            </div>
            <div>
              <h2 className="text-lg font-headline font-bold text-on-surface">
                {isEditing ? 'Update Project Type Archetype' : 'Define New Project Type'}
              </h2>
              <p className="text-xs text-outline">
                {isEditing
                  ? `Configuring baseline specifications for ${initialData?.code}`
                  : 'Define risk categorization, required scanning modules, and tech stack'}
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
                Type Code *
              </label>
              <input
                type="text"
                required
                value={code}
                onChange={(e) => setCode(e.target.value.toUpperCase())}
                placeholder="PRJTYP-API"
                className="w-full px-3 py-2 rounded-xl bg-surface-container border border-surface-container-high text-on-surface font-mono text-xs focus:outline-none focus:border-primary"
              />
            </div>

            <div className="sm:col-span-2">
              <label className="block text-xs font-semibold text-outline uppercase tracking-wider mb-1">
                Project Type Name *
              </label>
              <input
                type="text"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. Cloud-Native Microservices"
                className="w-full px-3 py-2 rounded-xl bg-surface-container border border-surface-container-high text-on-surface text-xs focus:outline-none focus:border-primary"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-semibold text-outline uppercase tracking-wider mb-1">
              Risk Tier Classification *
            </label>
            <select
              value={riskTier}
              onChange={(e) =>
                setRiskTier(e.target.value as ProjectType['riskTier'])
              }
              className="w-full px-3 py-2 rounded-xl bg-surface-container border border-surface-container-high text-on-surface text-xs focus:outline-none focus:border-primary"
            >
              <option value="Tier 1 - Mission Critical">
                Tier 1 - Mission Critical (Max Security Baseline, Daily Scans)
              </option>
              <option value="Tier 2 - Business Impact">
                Tier 2 - Business Impact (Production Supporting, PR Gate)
              </option>
              <option value="Tier 3 - Standard Support">
                Tier 3 - Standard Support (Internal Backoffice, Weekly Scan)
              </option>
            </select>
          </div>

          {/* Required Modules Selection */}
          <div>
            <label className="block text-xs font-semibold text-outline uppercase tracking-wider mb-2">
              Mandatory Security Modules ({requiredModuleIds.length} armed)
            </label>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 p-3 rounded-xl bg-surface-container border border-surface-container-high max-h-40 overflow-y-auto">
              {modules.map((m) => {
                const isSelected = requiredModuleIds.includes(m.id);
                return (
                  <button
                    key={m.id}
                    type="button"
                    onClick={() => toggleModule(m.id)}
                    className={`flex items-center gap-2 p-2 rounded-lg text-left text-xs transition-colors border ${
                      isSelected
                        ? 'bg-secondary/10 border-secondary/40 text-on-surface'
                        : 'bg-surface-container-low border-transparent text-outline hover:text-on-surface'
                    }`}
                  >
                    <span className="material-symbols-outlined text-[16px] text-secondary">
                      {isSelected ? 'check_box' : 'check_box_outline_blank'}
                    </span>
                    <div className="truncate min-w-0">
                      <span className="font-semibold block truncate">{m.name}</span>
                      <span className="text-[10px] text-outline font-mono block">
                        {m.code}
                      </span>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Tech Stack Tags */}
          <div>
            <label className="block text-xs font-semibold text-outline uppercase tracking-wider mb-1">
              Tech Stack Tags (Comma Separated)
            </label>
            <input
              type="text"
              value={techStackInput}
              onChange={(e) => setTechStackInput(e.target.value)}
              placeholder="e.g. kubernetes, golang, grpc, docker, aws"
              className="w-full px-3 py-2 rounded-xl bg-surface-container border border-surface-container-high text-on-surface text-xs focus:outline-none focus:border-primary"
            />
          </div>

          {/* Description */}
          <div>
            <label className="block text-xs font-semibold text-outline uppercase tracking-wider mb-1">
              Architecture Description
            </label>
            <textarea
              rows={2}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Describe environment requirements, network perimeters, and regulatory scope..."
              className="w-full px-3 py-2 rounded-xl bg-surface-container border border-surface-container-high text-on-surface text-xs focus:outline-none focus:border-primary resize-none"
            />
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
              <span>{isEditing ? 'Update Type' : 'Save Project Type'}</span>
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
