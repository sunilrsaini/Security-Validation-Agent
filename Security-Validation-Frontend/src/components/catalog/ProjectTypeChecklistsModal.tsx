import React, { useState } from 'react';
import { ProjectType, SecurityChecklist, UserRole } from '../../types';

interface ProjectTypeChecklistsModalProps {
  isOpen: boolean;
  onClose: () => void;
  projectType: ProjectType | null;
  checklists: SecurityChecklist[];
  onToggleChecklistBinding: (checklistId: string, projectTypeId: string) => void;
  onBatchUpdateBindings: (projectTypeId: string, newChecklistIds: string[]) => void;
  userRole: UserRole;
}

export const ProjectTypeChecklistsModal: React.FC<ProjectTypeChecklistsModalProps> = ({
  isOpen,
  onClose,
  projectType,
  checklists,
  onToggleChecklistBinding,
  onBatchUpdateBindings,
  userRole,
}) => {
  const [search, setSearch] = useState('');
  const [filterMode, setFilterMode] = useState<'ALL' | 'BOUND_ONLY' | 'UNBOUND_ONLY'>('ALL');

  if (!isOpen || !projectType) return null;

  const canManage = userRole === 'system-admin' || userRole === 'security-admin';

  // Checklists currently bound to this project type (supporting aliases)
  const isBound = (checklist: SecurityChecklist) =>
    checklist.applicableProjectTypeIds.includes(projectType.id) ||
    checklist.applicableProjectTypeIds.includes(projectType.code) ||
    Boolean(projectType.aliases && projectType.aliases.some((a) => checklist.applicableProjectTypeIds.includes(a)));

  const boundCount = checklists.filter(isBound).length;

  const filtered = checklists.filter((c) => {
    const matchesSearch =
      search === '' ||
      c.title.toLowerCase().includes(search.toLowerCase()) ||
      c.code.toLowerCase().includes(search.toLowerCase()) ||
      c.riskAddressed.toLowerCase().includes(search.toLowerCase());

    const bound = isBound(c);
    if (filterMode === 'BOUND_ONLY') return matchesSearch && bound;
    if (filterMode === 'UNBOUND_ONLY') return matchesSearch && !bound;
    return matchesSearch;
  });

  const handleSelectAll = () => {
    if (!canManage) return;
    const allIds = checklists.map((c) => c.id);
    onBatchUpdateBindings(projectType.id, allIds);
  };

  const handleSelectDefaultOnly = () => {
    if (!canManage) return;
    const defaultIds = checklists.filter((c) => c.defaultSelected).map((c) => c.id);
    onBatchUpdateBindings(projectType.id, defaultIds);
  };

  const handleClearAll = () => {
    if (!canManage) return;
    onBatchUpdateBindings(projectType.id, []);
  };

  return (
    <div className="fixed inset-0 z-60 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm animate-in fade-in">
      <div className="w-full max-w-3xl bg-surface-container-low border border-surface-container-high rounded-2xl shadow-2xl flex flex-col max-h-[90vh] overflow-hidden">
        {/* Header */}
        <div className="p-6 bg-surface-container border-b border-surface-container-high/60 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-primary/10 border border-primary/30 flex items-center justify-center text-primary">
              <span className="material-symbols-outlined text-[24px]">hub</span>
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h2 className="text-lg font-headline font-bold text-on-surface">
                  Architecture Baseline Matrix
                </h2>
                <span className="px-2 py-0.5 rounded bg-primary/10 text-primary font-mono text-[10px] font-bold border border-primary/30">
                  {projectType.code}
                </span>
              </div>
              <p className="text-xs text-outline mt-0.5">
                Manage mandatory checklists bound to <strong className="text-on-surface">{projectType.name}</strong> ({projectType.riskTier.split(' - ')[0]})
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

        {/* Toolbar */}
        <div className="p-4 bg-surface-container-low border-b border-surface-container-high/40 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
          <div className="flex items-center gap-2">
            <div className="relative w-48 sm:w-64">
              <span className="material-symbols-outlined absolute left-2.5 top-2 text-outline text-[16px]">
                search
              </span>
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search standards..."
                className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-surface-container border border-surface-container-high text-xs text-on-surface focus:outline-none focus:border-primary"
              />
            </div>

            <div className="flex items-center bg-surface-container p-0.5 rounded-lg border border-surface-container-high">
              <button
                onClick={() => setFilterMode('ALL')}
                className={`px-2 py-1 rounded text-[11px] font-medium transition-colors ${
                  filterMode === 'ALL'
                    ? 'bg-primary text-on-primary font-bold'
                    : 'text-outline hover:text-on-surface'
                }`}
              >
                All ({checklists.length})
              </button>
              <button
                onClick={() => setFilterMode('BOUND_ONLY')}
                className={`px-2 py-1 rounded text-[11px] font-medium transition-colors ${
                  filterMode === 'BOUND_ONLY'
                    ? 'bg-secondary text-on-secondary font-bold'
                    : 'text-outline hover:text-on-surface'
                }`}
              >
                Bound ({boundCount})
              </button>
              <button
                onClick={() => setFilterMode('UNBOUND_ONLY')}
                className={`px-2 py-1 rounded text-[11px] font-medium transition-colors ${
                  filterMode === 'UNBOUND_ONLY'
                    ? 'bg-surface-container-highest text-on-surface font-bold'
                    : 'text-outline hover:text-on-surface'
                }`}
              >
                Unbound ({checklists.length - boundCount})
              </button>
            </div>
          </div>

          {/* Bulk Action Buttons (Admins) */}
          {canManage && (
            <div className="flex items-center gap-1.5 self-end sm:self-auto">
              <button
                type="button"
                onClick={handleSelectDefaultOnly}
                className="px-2.5 py-1 rounded-lg bg-surface-container-high hover:bg-surface-bright text-xs text-secondary font-semibold border border-secondary/30 transition-colors"
                title="Bind all checklists where default_sel is enabled"
              >
                Bind Defaults
              </button>
              <button
                type="button"
                onClick={handleSelectAll}
                className="px-2.5 py-1 rounded-lg bg-surface-container-high hover:bg-surface-bright text-xs text-primary font-semibold border border-primary/30 transition-colors"
              >
                Bind All
              </button>
              <button
                type="button"
                onClick={handleClearAll}
                className="px-2.5 py-1 rounded-lg bg-surface-container-high hover:bg-error-container/20 text-xs text-outline hover:text-error transition-colors"
              >
                Clear
              </button>
            </div>
          )}
        </div>

        {/* Checklists List */}
        <div className="flex-1 overflow-y-auto p-4 space-y-2">
          {filtered.map((item) => {
            const bound = isBound(item);
            return (
              <div
                key={item.id}
                onClick={() => canManage && onToggleChecklistBinding(item.id, projectType.id)}
                className={`p-3 rounded-xl border transition-all flex items-center justify-between gap-3 ${
                  canManage ? 'cursor-pointer' : 'cursor-default'
                } ${
                  bound
                    ? 'bg-secondary/5 border-secondary/40 shadow-sm'
                    : 'bg-surface-container border-surface-container-high hover:border-surface-container-highest opacity-75'
                }`}
              >
                <div className="flex items-center gap-3 min-w-0">
                  <div
                    className={`w-6 h-6 rounded-md flex items-center justify-center text-xs shrink-0 transition-colors ${
                      bound
                        ? 'bg-secondary text-on-secondary font-bold shadow-sm'
                        : 'bg-surface-container-low border border-outline/30 text-outline'
                    }`}
                  >
                    <span className="material-symbols-outlined text-[16px]">
                      {bound ? 'check' : ''}
                    </span>
                  </div>

                  <div className="space-y-0.5 truncate">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs font-bold text-primary">
                        {item.code}
                      </span>
                      <span className="font-semibold text-xs text-on-surface truncate">
                        {item.title}
                      </span>
                      <span
                        className={`px-1.5 py-0.2 rounded text-[9px] font-bold border ${
                          item.severity === 'CRITICAL'
                            ? 'bg-error-container/30 text-error border-error/40'
                            : 'bg-tertiary-container/30 text-tertiary border-tertiary/40'
                        }`}
                      >
                        {item.severity}
                      </span>
                      {item.defaultSelected && (
                        <span className="px-1.5 py-0.2 rounded bg-secondary/15 text-secondary text-[9px] font-mono">
                          DEFAULT_SEL
                        </span>
                      )}
                    </div>
                    <div className="text-[11px] text-outline flex items-center gap-2 truncate">
                      <span className="text-secondary font-medium">
                        {item.complianceFramework} ({item.standardRef})
                      </span>
                      <span>•</span>
                      <span className="text-outline truncate">
                        Risk: {item.riskAddressed}
                      </span>
                    </div>
                  </div>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <span
                    className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                      bound
                        ? 'bg-secondary/20 text-secondary'
                        : 'bg-surface-container-highest text-outline'
                    }`}
                  >
                    {bound ? 'BOUND' : 'EXCLUDED'}
                  </span>
                </div>
              </div>
            );
          })}

          {filtered.length === 0 && (
            <div className="p-8 text-center text-outline text-xs">
              No checklists match the filter.
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="p-4 bg-surface-container border-t border-surface-container-high/60 flex items-center justify-between text-xs">
          <span className="text-outline">
            Currently <strong className="text-secondary">{boundCount}</strong> checklists enforced for {projectType.name}
          </span>
          <button
            type="button"
            onClick={onClose}
            className="px-5 py-2 rounded-xl bg-primary text-on-primary hover:bg-primary-fixed text-xs font-bold transition-all shadow-md"
          >
            Done
          </button>
        </div>
      </div>
    </div>
  );
};
