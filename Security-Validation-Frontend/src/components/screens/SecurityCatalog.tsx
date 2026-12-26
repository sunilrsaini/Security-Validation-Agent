import React, { useState, useEffect, useMemo } from 'react';
import {
  ScreenId,
  UserRole,
  SecurityModule,
  ProjectType,
  SecurityChecklist,
  MonitoredProject,
} from '../../types';
import { ChecklistDetailsDrawer } from '../ChecklistDetailsDrawer';
import { ChecklistFormModal } from '../catalog/ChecklistFormModal';
import { ModuleFormModal } from '../catalog/ModuleFormModal';
import { ProjectTypeFormModal } from '../catalog/ProjectTypeFormModal';
import { DeleteConfirmModal } from '../catalog/DeleteConfirmModal';
import { ImportExportModal } from '../catalog/ImportExportModal';
import { ProjectTypeChecklistsModal } from '../catalog/ProjectTypeChecklistsModal';

interface SecurityCatalogProps {
  onNavigate: (screen: ScreenId) => void;
  userRole: UserRole;
  onRoleChange?: (role: UserRole) => void;
  modules: SecurityModule[];
  setModules: React.Dispatch<React.SetStateAction<SecurityModule[]>>;
  projectTypes: ProjectType[];
  setProjectTypes: React.Dispatch<React.SetStateAction<ProjectType[]>>;
  checklists: SecurityChecklist[];
  setChecklists: React.Dispatch<React.SetStateAction<SecurityChecklist[]>>;
  projects?: MonitoredProject[];
}

export const SecurityCatalog: React.FC<SecurityCatalogProps> = ({
  onNavigate,
  userRole,
  onRoleChange,
  modules,
  setModules,
  projectTypes,
  setProjectTypes,
  checklists,
  setChecklists,
  projects = [],
}) => {
  // Tabs: checklists | modules | project-types
  const [activeTab, setActiveTab] = useState<'checklists' | 'modules' | 'project-types'>('checklists');

  // Search & Filter state
  const [searchQuery, setSearchQuery] = useState('');
  const [moduleFilter, setModuleFilter] = useState('ALL');
  const [projectTypeFilter, setProjectTypeFilter] = useState('ALL');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [frameworkFilter, setFrameworkFilter] = useState('ALL');
  const [defaultSelectedFilter, setDefaultSelectedFilter] = useState<'ALL' | 'DEFAULT' | 'CUSTOM'>('ALL');
  const [agentFilter, setAgentFilter] = useState('ALL');
  const [projectFilter, setProjectFilter] = useState('ALL');

  // Domain Filter & Pagination state for Project Types
  const [projectTypeDomainFilter, setProjectTypeDomainFilter] = useState<string>('ALL');
  const [projectTypePage, setProjectTypePage] = useState<number>(1);
  const projectTypePageSize = 12;

  // Pagination state for Checklists
  const [currentPage, setCurrentPage] = useState(1);
  const [pageSize, setPageSize] = useState<number>(10);


  // Drawer inspection state
  const [selectedChecklist, setSelectedChecklist] = useState<SecurityChecklist | null>(null);
  const [isDrawerOpen, setIsDrawerOpen] = useState(false);

  // Add / Edit Modal states
  const [isChecklistModalOpen, setIsChecklistModalOpen] = useState(false);
  const [editingChecklist, setEditingChecklist] = useState<SecurityChecklist | null>(null);

  const [isModuleModalOpen, setIsModuleModalOpen] = useState(false);
  const [editingModule, setEditingModule] = useState<SecurityModule | null>(null);

  const [isProjectTypeModalOpen, setIsProjectTypeModalOpen] = useState(false);
  const [editingProjectType, setEditingProjectType] = useState<ProjectType | null>(null);

  // New Enhancement Modals
  const [isImportExportOpen, setIsImportExportOpen] = useState(false);
  const [matrixModalProjectType, setMatrixModalProjectType] = useState<ProjectType | null>(null);

  // Delete modal state
  const [deleteModalState, setDeleteModalState] = useState<{
    isOpen: boolean;
    itemTitle: string;
    itemCode: string;
    itemType: 'Checklist' | 'Security Module' | 'Project Type';
    onConfirm: () => void;
  }>({
    isOpen: false,
    itemTitle: '',
    itemCode: '',
    itemType: 'Checklist',
    onConfirm: () => {},
  });

  // Toast notification
  const [toastMsg, setToastMsg] = useState<string | null>(null);

  const showToast = (msg: string) => {
    setToastMsg(msg);
    setTimeout(() => setToastMsg(null), 3500);
  };

  // RBAC Permission Check
  const canManage = userRole === 'system-admin' || userRole === 'security-admin';

  // --- CRUD HANDLERS FOR CHECKLISTS ---
  const handleOpenAddChecklist = () => {
    if (!canManage) {
      showToast('Permission Denied: System Admin or Security Admin role required.');
      return;
    }
    setEditingChecklist(null);
    setIsChecklistModalOpen(true);
  };

  const handleEditChecklist = (item: SecurityChecklist) => {
    if (!canManage) {
      showToast('Permission Denied: System Admin or Security Admin role required.');
      return;
    }
    setEditingChecklist(item);
    setIsChecklistModalOpen(true);
  };

  const handleCloneChecklist = (item: SecurityChecklist) => {
    if (!canManage) {
      showToast('Permission Denied: System Admin or Security Admin role required.');
      return;
    }
    const clonedCode = `${item.code}-V2`;
    const cloned: SecurityChecklist = {
      ...item,
      id: `${item.id}-v2-${Date.now()}`,
      code: clonedCode,
      title: `${item.title} (Variant)`,
      version: 'v1.1.0',
      createdAt: new Date().toISOString().split('T')[0],
      updatedAt: new Date().toISOString().split('T')[0],
    };
    setEditingChecklist(cloned);
    setIsChecklistModalOpen(true);
    showToast(`Cloned standard "${item.code}" as "${clonedCode}".`);
  };

  const handleSaveChecklist = (saved: SecurityChecklist) => {
    setChecklists((prev) => {
      const exists = prev.some((c) => c.id === saved.id);
      if (exists) {
        showToast(`Checklist "${saved.code}" updated successfully.`);
        return prev.map((c) => (c.id === saved.id ? saved : c));
      } else {
        showToast(`Checklist "${saved.code}" created and registered.`);
        return [saved, ...prev];
      }
    });

    if (selectedChecklist?.id === saved.id) {
      setSelectedChecklist(saved);
    }
  };

  const handleDeleteChecklist = (item: SecurityChecklist) => {
    if (!canManage) {
      showToast('Permission Denied: System Admin or Security Admin role required.');
      return;
    }
    setDeleteModalState({
      isOpen: true,
      itemTitle: item.title,
      itemCode: item.code,
      itemType: 'Checklist',
      onConfirm: () => {
        setChecklists((prev) => prev.filter((c) => c.id !== item.id));
        if (selectedChecklist?.id === item.id) {
          setIsDrawerOpen(false);
          setSelectedChecklist(null);
        }
        showToast(`Checklist "${item.code}" deleted from catalog.`);
      },
    });
  };

  const handleToggleDefaultSelected = (e: React.MouseEvent, item: SecurityChecklist) => {
    e.stopPropagation();
    if (!canManage) {
      showToast('Permission Denied: System Admin or Security Admin role required to toggle default selection.');
      return;
    }
    const updated: SecurityChecklist = { ...item, defaultSelected: !item.defaultSelected };
    setChecklists((prev) => prev.map((c) => (c.id === item.id ? updated : c)));
    if (selectedChecklist?.id === item.id) {
      setSelectedChecklist(updated);
    }
    showToast(`Checklist "${item.code}" default_sel is now ${updated.defaultSelected ? 'ENABLED' : 'DISABLED'}.`);
  };

  // --- BULK IMPORT HANDLER ---
  const handleImportChecklists = (importedList: SecurityChecklist[]) => {
    setChecklists((prev) => {
      const existingIds = new Set(prev.map((c) => c.id));
      const newItems = importedList.filter((item) => !existingIds.has(item.id));
      const updatedExisting = prev.map((item) => {
        const replacement = importedList.find((imp) => imp.id === item.id);
        return replacement || item;
      });
      return [...newItems, ...updatedExisting];
    });
    showToast(`Successfully imported and synchronized ${importedList.length} checklists!`);
  };

  // --- PROJECT TYPE BINDING HANDLERS ---
  const handleToggleChecklistBinding = (checklistId: string, projectTypeId: string) => {
    setChecklists((prev) =>
      prev.map((c) => {
        if (c.id !== checklistId) return c;
        const isBound = c.applicableProjectTypeIds.includes(projectTypeId);
        const updated = isBound
          ? c.applicableProjectTypeIds.filter((id) => id !== projectTypeId)
          : [...c.applicableProjectTypeIds, projectTypeId];
        return { ...c, applicableProjectTypeIds: updated };
      })
    );
  };

  const handleBatchUpdateBindings = (projectTypeId: string, newChecklistIds: string[]) => {
    const idSet = new Set(newChecklistIds);
    setChecklists((prev) =>
      prev.map((c) => {
        const shouldBeBound = idSet.has(c.id);
        const isCurrentlyBound = c.applicableProjectTypeIds.includes(projectTypeId);
        if (shouldBeBound === isCurrentlyBound) return c;
        const updated = shouldBeBound
          ? [...c.applicableProjectTypeIds, projectTypeId]
          : c.applicableProjectTypeIds.filter((id) => id !== projectTypeId);
        return { ...c, applicableProjectTypeIds: updated };
      })
    );
    showToast(`Updated architecture checklist bindings for project type.`);
  };

  // --- CRUD HANDLERS FOR MODULES ---
  const handleOpenAddModule = () => {
    if (!canManage) {
      showToast('Permission Denied: System Admin or Security Admin role required.');
      return;
    }
    setEditingModule(null);
    setIsModuleModalOpen(true);
  };

  const handleEditModule = (item: SecurityModule) => {
    if (!canManage) {
      showToast('Permission Denied: System Admin or Security Admin role required.');
      return;
    }
    setEditingModule(item);
    setIsModuleModalOpen(true);
  };

  const handleSaveModule = (saved: SecurityModule) => {
    setModules((prev) => {
      const exists = prev.some((m) => m.id === saved.id);
      if (exists) {
        showToast(`Module "${saved.code}" updated successfully.`);
        return prev.map((m) => (m.id === saved.id ? saved : m));
      } else {
        showToast(`Module "${saved.code}" registered into fleet.`);
        return [saved, ...prev];
      }
    });
  };

  const handleDeleteModule = (item: SecurityModule) => {
    if (!canManage) {
      showToast('Permission Denied: System Admin or Security Admin role required.');
      return;
    }
    setDeleteModalState({
      isOpen: true,
      itemTitle: item.name,
      itemCode: item.code,
      itemType: 'Security Module',
      onConfirm: () => {
        setModules((prev) => prev.filter((m) => m.id !== item.id));
        showToast(`Security Module "${item.code}" deleted.`);
      },
    });
  };

  // --- CRUD HANDLERS FOR PROJECT TYPES ---
  const handleOpenAddProjectType = () => {
    if (!canManage) {
      showToast('Permission Denied: System Admin or Security Admin role required.');
      return;
    }
    setEditingProjectType(null);
    setIsProjectTypeModalOpen(true);
  };

  const handleEditProjectType = (item: ProjectType) => {
    if (!canManage) {
      showToast('Permission Denied: System Admin or Security Admin role required.');
      return;
    }
    setEditingProjectType(item);
    setIsProjectTypeModalOpen(true);
  };

  const handleSaveProjectType = (saved: ProjectType) => {
    setProjectTypes((prev) => {
      const exists = prev.some((p) => p.id === saved.id);
      if (exists) {
        showToast(`Project Type "${saved.code}" updated successfully.`);
        return prev.map((p) => (p.id === saved.id ? saved : p));
      } else {
        showToast(`Project Type "${saved.code}" defined.`);
        return [saved, ...prev];
      }
    });
  };

  const handleDeleteProjectType = (item: ProjectType) => {
    if (!canManage) {
      showToast('Permission Denied: System Admin or Security Admin role required.');
      return;
    }
    setDeleteModalState({
      isOpen: true,
      itemTitle: item.name,
      itemCode: item.code,
      itemType: 'Project Type',
      onConfirm: () => {
        setProjectTypes((prev) => prev.filter((p) => p.id !== item.id));
        showToast(`Project Type "${item.code}" deleted.`);
      },
    });
  };

  // --- ROW CLICK HANDLER: SHOW WHOLE DETAILS ---
  const handleInspectChecklist = (checklist: SecurityChecklist) => {
    setSelectedChecklist(checklist);
    setIsDrawerOpen(true);
  };

  // --- FILTERED DATA ---
  const filteredChecklists = checklists.filter((c) => {
    const q = searchQuery.toLowerCase();
    const matchQuery =
      searchQuery === '' ||
      c.title.toLowerCase().includes(q) ||
      c.code.toLowerCase().includes(q) ||
      (c.agentName && c.agentName.toLowerCase().includes(q)) ||
      (c.agent_name && c.agent_name.toLowerCase().includes(q)) ||
      (c.projectName && c.projectName.toLowerCase().includes(q)) ||
      (c.project_name && c.project_name.toLowerCase().includes(q)) ||
      c.description.toLowerCase().includes(q) ||
      (c.purpose && c.purpose.toLowerCase().includes(q)) ||
      (c.riskAddressed && c.riskAddressed.toLowerCase().includes(q)) ||
      (c.ownerPolicySource && c.ownerPolicySource.toLowerCase().includes(q)) ||
      (c.requiredEvidence && c.requiredEvidence.toLowerCase().includes(q)) ||
      c.standardRef.toLowerCase().includes(q);

    const currentAgent = c.agentName || c.agent_name || (
      c.moduleId === 'MOD-SAST' ? 'sast_agent' :
      c.moduleId === 'MOD-SCA' ? 'sca_agent' :
      c.moduleId === 'MOD-DAST' ? 'dast_agent' :
      c.moduleId === 'MOD-SECRETS' ? 'secrets_agent' :
      c.moduleId === 'MOD-IAC' ? 'iac_agent' :
      c.moduleId === 'MOD-AI_SECURITY' ? 'ai_security_agent' :
      c.moduleId === 'MOD-CONTAINER' ? 'container_agent' :
      c.moduleId === 'MOD-API_SECURITY' ? 'api_contract_agent' :
      c.moduleId === 'MOD-PRIVACY' ? 'privacy_agent' :
      c.moduleId === 'MOD-VERIFIER' ? 'poc_verifier_agent' :
      c.moduleId === 'MOD-RECON' ? 'recon_critic_agent' :
      c.moduleId === 'MOD-GATE' ? 'delta_gate_agent' : 'sast_agent'
    );
    const matchAgent = agentFilter === 'ALL' || currentAgent === agentFilter;
    const currentProject = c.projectName || c.project_name || 'All Projects';
    const matchProject = projectFilter === 'ALL' || currentProject === projectFilter || currentProject === 'All Projects';
    const matchModule = moduleFilter === 'ALL' || c.moduleId === moduleFilter;
    const matchType =
      projectTypeFilter === 'ALL' ||
      c.applicableProjectTypeIds.includes(projectTypeFilter);
    const matchSeverity = severityFilter === 'ALL' || c.severity === severityFilter;
    const matchFramework =
      frameworkFilter === 'ALL' || c.complianceFramework === frameworkFilter;
    const matchDefault =
      defaultSelectedFilter === 'ALL' ||
      (defaultSelectedFilter === 'DEFAULT' ? c.defaultSelected : !c.defaultSelected);

    return matchQuery && matchAgent && matchProject && matchModule && matchType && matchSeverity && matchFramework && matchDefault;
  });

  // Reset pagination on filter or search changes
  useEffect(() => {
    setCurrentPage(1);
  }, [
    searchQuery,
    moduleFilter,
    projectTypeFilter,
    severityFilter,
    frameworkFilter,
    defaultSelectedFilter,
    agentFilter,
    projectFilter,
    pageSize,
  ]);

  const totalPages = Math.max(1, Math.ceil(filteredChecklists.length / pageSize));
  const safeCurrentPage = Math.min(Math.max(1, currentPage), totalPages);
  const startIndex = (safeCurrentPage - 1) * pageSize;
  const endIndex = Math.min(startIndex + pageSize, filteredChecklists.length);
  const paginatedChecklists = filteredChecklists.slice(startIndex, endIndex);

  // Dynamic agent counts across full checklist inventory
  const agentCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    checklists.forEach((c) => {
      const a = c.agentName || c.agent_name || (
        c.moduleId === 'MOD-SAST' ? 'sast_agent' :
        c.moduleId === 'MOD-SCA' ? 'sca_agent' :
        c.moduleId === 'MOD-DAST' ? 'dast_agent' :
        c.moduleId === 'MOD-SECRETS' ? 'secrets_agent' :
        c.moduleId === 'MOD-IAC' ? 'iac_agent' :
        c.moduleId === 'MOD-AI_SECURITY' ? 'ai_security_agent' :
        c.moduleId === 'MOD-CONTAINER' ? 'container_agent' :
        c.moduleId === 'MOD-API_SECURITY' ? 'api_contract_agent' :
        c.moduleId === 'MOD-PRIVACY' ? 'privacy_agent' :
        c.moduleId === 'MOD-VERIFIER' ? 'poc_verifier_agent' :
        c.moduleId === 'MOD-RECON' ? 'recon_critic_agent' :
        c.moduleId === 'MOD-GATE' ? 'delta_gate_agent' : 'sast_agent'
      );
      counts[a] = (counts[a] || 0) + 1;
    });
    return counts;
  }, [checklists]);

  const filteredModules = modules.filter((m) => {
    return (
      searchQuery === '' ||
      m.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
      m.code.toLowerCase().includes(searchQuery.toLowerCase()) ||
      m.scannerEngine.toLowerCase().includes(searchQuery.toLowerCase()) ||
      m.description.toLowerCase().includes(searchQuery.toLowerCase())
    );
  });

  const filteredProjectTypes = projectTypes.filter((pt) => {
    const matchDomain = projectTypeDomainFilter === 'ALL' || pt.domain === projectTypeDomainFilter;
    const q = searchQuery.toLowerCase();
    const matchQuery =
      searchQuery === '' ||
      pt.name.toLowerCase().includes(q) ||
      pt.code.toLowerCase().includes(q) ||
      (pt.domain && pt.domain.toLowerCase().includes(q)) ||
      (pt.category && pt.category.toLowerCase().includes(q)) ||
      pt.techStackTags.some((t) => t.toLowerCase().includes(q)) ||
      pt.description.toLowerCase().includes(q);
    return matchDomain && matchQuery;
  });

  const projectTypeDomainCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    projectTypes.forEach((pt) => {
      const d = pt.domain || 'Other';
      counts[d] = (counts[d] || 0) + 1;
    });
    return counts;
  }, [projectTypes]);

  useEffect(() => {
    setProjectTypePage(1);
  }, [searchQuery, projectTypeDomainFilter]);

  const totalProjectTypePages = Math.max(1, Math.ceil(filteredProjectTypes.length / projectTypePageSize));
  const safeProjectTypePage = Math.min(Math.max(1, projectTypePage), totalProjectTypePages);
  const paginatedProjectTypes = filteredProjectTypes.slice(
    (safeProjectTypePage - 1) * projectTypePageSize,
    safeProjectTypePage * projectTypePageSize
  );

  // Calculate stats
  const blockingChecklistsCount = checklists.filter((c) => c.enforcement === 'BLOCKING').length;
  const blockingRatio = checklists.length > 0 ? Math.round((blockingChecklistsCount / checklists.length) * 100) : 0;
  const activeModulesCount = modules.filter((m) => m.isActive).length;
  const tier1TypesCount = projectTypes.filter((p) => p.riskTier.includes('Tier 1')).length;
  const armedChecksCount = checklists.filter((c) => c.selected).length;

  return (
    <div className="w-full px-space-md lg:px-space-lg py-space-md space-y-6">
      {/* Toast */}
      {toastMsg && (
        <div className="fixed top-20 right-6 z-50 flex items-center gap-3 px-4 py-3 bg-surface-container-highest text-on-surface rounded-xl shadow-2xl border border-secondary animate-in fade-in slide-in-from-top-3">
          <span className="material-symbols-outlined text-secondary text-[22px]">
            verified
          </span>
          <span className="font-body-sm text-body-sm font-semibold">{toastMsg}</span>
        </div>
      )}

      {/* Page Title & Breadcrumb Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono text-outline mb-1">
            <span
              onClick={() => onNavigate('security-admin')}
              className="hover:text-primary cursor-pointer transition-colors"
            >
              SENTINEL SEC-OPS
            </span>
            <span>/</span>
            <span className="text-secondary font-semibold">GOVERNANCE & STANDARDS</span>
            <span>/</span>
            <span className="text-on-surface">SECURITY CATALOG</span>
          </div>
          <h1 className="text-2xl font-headline font-bold text-on-surface flex items-center gap-2.5">
            <span className="material-symbols-outlined text-primary text-[28px]">
              rule_folder
            </span>
            <span>Modules, Project Types & Checklists</span>
          </h1>
          <p className="text-xs text-outline mt-0.5">
            Centralized single-page control plane for security scanning modules, architecture project types, and compliance checklists.
          </p>
        </div>

        {/* Top Action Buttons (Import/Export, Arm Scan, + New Item) */}
        <div className="flex items-center gap-2 flex-wrap">
          {/* Bulk Import / Export Button */}
          <button
            onClick={() => setIsImportExportOpen(true)}
            className="px-3.5 py-2 rounded-xl bg-surface-container hover:bg-surface-container-high text-xs font-semibold text-on-surface border border-surface-container-high transition-colors flex items-center gap-1.5 cursor-pointer shadow-sm"
            title="Bulk Import or Export Checklists in CSV / JSON"
          >
            <span className="material-symbols-outlined text-[16px] text-primary">swap_vert</span>
            <span>Import / Export</span>
          </button>

          {/* Arm & Launch Scan Button */}
          <button
            onClick={() => {
              showToast(`Armed ${armedChecksCount} active catalog checks. Calibrating scanner engines...`);
              setTimeout(() => onNavigate('scan-launcher'), 600);
            }}
            className="px-3.5 py-2 rounded-xl bg-surface-container hover:bg-surface-container-high text-xs font-semibold text-secondary border border-secondary/40 transition-colors flex items-center gap-1.5 cursor-pointer shadow-sm"
            title="Launch live security scan armed with active catalog checks"
          >
            <span className="material-symbols-outlined text-[16px] text-secondary">rocket_launch</span>
            <span>Arm & Launch ({armedChecksCount})</span>
          </button>

          {activeTab === 'checklists' && (
            <button
              onClick={handleOpenAddChecklist}
              disabled={!canManage}
              className={`px-4 py-2 rounded-xl text-xs font-bold transition-all shadow-md flex items-center gap-1.5 ${
                canManage
                  ? 'bg-primary text-on-primary hover:bg-primary-fixed cursor-pointer'
                  : 'bg-surface-container-high text-outline cursor-not-allowed opacity-60'
              }`}
              title={canManage ? 'Define New Checklist' : 'Requires System Admin or Security Admin'}
            >
              <span className="material-symbols-outlined text-[16px]">
                {canManage ? 'add_task' : 'lock'}
              </span>
              <span>+ New Checklist</span>
            </button>
          )}

          {activeTab === 'modules' && (
            <button
              onClick={handleOpenAddModule}
              disabled={!canManage}
              className={`px-4 py-2 rounded-xl text-xs font-bold transition-all shadow-md flex items-center gap-1.5 ${
                canManage
                  ? 'bg-primary text-on-primary hover:bg-primary-fixed cursor-pointer'
                  : 'bg-surface-container-high text-outline cursor-not-allowed opacity-60'
              }`}
              title={canManage ? 'Register New Security Module' : 'Requires System Admin or Security Admin'}
            >
              <span className="material-symbols-outlined text-[16px]">
                {canManage ? 'extension' : 'lock'}
              </span>
              <span>+ New Module</span>
            </button>
          )}

          {activeTab === 'project-types' && (
            <button
              onClick={handleOpenAddProjectType}
              disabled={!canManage}
              className={`px-4 py-2 rounded-xl text-xs font-bold transition-all shadow-md flex items-center gap-1.5 ${
                canManage
                  ? 'bg-primary text-on-primary hover:bg-primary-fixed cursor-pointer'
                  : 'bg-surface-container-high text-outline cursor-not-allowed opacity-60'
              }`}
              title={canManage ? 'Define New Project Type' : 'Requires System Admin or Security Admin'}
            >
              <span className="material-symbols-outlined text-[16px]">
                {canManage ? 'category' : 'lock'}
              </span>
              <span>+ New Project Type</span>
            </button>
          )}
        </div>
      </div>

      {/* Role-Based Access Control Notice & Switcher Banner */}
      <div
        className={`p-4 rounded-xl border flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs ${
          canManage
            ? 'bg-secondary/10 border-secondary/30 text-on-surface'
            : 'bg-surface-container border-outline/30 text-outline'
        }`}
      >
        <div className="flex items-center gap-3">
          <div
            className={`w-9 h-9 rounded-lg flex items-center justify-center shrink-0 ${
              canManage
                ? 'bg-secondary/20 text-secondary'
                : 'bg-surface-container-highest text-sky-400'
            }`}
          >
            <span className="material-symbols-outlined text-[20px]">
              {canManage ? 'admin_panel_settings' : 'visibility'}
            </span>
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="font-bold text-on-surface">
                {canManage ? 'Catalog Management Access: FULL (Write / Manage)' : 'Catalog Access: VIEW-ONLY (Restricted)'}
              </span>
              <span
                className={`px-2 py-0.2 rounded text-[10px] font-mono uppercase font-bold border ${
                  canManage
                    ? 'bg-secondary/20 text-secondary border-secondary/40'
                    : 'bg-sky-400/20 text-sky-300 border-sky-400/40'
                }`}
              >
                Role: {userRole}
              </span>
            </div>
            <p className="text-[11px] mt-0.5 text-outline">
              {canManage
                ? 'System Admin & Security Admin have full permissions to add, update, import, clone, and delete catalog standards.'
                : 'You have read-only view permissions. To add, update, import, or delete catalog standards, switch to System Admin or Security Admin role.'}
            </p>
          </div>
        </div>

        {/* Quick Role Tester Switcher */}
        {onRoleChange && (
          <div className="flex items-center gap-1.5 shrink-0 self-end sm:self-auto bg-surface-container-lowest/80 p-1 rounded-lg border border-surface-container-high">
            <span className="text-[11px] text-outline px-1.5 font-medium">Test Role:</span>
            <button
              onClick={() => onRoleChange('security-admin')}
              className={`px-2 py-1 rounded text-[11px] font-semibold transition-colors ${
                userRole === 'security-admin'
                  ? 'bg-secondary text-on-secondary shadow-sm'
                  : 'text-outline hover:text-on-surface hover:bg-surface-container'
              }`}
            >
              Sec Admin
            </button>
            <button
              onClick={() => onRoleChange('system-admin')}
              className={`px-2 py-1 rounded text-[11px] font-semibold transition-colors ${
                userRole === 'system-admin'
                  ? 'bg-primary text-on-primary shadow-sm'
                  : 'text-outline hover:text-on-surface hover:bg-surface-container'
              }`}
            >
              Sys Admin
            </button>
            <button
              onClick={() => onRoleChange('security-user')}
              className={`px-2 py-1 rounded text-[11px] font-semibold transition-colors ${
                userRole === 'security-user'
                  ? 'bg-surface-container-highest text-on-surface shadow-sm'
                  : 'text-outline hover:text-on-surface hover:bg-surface-container'
              }`}
            >
              Sec User (Viewer)
            </button>
          </div>
        )}
      </div>

      {/* KPI Stats Bar */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <div
          onClick={() => setActiveTab('checklists')}
          className={`kpi-card p-4 rounded-xl border dark:border-primary transition-all cursor-pointer ${
            activeTab === 'checklists'
              ? 'bg-surface-container-high border-primary/50 shadow-md'
              : 'bg-surface-container border-surface-container-high hover:border-surface-container-highest'
          }`}
        >
          <div className="flex items-center justify-between text-outline text-xs mb-1">
            <span className="font-semibold uppercase tracking-wider">Checklists</span>
            <span className="material-symbols-outlined text-primary text-base">checklist</span>
          </div>
          <div className="text-2xl font-bold font-headline text-on-surface">
            {checklists.length}
          </div>
          <div className="text-[11px] text-secondary mt-1 flex items-center gap-1">
            <span className="material-symbols-outlined text-[13px]">block</span>
            <span>{blockingRatio}% Blocking Enforcement</span>
          </div>
        </div>

        <div
          onClick={() => setActiveTab('modules')}
          className={`kpi-card p-4 rounded-xl border dark:border-primary transition-all cursor-pointer ${
            activeTab === 'modules'
              ? 'bg-surface-container-high border-primary/50 shadow-md'
              : 'bg-surface-container border-surface-container-high hover:border-surface-container-highest'
          }`}
        >
          <div className="flex items-center justify-between text-outline text-xs mb-1">
            <span className="font-semibold uppercase tracking-wider">Security Modules</span>
            <span className="material-symbols-outlined text-secondary text-base">extension</span>
          </div>
          <div className="text-2xl font-bold font-headline text-on-surface">
            {modules.length}
          </div>
          <div className="text-[11px] text-outline mt-1 flex items-center gap-1">
            <span className="w-1.5 h-1.5 rounded-full bg-secondary"></span>
            <span>{activeModulesCount} Active Scanner Engines</span>
          </div>
        </div>

        <div
          onClick={() => setActiveTab('project-types')}
          className={`kpi-card p-4 rounded-xl border dark:border-primary transition-all cursor-pointer ${
            activeTab === 'project-types'
              ? 'bg-surface-container-high border-primary/50 shadow-md'
              : 'bg-surface-container border-surface-container-high hover:border-surface-container-highest'
          }`}
        >
          <div className="flex items-center justify-between text-outline text-xs mb-1">
            <span className="font-semibold uppercase tracking-wider">Project Types</span>
            <span className="material-symbols-outlined text-tertiary text-base">category</span>
          </div>
          <div className="text-2xl font-bold font-headline text-on-surface">
            {projectTypes.length}
          </div>
          <div className="text-[11px] text-outline mt-1">
            <span>{tier1TypesCount} Mission-Critical Archetypes</span>
          </div>
        </div>

        <div className="kpi-card p-4 rounded-xl bg-surface-container border border-surface-container-high dark:border-primary">
          <div className="flex items-center justify-between text-outline text-xs mb-1">
            <span className="font-semibold uppercase tracking-wider">Standards Mapped</span>
            <span className="material-symbols-outlined text-outline text-base">verified</span>
          </div>
          <div className="text-2xl font-bold font-headline text-on-surface">
            6
          </div>
          <div className="text-[11px] text-outline mt-1 truncate">
            OWASP, PCI-DSS, SOC2, NIST, ISO
          </div>
        </div>
      </div>

      {/* Main Single-Page Tab Control Header */}
      <div className="bg-surface-container rounded-2xl border border-surface-container-high p-4 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-surface-container-high/60 pb-3">
          {/* Tabs Navigation */}
          <div className="flex items-center gap-2 flex-wrap">
            <button
              onClick={() => setActiveTab('checklists')}
              className={`px-4 py-2 rounded-xl text-xs font-bold transition-all flex items-center gap-2 ${
                activeTab === 'checklists'
                  ? 'bg-primary text-on-primary shadow-sm'
                  : 'bg-surface-container-high text-outline hover:text-on-surface'
              }`}
            >
              <span className="material-symbols-outlined text-[17px]">fact_check</span>
              <span>Checklists Catalog</span>
              <span className="px-1.5 py-0.2 rounded-full bg-black/20 text-[10px]">
                {checklists.length}
              </span>
            </button>

            <button
              onClick={() => setActiveTab('modules')}
              className={`px-4 py-2 rounded-xl text-xs font-bold transition-all flex items-center gap-2 ${
                activeTab === 'modules'
                  ? 'bg-primary text-on-primary shadow-sm'
                  : 'bg-surface-container-high text-outline hover:text-on-surface'
              }`}
            >
              <span className="material-symbols-outlined text-[17px]">extension</span>
              <span>Security Modules</span>
              <span className="px-1.5 py-0.2 rounded-full bg-black/20 text-[10px]">
                {modules.length}
              </span>
            </button>

            <button
              onClick={() => setActiveTab('project-types')}
              className={`px-4 py-2 rounded-xl text-xs font-bold transition-all flex items-center gap-2 ${
                activeTab === 'project-types'
                  ? 'bg-primary text-on-primary shadow-sm'
                  : 'bg-surface-container-high text-outline hover:text-on-surface'
              }`}
            >
              <span className="material-symbols-outlined text-[17px]">category</span>
              <span>Project Types</span>
              <span className="px-1.5 py-0.2 rounded-full bg-black/20 text-[10px]">
                {projectTypes.length}
              </span>
            </button>
          </div>

          {/* Quick Search */}
          <div className="relative w-full sm:w-72">
            <span className="material-symbols-outlined absolute left-3 top-2.5 text-outline text-[18px]">
              search
            </span>
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder={`Search ${activeTab} by name, risk, evidence, policy...`}
              className="w-full pl-9 pr-8 py-2 rounded-xl bg-surface-container-low border border-surface-container-high text-xs text-on-surface placeholder:text-outline/60 focus:outline-none focus:border-primary"
            />
            {searchQuery && (
              <button
                onClick={() => setSearchQuery('')}
                className="absolute right-2.5 top-2.5 text-outline hover:text-on-surface"
              >
                <span className="material-symbols-outlined text-[16px]">close</span>
              </button>
            )}
          </div>
        </div>

        {/* Checklists specific filters */}
        {activeTab === 'checklists' && (
          <div className="flex items-center gap-2 flex-wrap text-xs">
            <span className="text-outline text-[11px] font-medium mr-1 flex items-center gap-1">
              <span className="material-symbols-outlined text-[14px]">filter_alt</span>
              <span>Filters:</span>
            </span>

            {/* Agent Filter */}
            <select
              value={agentFilter}
              onChange={(e) => setAgentFilter(e.target.value)}
              className="px-2.5 py-1.5 rounded-lg bg-surface-container-low border border-primary/40 text-primary font-semibold text-xs focus:outline-none focus:border-primary shadow-sm"
            >
              <option value="ALL">🤖 All Agents ({checklists.length})</option>
              <option value="sast_agent">SAST Agent ({agentCounts['sast_agent'] || 0})</option>
              <option value="sca_agent">SCA Agent ({agentCounts['sca_agent'] || 0})</option>
              <option value="dast_agent">DAST Agent ({agentCounts['dast_agent'] || 0})</option>
              <option value="secrets_agent">Secrets Agent ({agentCounts['secrets_agent'] || 0})</option>
              <option value="iac_agent">IaC Agent ({agentCounts['iac_agent'] || 0})</option>
              <option value="ai_security_agent">AI Security Agent ({agentCounts['ai_security_agent'] || 0})</option>
              <option value="container_agent">Container Agent ({agentCounts['container_agent'] || 0})</option>
              <option value="api_contract_agent">API Contract Agent ({agentCounts['api_contract_agent'] || 0})</option>
              <option value="privacy_agent">Privacy Agent ({agentCounts['privacy_agent'] || 0})</option>
              <option value="poc_verifier_agent">PoC Verifier ({agentCounts['poc_verifier_agent'] || 0})</option>
              <option value="recon_critic_agent">Recon Critic ({agentCounts['recon_critic_agent'] || 0})</option>
              <option value="delta_gate_agent">Delta Gate Arbiter ({agentCounts['delta_gate_agent'] || 0})</option>
            </select>

            {/* Project Scope Filter */}
            <select
              value={projectFilter}
              onChange={(e) => setProjectFilter(e.target.value)}
              className="px-2.5 py-1.5 rounded-lg bg-surface-container-low border border-secondary/40 text-secondary font-semibold text-xs focus:outline-none focus:border-secondary shadow-sm"
            >
              <option value="ALL">📁 All Project Scopes</option>
              <option value="All Projects">🌐 Fleet-Wide (All Projects)</option>
            </select>

            {/* Module Filter */}
            <select
              value={moduleFilter}
              onChange={(e) => setModuleFilter(e.target.value)}
              className="px-2.5 py-1.5 rounded-lg bg-surface-container-low border border-surface-container-high text-on-surface text-xs focus:outline-none focus:border-primary"
            >
              <option value="ALL">All Modules ({modules.length})</option>
              {modules.map((m) => (
                <option key={m.id} value={m.id}>
                  {m.code} - {m.name}
                </option>
              ))}
            </select>

            {/* Project Type Filter */}
            <select
              value={projectTypeFilter}
              onChange={(e) => setProjectTypeFilter(e.target.value)}
              className="px-2.5 py-1.5 rounded-lg bg-surface-container-low border border-surface-container-high text-on-surface text-xs focus:outline-none focus:border-primary"
            >
              <option value="ALL">All Project Types ({projectTypes.length})</option>
              {projectTypes.map((pt) => (
                <option key={pt.id} value={pt.id}>
                  {pt.code} - {pt.name}
                </option>
              ))}
            </select>

            {/* Severity Filter */}
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="px-2.5 py-1.5 rounded-lg bg-surface-container-low border border-surface-container-high text-on-surface text-xs focus:outline-none focus:border-primary"
            >
              <option value="ALL">All Severities</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
            </select>

            {/* Framework Filter */}
            <select
              value={frameworkFilter}
              onChange={(e) => setFrameworkFilter(e.target.value)}
              className="px-2.5 py-1.5 rounded-lg bg-surface-container-low border border-surface-container-high text-on-surface text-xs focus:outline-none focus:border-primary"
            >
              <option value="ALL">All Frameworks</option>
              <option value="OWASP ASVS">OWASP ASVS</option>
              <option value="PCI-DSS v4.0">PCI-DSS v4.0</option>
              <option value="SOC2 Type II">SOC2 Type II</option>
              <option value="NIST 800-53">NIST 800-53</option>
              <option value="ISO 27001">ISO 27001</option>
              <option value="CIS Benchmark">CIS Benchmark</option>
            </select>

            {/* Default Selected Filter */}
            <select
              value={defaultSelectedFilter}
              onChange={(e) =>
                setDefaultSelectedFilter(e.target.value as 'ALL' | 'DEFAULT' | 'CUSTOM')
              }
              className="px-2.5 py-1.5 rounded-lg bg-surface-container-low border border-surface-container-high text-on-surface text-xs focus:outline-none focus:border-primary"
            >
              <option value="ALL">All Selections (default_sel)</option>
              <option value="DEFAULT">Default Selected (Auto-armed)</option>
              <option value="CUSTOM">Optional / Custom Selected</option>
            </select>

            {(agentFilter !== 'ALL' ||
              moduleFilter !== 'ALL' ||
              projectTypeFilter !== 'ALL' ||
              severityFilter !== 'ALL' ||
              frameworkFilter !== 'ALL' ||
              defaultSelectedFilter !== 'ALL' ||
              searchQuery !== '') && (
              <button
                onClick={() => {
                  setAgentFilter('ALL');
                  setModuleFilter('ALL');
                  setProjectTypeFilter('ALL');
                  setSeverityFilter('ALL');
                  setFrameworkFilter('ALL');
                  setDefaultSelectedFilter('ALL');
                  setSearchQuery('');
                }}
                className="px-2 py-1 rounded text-[11px] text-outline hover:text-on-surface hover:bg-surface-container-high transition-colors"
              >
                Reset filters
              </button>
            )}

            <span className="ml-auto text-outline text-[11px]">
              Showing {filteredChecklists.length} of {checklists.length} checklists
            </span>
          </div>
        )}

        {/* TAB 1: CHECKLISTS LIST TABLE */}
        {activeTab === 'checklists' && (
          <div className="space-y-3">
            <div className="rounded-2xl border border-surface-container-high overflow-hidden shadow-sm bg-surface-container-lowest">
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs border-collapse min-w-[1150px]">
                  <thead>
                    <tr className="bg-surface-container-high/70 text-on-surface-variant border-b border-surface-container-high text-[11px] font-bold tracking-wider uppercase select-none">
                      <th className="py-3.5 px-4 w-32">CODE & VERSION</th>
                      <th className="py-3.5 px-4 min-w-[320px]">TITLE & SECURITY OBJECTIVE</th>
                      <th className="py-3.5 px-4 w-44">GOVERNANCE & POLICY</th>
                      <th className="py-3.5 px-4 w-44">AGENT & SCOPE</th>
                      <th className="py-3.5 px-4 w-28 text-center">SEVERITY</th>
                      <th className="py-3.5 px-4 w-32 text-center">DEFAULT ARMED</th>
                      <th className="py-3.5 px-4 w-36">EVIDENCE REQ</th>
                      <th className="py-3.5 px-4 w-32 text-center">ENFORCEMENT</th>
                      <th className="py-3.5 px-4 w-28 text-right">ACTIONS</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-surface-container-high/40">
                    {paginatedChecklists.map((item) => (
                      <tr
                        key={item.id}
                        onClick={() => handleInspectChecklist(item)}
                        className="hover:bg-surface-container-high/40 cursor-pointer transition-colors group"
                        title="Click row to inspect full checklist details"
                      >
                        {/* Code & created_at */}
                        <td className="py-3.5 px-4 font-mono whitespace-nowrap align-top">
                          <div className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md bg-surface-container-high font-mono font-bold text-xs text-primary border border-surface-container-highest">
                            <span>{item.code}</span>
                            <span className="text-[10px] text-outline font-normal font-sans">
                              {item.version}
                            </span>
                          </div>
                          <div className="text-[10px] text-outline mt-1 font-mono">
                            {item.createdAt ? new Date(item.createdAt).toISOString().split('T')[0] : '2026-08-15'}
                          </div>
                        </td>

                        {/* Title, Purpose & Risk Addressed */}
                        <td className="py-3.5 px-4 align-top">
                          <div className="font-semibold text-on-surface group-hover:text-primary transition-colors text-xs leading-snug">
                            {item.title}
                          </div>
                          {item.purpose && (
                            <div className="text-[11px] text-outline line-clamp-1 mt-0.5 leading-tight">
                              {item.purpose}
                            </div>
                          )}
                          {item.riskAddressed && (
                            <div className="inline-flex items-center gap-1 mt-1.5 px-2 py-0.5 rounded bg-sky-500/10 border border-sky-500/20 text-[10px] text-sky-400 max-w-full">
                              <span className="material-symbols-outlined text-[13px] text-sky-400 shrink-0">warning</span>
                              <span className="truncate max-w-[280px]" title={item.riskAddressed}>
                                {item.riskAddressed}
                              </span>
                            </div>
                          )}
                        </td>

                        {/* Policy Source */}
                        <td className="py-3.5 px-4 align-top">
                          <div className="text-xs font-semibold text-on-surface truncate" title={item.ownerPolicySource}>
                            {item.ownerPolicySource || item.complianceFramework}
                          </div>
                          <div className="text-[10px] text-secondary font-mono mt-0.5 truncate" title={`${item.complianceFramework} (${item.standardRef})`}>
                            {item.complianceFramework} <span className="text-outline">({item.standardRef})</span>
                          </div>
                        </td>

                        {/* Agent & Scope */}
                        <td className="py-3.5 px-4 align-top">
                          <div className="flex flex-col gap-1 items-start">
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-primary/10 border border-primary/25 font-mono text-[10px] font-bold text-primary">
                              <span className="material-symbols-outlined text-[12px]">smart_toy</span>
                              <span>{item.agentName || item.agent_name || (
                                item.moduleId === 'MOD-SAST' ? 'sast_agent' :
                                item.moduleId === 'MOD-SCA' ? 'sca_agent' :
                                item.moduleId === 'MOD-DAST' ? 'dast_agent' :
                                item.moduleId === 'MOD-SECRETS' ? 'secrets_agent' :
                                item.moduleId === 'MOD-IAC' ? 'iac_agent' :
                                item.moduleId === 'MOD-AI_SECURITY' ? 'ai_security_agent' :
                                item.moduleId === 'MOD-CONTAINER' ? 'container_agent' :
                                item.moduleId === 'MOD-API_SECURITY' ? 'api_contract_agent' :
                                item.moduleId === 'MOD-PRIVACY' ? 'privacy_agent' :
                                item.moduleId === 'MOD-VERIFIER' ? 'poc_verifier_agent' :
                                item.moduleId === 'MOD-RECON' ? 'recon_critic_agent' :
                                item.moduleId === 'MOD-GATE' ? 'delta_gate_agent' : 'sast_agent'
                              )}</span>
                            </span>
                            <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-secondary/10 border border-secondary/25 font-mono text-[10px] text-secondary truncate max-w-[150px]" title={item.projectName || item.project_name || 'All Projects'}>
                              <span className="material-symbols-outlined text-[11px]">category</span>
                              <span className="truncate">{item.projectName || item.project_name || 'All Projects'}</span>
                            </span>
                          </div>
                        </td>

                        {/* Severity */}
                        <td className="py-3.5 px-4 text-center whitespace-nowrap align-top">
                          <span
                            className={`inline-block px-2.5 py-0.5 rounded-full text-[10px] font-bold tracking-wide uppercase border ${
                              item.severity === 'CRITICAL'
                                ? 'bg-error-container/20 text-error border-error/40'
                                : item.severity === 'HIGH'
                                ? 'bg-tertiary-container/20 text-tertiary border-tertiary/40'
                                : item.severity === 'MEDIUM'
                                ? 'bg-primary/15 text-primary border-primary/30'
                                : 'bg-surface-container-highest text-outline border-surface-container-highest'
                            }`}
                          >
                            {item.severity}
                          </span>
                        </td>

                        {/* default_sel Toggle Badge */}
                        <td
                          className="py-3.5 px-4 text-center whitespace-nowrap align-top"
                          onClick={(e) => handleToggleDefaultSelected(e, item)}
                        >
                          <button
                            type="button"
                            className={`inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[10px] font-bold border transition-all ${
                              item.defaultSelected
                                ? 'bg-secondary/15 text-secondary border-secondary/40 hover:bg-secondary/25'
                                : 'bg-surface-container-highest/60 text-outline border-outline/20 hover:text-on-surface'
                            }`}
                            title={
                              canManage
                                ? 'Click to toggle default selection'
                                : 'Default selection status (Read only)'
                            }
                          >
                            <span className="material-symbols-outlined text-[13px]">
                              {item.defaultSelected ? 'check_circle' : 'circle'}
                            </span>
                            <span>{item.defaultSelected ? 'DEFAULT' : 'OPTIONAL'}</span>
                          </button>
                        </td>

                        {/* required_e (Required Evidence) */}
                        <td className="py-3.5 px-4 align-top">
                          <span
                            className="text-[11px] font-mono text-outline truncate block"
                            title={item.requiredEvidence}
                          >
                            {item.requiredEvidence || 'Scan Artifact'}
                          </span>
                        </td>

                        {/* Enforcement */}
                        <td className="py-3.5 px-4 text-center whitespace-nowrap align-top">
                          <span
                            className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[10px] font-bold border ${
                              item.enforcement === 'BLOCKING'
                                ? 'bg-error/10 text-error border-error/30'
                                : 'bg-sky-500/10 text-sky-300 border-sky-500/30'
                            }`}
                          >
                            <span className="material-symbols-outlined text-[11px]">
                              {item.enforcement === 'BLOCKING' ? 'block' : 'warning'}
                            </span>
                            <span>{item.enforcement}</span>
                          </span>
                        </td>

                        {/* Actions */}
                        <td
                          className="py-3.5 px-4 text-right whitespace-nowrap align-top"
                          onClick={(e) => e.stopPropagation()}
                        >
                          <div className="flex items-center justify-end gap-1">
                            {/* Inspect / View Button */}
                            <button
                              onClick={() => handleInspectChecklist(item)}
                              className="p-1 rounded-lg text-outline hover:text-primary hover:bg-surface-container-high transition-colors"
                              title="Inspect Whole Details"
                            >
                              <span className="material-symbols-outlined text-[16px]">
                                visibility
                              </span>
                            </button>

                            {/* Clone Button */}
                            <button
                              onClick={() => handleCloneChecklist(item)}
                              disabled={!canManage}
                              className={`p-1 rounded-lg transition-colors ${
                                canManage
                                  ? 'text-outline hover:text-secondary hover:bg-surface-container-high cursor-pointer'
                                  : 'text-outline/30 cursor-not-allowed'
                              }`}
                              title={canManage ? 'Clone Checklist as Variant' : 'Requires System Admin or Security Admin'}
                            >
                              <span className="material-symbols-outlined text-[16px]">
                                content_copy
                              </span>
                            </button>

                            {/* Edit Button (Admin only) */}
                            <button
                              onClick={() => handleEditChecklist(item)}
                              disabled={!canManage}
                              className={`p-1 rounded-lg transition-colors ${
                                canManage
                                  ? 'text-outline hover:text-primary hover:bg-surface-container-high cursor-pointer'
                                  : 'text-outline/30 cursor-not-allowed'
                              }`}
                              title={canManage ? 'Edit Checklist' : 'Requires System Admin or Security Admin'}
                            >
                              <span className="material-symbols-outlined text-[16px]">
                                edit
                              </span>
                            </button>

                            {/* Delete Button (Admin only) */}
                            <button
                              onClick={() => handleDeleteChecklist(item)}
                              disabled={!canManage}
                              className={`p-1 rounded-lg transition-colors ${
                                canManage
                                  ? 'text-outline hover:text-error hover:bg-error-container/20 cursor-pointer'
                                  : 'text-outline/30 cursor-not-allowed'
                              }`}
                              title={canManage ? 'Delete Checklist' : 'Requires System Admin or Security Admin'}
                            >
                              <span className="material-symbols-outlined text-[16px]">
                                delete
                              </span>
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}

                    {filteredChecklists.length === 0 && (
                      <tr>
                        <td colSpan={9} className="p-12 text-center text-outline">
                          <div className="flex flex-col items-center justify-center gap-2">
                            <span className="material-symbols-outlined text-4xl text-primary animate-pulse">fact_check</span>
                            <span className="text-sm font-bold text-on-surface">No security checklists matching current criteria</span>
                            <span className="text-xs text-outline max-w-sm">All checklists are retrieved dynamically from the database. Try clearing search or selecting a different agent or project scope.</span>
                          </div>
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>

              {/* Pagination Controls Footer */}
              <div className="p-3 bg-surface-container/60 border-t border-surface-container-high flex flex-col sm:flex-row items-center justify-between gap-3 text-xs">
                <div className="flex items-center gap-3">
                  <span className="text-outline text-[11px]">
                    Showing <strong className="text-on-surface">{filteredChecklists.length === 0 ? 0 : startIndex + 1}</strong> to{' '}
                    <strong className="text-on-surface">{endIndex}</strong> of{' '}
                    <strong className="text-on-surface">{filteredChecklists.length}</strong> checklists
                  </span>
                  <div className="flex items-center gap-1.5 text-[11px] text-outline">
                    <span>Per page:</span>
                    <select
                      value={pageSize}
                      onChange={(e) => {
                        setPageSize(Number(e.target.value));
                        setCurrentPage(1);
                      }}
                      className="px-2 py-0.5 rounded bg-surface-container-low border border-surface-container-high text-on-surface font-semibold focus:outline-none focus:border-primary text-xs"
                    >
                      <option value={10}>10</option>
                      <option value={20}>20</option>
                      <option value={50}>50</option>
                      <option value={filteredChecklists.length || 100}>All ({filteredChecklists.length})</option>
                    </select>
                  </div>
                </div>

                <div className="flex items-center gap-1">
                  <button
                    onClick={() => setCurrentPage(1)}
                    disabled={safeCurrentPage === 1}
                    className="p-1 rounded-lg text-outline hover:text-on-surface hover:bg-surface-container-high disabled:opacity-30 disabled:cursor-not-allowed"
                    title="First Page"
                  >
                    <span className="material-symbols-outlined text-[18px]">first_page</span>
                  </button>
                  <button
                    onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                    disabled={safeCurrentPage === 1}
                    className="p-1 rounded-lg text-outline hover:text-on-surface hover:bg-surface-container-high disabled:opacity-30 disabled:cursor-not-allowed"
                    title="Previous Page"
                  >
                    <span className="material-symbols-outlined text-[18px]">chevron_left</span>
                  </button>

                  <div className="flex items-center gap-1 px-1">
                    {Array.from({ length: totalPages }, (_, i) => i + 1)
                      .filter((page) => {
                        return (
                          page === 1 ||
                          page === totalPages ||
                          Math.abs(page - safeCurrentPage) <= 1
                        );
                      })
                      .map((page, idx, arr) => {
                        const prev = arr[idx - 1];
                        const hasGap = prev && page - prev > 1;
                        return (
                          <React.Fragment key={page}>
                            {hasGap && <span className="px-1 text-outline">...</span>}
                            <button
                              onClick={() => setCurrentPage(page)}
                              className={`w-7 h-7 rounded-lg text-xs font-semibold transition-all ${
                                safeCurrentPage === page
                                  ? 'bg-primary text-on-primary shadow-sm'
                                  : 'text-outline hover:text-on-surface hover:bg-surface-container-high'
                              }`}
                            >
                              {page}
                            </button>
                          </React.Fragment>
                        );
                      })}
                  </div>

                  <button
                    onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
                    disabled={safeCurrentPage === totalPages}
                    className="p-1 rounded-lg text-outline hover:text-on-surface hover:bg-surface-container-high disabled:opacity-30 disabled:cursor-not-allowed"
                    title="Next Page"
                  >
                    <span className="material-symbols-outlined text-[18px]">chevron_right</span>
                  </button>
                  <button
                    onClick={() => setCurrentPage(totalPages)}
                    disabled={safeCurrentPage === totalPages}
                    className="p-1 rounded-lg text-outline hover:text-on-surface hover:bg-surface-container-high disabled:opacity-30 disabled:cursor-not-allowed"
                    title="Last Page"
                  >
                    <span className="material-symbols-outlined text-[18px]">last_page</span>
                  </button>
                </div>
              </div>
            </div>

            {/* Click-to-inspect helper hint */}
            <div className="flex items-center justify-between text-[11px] text-outline px-1">
              <span className="flex items-center gap-1.5">
                <span className="material-symbols-outlined text-[15px] text-secondary">
                  info
                </span>
                <span>Click any checklist row to inspect full verification steps, purpose, risks addressed, and required evidence.</span>
              </span>
              <span>Total: {checklists.length} Standard Checklists</span>
            </div>
          </div>
        )}

        {/* TAB 2: SECURITY MODULES LIST */}
        {activeTab === 'modules' && (
          <div className="space-y-3">
            <div className="flex items-center justify-between text-xs text-outline px-1">
              <span>
                Configured scanner engines, pipeline orchestration hooks, and SLA profiles ({modules.length})
              </span>
              {canManage && (
                <button
                  onClick={handleOpenAddModule}
                  className="text-primary hover:underline flex items-center gap-1"
                >
                  <span className="material-symbols-outlined text-[14px]">add</span>
                  <span>Register New Module</span>
                </button>
              )}
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
              {filteredModules.map((mod) => (
                <div
                  key={mod.id}
                  className="p-5 rounded-xl bg-surface-container-low border border-surface-container-high hover:border-surface-container-highest transition-all flex flex-col justify-between space-y-4"
                >
                  <div className="space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="px-2 py-0.5 rounded bg-surface-container-highest font-mono text-xs text-primary font-bold">
                        {mod.code}
                      </span>
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-semibold border ${
                          mod.isActive
                            ? 'bg-secondary/15 text-secondary border-secondary/40'
                            : 'bg-outline/10 text-outline border-outline/30'
                        }`}
                      >
                        {mod.isActive ? 'ACTIVE' : 'INACTIVE'}
                      </span>
                    </div>

                    <h3 className="text-sm font-bold text-on-surface leading-snug">
                      {mod.name}
                    </h3>

                    <p className="text-xs text-outline line-clamp-2">
                      {mod.description}
                    </p>

                    <div className="p-2.5 rounded-lg bg-surface-container border border-surface-container-high space-y-1 text-xs">
                      <div className="flex items-center justify-between">
                        <span className="text-outline text-[11px]">Scanner Engine:</span>
                        <span className="font-mono text-secondary text-[11px] font-semibold truncate max-w-[160px]">
                          {mod.scannerEngine}
                        </span>
                      </div>
                      <div className="flex items-center justify-between">
                        <span className="text-outline text-[11px]">Default SLA:</span>
                        <span className="text-on-surface text-[11px] font-medium">
                          {mod.defaultSla}
                        </span>
                      </div>
                    </div>
                  </div>

                  <div className="pt-3 border-t border-surface-container-high/60 flex items-center justify-between text-xs">
                    <span className="text-[11px] text-outline">
                      {mod.category.replace('_', ' ')}
                    </span>

                    <div className="flex items-center gap-1">
                      <button
                        onClick={() => handleEditModule(mod)}
                        disabled={!canManage}
                        className={`p-1.5 rounded-lg transition-colors ${
                          canManage
                            ? 'text-outline hover:text-primary hover:bg-surface-container-high cursor-pointer'
                            : 'text-outline/40 cursor-not-allowed'
                        }`}
                        title={canManage ? 'Edit Module' : 'Requires System Admin or Security Admin'}
                      >
                        <span className="material-symbols-outlined text-[18px]">
                          {canManage ? 'edit' : 'lock'}
                        </span>
                      </button>

                      <button
                        onClick={() => handleDeleteModule(mod)}
                        disabled={!canManage}
                        className={`p-1.5 rounded-lg transition-colors ${
                          canManage
                            ? 'text-outline hover:text-error hover:bg-error-container/20 cursor-pointer'
                            : 'text-outline/40 cursor-not-allowed'
                        }`}
                        title={canManage ? 'Delete Module' : 'Requires System Admin or Security Admin'}
                      >
                        <span className="material-symbols-outlined text-[18px]">
                          delete
                        </span>
                      </button>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* TAB 3: PROJECT TYPES LIST */}
        {activeTab === 'project-types' && (
          <div className="space-y-4">
            {/* Domain Filter Pills Bar */}
            <div className="flex items-center gap-1.5 overflow-x-auto pb-1 scrollbar-none">
              <button
                type="button"
                onClick={() => setProjectTypeDomainFilter('ALL')}
                className={`px-3 py-1.5 rounded-full text-xs font-semibold whitespace-nowrap transition-all cursor-pointer border ${
                  projectTypeDomainFilter === 'ALL'
                    ? 'bg-primary text-white border-primary shadow-sm'
                    : 'bg-surface-container hover:bg-surface-container-high text-on-surface border-surface-container-high'
                }`}
              >
                All Domains ({projectTypes.length})
              </button>
              {Object.entries(projectTypeDomainCounts).map(([domainName, count]) => (
                <button
                  key={domainName}
                  type="button"
                  onClick={() => setProjectTypeDomainFilter(domainName)}
                  className={`px-3 py-1.5 rounded-full text-xs font-semibold whitespace-nowrap transition-all cursor-pointer border ${
                    projectTypeDomainFilter === domainName
                      ? 'bg-primary text-white border-primary shadow-sm'
                      : 'bg-surface-container hover:bg-surface-container-high text-on-surface border-surface-container-high'
                  }`}
                >
                  {domainName} ({count})
                </button>
              ))}
            </div>

            <div className="flex items-center justify-between text-xs text-outline px-1">
              <span>
                Standard system archetypes, required security modules, and tech stack baselines ({filteredProjectTypes.length} {projectTypeDomainFilter !== 'ALL' ? `in ${projectTypeDomainFilter}` : 'total'})
              </span>
              {canManage && (
                <button
                  onClick={handleOpenAddProjectType}
                  className="text-primary hover:underline flex items-center gap-1 font-semibold cursor-pointer"
                >
                  <span className="material-symbols-outlined text-[14px]">add</span>
                  <span>Define New Project Type</span>
                </button>
              )}
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
              {paginatedProjectTypes.map((pt) => {
                const boundCount = checklists.filter((c) =>
                  c.applicableProjectTypeIds.includes(pt.id) ||
                  c.applicableProjectTypeIds.includes(pt.code) ||
                  (pt.aliases && pt.aliases.some((a) => c.applicableProjectTypeIds.includes(a)))
                ).length;

                return (
                  <div
                    key={pt.id}
                    className="p-5 rounded-xl bg-surface-container-low border border-surface-container-high hover:border-surface-container-highest transition-all flex flex-col justify-between space-y-4"
                  >
                    <div className="space-y-2">
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-1.5 flex-wrap">
                          <span className="px-2 py-0.5 rounded bg-surface-container-highest font-mono text-xs text-primary font-bold">
                            {pt.code}
                          </span>
                          {pt.domain && (
                            <span
                              className="px-2 py-0.5 rounded bg-secondary/10 border border-secondary/20 text-secondary text-[10px] font-semibold truncate max-w-[130px]"
                              title={pt.domain}
                            >
                              {pt.domain}
                            </span>
                          )}
                        </div>
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-bold border shrink-0 ${
                            pt.riskTier.includes('Tier 1')
                              ? 'bg-error-container/30 text-error border-error/40'
                              : pt.riskTier.includes('Tier 2')
                              ? 'bg-tertiary-container/30 text-tertiary border-tertiary/40'
                              : 'bg-primary/20 text-primary border-primary/30'
                          }`}
                        >
                          {pt.riskTier.split(' - ')[0]}
                        </span>
                      </div>

                      <h3 className="text-sm font-bold text-on-surface leading-snug">
                        {pt.name}
                      </h3>

                      <p className="text-xs text-outline line-clamp-2">
                        {pt.description}
                      </p>

                      {/* Tech Stack Chips */}
                      <div className="flex flex-wrap gap-1 pt-1">
                        {pt.techStackTags.map((tag) => (
                          <span
                            key={tag}
                            className="px-2 py-0.5 rounded bg-surface-container text-[10px] text-outline font-mono"
                          >
                            #{tag}
                          </span>
                        ))}
                      </div>

                      {/* Armed Modules & Bound Checklists Count */}
                      <div className="p-2.5 rounded-lg bg-surface-container border border-surface-container-high space-y-1.5 text-xs">
                        <div className="flex items-center justify-between">
                          <span className="text-outline text-[11px]">Required Engines:</span>
                          <span className="font-mono text-secondary text-[11px] font-semibold">
                            {pt.requiredModuleIds.length} Modules Armed
                          </span>
                        </div>
                        <div className="flex items-center justify-between">
                          <span className="text-outline text-[11px]">Bound Checklists:</span>
                          <span className="text-primary font-bold text-[11px]">
                            {boundCount} Active Policies
                          </span>
                        </div>
                      </div>
                    </div>

                    <div className="pt-3 border-t border-surface-container-high/60 flex items-center justify-between text-xs">
                      {/* Interactive Architecture Checklist Matrix Button */}
                      <button
                        type="button"
                        onClick={() => setMatrixModalProjectType(pt)}
                        className="px-2.5 py-1 rounded-lg bg-surface-container-high hover:bg-surface-bright text-xs text-secondary font-semibold transition-colors flex items-center gap-1 border border-secondary/30 cursor-pointer shadow-sm"
                        title="Manage checklists enforced for this architecture"
                      >
                        <span className="material-symbols-outlined text-[15px]">hub</span>
                        <span>Manage Matrix ({boundCount})</span>
                      </button>

                      <div className="flex items-center gap-1">
                        <button
                          onClick={() => handleEditProjectType(pt)}
                          disabled={!canManage}
                          className={`p-1.5 rounded-lg transition-colors ${
                            canManage
                              ? 'text-outline hover:text-primary hover:bg-surface-container-high cursor-pointer'
                              : 'text-outline/40 cursor-not-allowed'
                          }`}
                          title={canManage ? 'Edit Project Type' : 'Requires System Admin or Security Admin'}
                        >
                          <span className="material-symbols-outlined text-[18px]">
                            {canManage ? 'edit' : 'lock'}
                          </span>
                        </button>

                        <button
                          onClick={() => handleDeleteProjectType(pt)}
                          disabled={!canManage}
                          className={`p-1.5 rounded-lg transition-colors ${
                            canManage
                              ? 'text-outline hover:text-error hover:bg-error-container/20 cursor-pointer'
                              : 'text-outline/40 cursor-not-allowed'
                          }`}
                          title={canManage ? 'Delete Project Type' : 'Requires System Admin or Security Admin'}
                        >
                          <span className="material-symbols-outlined text-[18px]">
                            delete
                          </span>
                        </button>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Pagination Controls for Project Types */}
            {totalProjectTypePages > 1 && (
              <div className="flex flex-col sm:flex-row items-center justify-between gap-3 pt-4 border-t border-surface-container-high/60 text-xs">
                <span className="text-outline">
                  Showing {(safeProjectTypePage - 1) * projectTypePageSize + 1}–{Math.min(safeProjectTypePage * projectTypePageSize, filteredProjectTypes.length)} of {filteredProjectTypes.length} Project Types
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={safeProjectTypePage === 1}
                    onClick={() => setProjectTypePage((p) => Math.max(1, p - 1))}
                    className="px-3 py-1.5 rounded-lg border border-surface-container-high bg-surface-container hover:bg-surface-container-high disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer transition-colors flex items-center gap-1 font-semibold"
                  >
                    <span className="material-symbols-outlined text-[14px]">arrow_back</span>
                    <span>Previous</span>
                  </button>
                  <span className="font-mono font-bold text-on-surface px-2">
                    {safeProjectTypePage} / {totalProjectTypePages}
                  </span>
                  <button
                    type="button"
                    disabled={safeProjectTypePage >= totalProjectTypePages}
                    onClick={() => setProjectTypePage((p) => Math.min(totalProjectTypePages, p + 1))}
                    className="px-3 py-1.5 rounded-lg border border-surface-container-high bg-surface-container hover:bg-surface-container-high disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer transition-colors flex items-center gap-1 font-semibold"
                  >
                    <span>Next</span>
                    <span className="material-symbols-outlined text-[14px]">arrow_forward</span>
                  </button>
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      {/* WHOLE DETAILS DRAWER (Triggered when clicking any checklist) */}
      <ChecklistDetailsDrawer
        checklist={selectedChecklist}
        isOpen={isDrawerOpen}
        onClose={() => setIsDrawerOpen(false)}
        onEdit={handleEditChecklist}
        onDelete={handleDeleteChecklist}
        onClone={handleCloneChecklist}
        userRole={userRole}
        modules={modules}
        projectTypes={projectTypes}
      />

      {/* ADD / EDIT CHECKLIST MODAL */}
      <ChecklistFormModal
        isOpen={isChecklistModalOpen}
        onClose={() => setIsChecklistModalOpen(false)}
        onSave={handleSaveChecklist}
        initialData={editingChecklist}
        modules={modules}
        projectTypes={projectTypes}
        projects={projects}
      />

      {/* ADD / EDIT SECURITY MODULE MODAL */}
      <ModuleFormModal
        isOpen={isModuleModalOpen}
        onClose={() => setIsModuleModalOpen(false)}
        onSave={handleSaveModule}
        initialData={editingModule}
      />

      {/* ADD / EDIT PROJECT TYPE MODAL */}
      <ProjectTypeFormModal
        isOpen={isProjectTypeModalOpen}
        onClose={() => setIsProjectTypeModalOpen(false)}
        onSave={handleSaveProjectType}
        initialData={editingProjectType}
        modules={modules}
      />

      {/* BULK IMPORT / EXPORT MODAL */}
      <ImportExportModal
        isOpen={isImportExportOpen}
        onClose={() => setIsImportExportOpen(false)}
        checklists={checklists}
        onImport={handleImportChecklists}
        modules={modules}
        projectTypes={projectTypes}
      />

      {/* PROJECT TYPE ARCHITECTURE CHECKLIST MATRIX MODAL */}
      <ProjectTypeChecklistsModal
        isOpen={Boolean(matrixModalProjectType)}
        onClose={() => setMatrixModalProjectType(null)}
        projectType={matrixModalProjectType}
        checklists={checklists}
        onToggleChecklistBinding={handleToggleChecklistBinding}
        onBatchUpdateBindings={handleBatchUpdateBindings}
        userRole={userRole}
      />

      {/* DELETE CONFIRMATION MODAL */}
      <DeleteConfirmModal
        isOpen={deleteModalState.isOpen}
        onClose={() =>
          setDeleteModalState((prev) => ({ ...prev, isOpen: false }))
        }
        onConfirm={deleteModalState.onConfirm}
        itemTitle={deleteModalState.itemTitle}
        itemCode={deleteModalState.itemCode}
        itemType={deleteModalState.itemType}
      />
    </div>
  );
};
