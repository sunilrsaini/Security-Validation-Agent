import React, { useState, useEffect, useMemo } from 'react';
import { SecurityChecklist, SecurityModule, ProjectType, ChecklistControlItem } from '../../types';

interface ChecklistFormModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSave: (checklist: SecurityChecklist) => void;
  initialData?: SecurityChecklist | null;
  modules: SecurityModule[];
  projectTypes: ProjectType[];
}

export const ChecklistFormModal: React.FC<ChecklistFormModalProps> = ({
  isOpen,
  onClose,
  onSave,
  initialData,
  modules,
  projectTypes,
}) => {
  const isEditing = Boolean(initialData);

  // Core identification
  const [code, setCode] = useState('');
  const [title, setTitle] = useState('');
  const [moduleId, setModuleId] = useState('');
  const [agentName, setAgentName] = useState('sast_agent');
  const [projectName, setProjectName] = useState('All Projects');
  const [projectId, setProjectId] = useState('');
  const [version, setVersion] = useState('v1.0.0');

  // Group project archetypes/types by domain
  const groupedProjectTypes = useMemo(() => {
    const groups: Record<string, ProjectType[]> = {};
    projectTypes.forEach((pt) => {
      const d = pt.domain || 'General Archetypes';
      if (!groups[d]) groups[d] = [];
      groups[d].push(pt);
    });
    return groups;
  }, [projectTypes]);

  // Governance & Policy Source
  const [ownerPolicySource, setOwnerPolicySource] = useState('CISO InfoSec Policy');
  const [complianceFramework, setComplianceFramework] =
    useState<SecurityChecklist['complianceFramework']>('OWASP ASVS');
  const [standardRef, setStandardRef] = useState('');

  // Risk, Purpose & Evidence (from user specification)
  const [purpose, setPurpose] = useState('');
  const [riskAddressed, setRiskAddressed] = useState('');
  const [requiredEvidence, setRequiredEvidence] = useState('Automated SAST Scan Artifact');

  // Severity & Enforcement
  const [severity, setSeverity] = useState<SecurityChecklist['severity']>('HIGH');
  const [enforcement, setEnforcement] = useState<SecurityChecklist['enforcement']>('BLOCKING');
  const [status, setStatus] = useState<SecurityChecklist['status']>('ACTIVE');
  const [slaDays, setSlaDays] = useState(7);

  // Scope & Selection Flags (from user specification)
  const [defaultSelected, setDefaultSelected] = useState(true);
  const [selected, setSelected] = useState(true);
  const [applicableScope, setApplicableScope] = useState('Production & Staging Enclaves');
  const [applicableProjectTypeIds, setApplicableProjectTypeIds] = useState<string[]>([]);

  // Detailed Description
  const [description, setDescription] = useState('');

  // Timestamps
  const [createdAt, setCreatedAt] = useState('');
  const [updatedAt, setUpdatedAt] = useState('');

  // Sub-controls list
  const [controls, setControls] = useState<ChecklistControlItem[]>([]);

  // Temp control inputs
  const [newCtrlTitle, setNewCtrlTitle] = useState('');
  const [newCtrlMethod, setNewCtrlMethod] = useState<'AUTOMATED' | 'HYBRID' | 'MANUAL'>('AUTOMATED');
  const [newCtrlRule, setNewCtrlRule] = useState('');
  const [newCtrlPass, setNewCtrlPass] = useState('');
  const [newCtrlRemediation, setNewCtrlRemediation] = useState('');
  const [showAddCtrl, setShowAddCtrl] = useState(false);

  useEffect(() => {
    const today = new Date().toISOString().split('T')[0];

    if (initialData) {
      setCode(initialData.code);
      setTitle(initialData.title);
      setModuleId(initialData.moduleId);
      setAgentName(
        initialData.agentName ||
        initialData.agent_name ||
        (initialData.moduleId === 'MOD-SAST' ? 'sast_agent' :
         initialData.moduleId === 'MOD-SCA' ? 'sca_agent' :
         initialData.moduleId === 'MOD-DAST' ? 'dast_agent' :
         initialData.moduleId === 'MOD-SECRETS' ? 'secrets_agent' :
         initialData.moduleId === 'MOD-IAC' ? 'iac_agent' :
         initialData.moduleId === 'MOD-GATE' ? 'delta_gate_agent' : 'sast_agent')
      );
      const rawProj = initialData.projectName || initialData.project_name || 'All Projects';
      const matchedPt = projectTypes.find((p) => p.name === rawProj || p.id === rawProj || p.code === rawProj);
      setProjectName(matchedPt ? matchedPt.name : rawProj);
      setProjectId(matchedPt ? matchedPt.id : (initialData.projectId || initialData.project_id || ''));
      setVersion(initialData.version || 'v1.0.0');
      setOwnerPolicySource(initialData.ownerPolicySource || 'CISO InfoSec Policy');
      setComplianceFramework(initialData.complianceFramework);
      setStandardRef(initialData.standardRef);
      setPurpose(initialData.purpose || initialData.description);
      setRiskAddressed(initialData.riskAddressed || '');
      setRequiredEvidence(initialData.requiredEvidence || 'Automated Scanner Log');
      setSeverity(initialData.severity);
      setEnforcement(initialData.enforcement);
      setStatus(initialData.status);
      setSlaDays(initialData.slaDays);
      setDefaultSelected(initialData.defaultSelected ?? true);
      setSelected(initialData.selected ?? true);
      setApplicableScope(initialData.applicableScope || 'Production & Staging Enclaves');
      setApplicableProjectTypeIds(initialData.applicableProjectTypeIds || []);
      setDescription(initialData.description);
      setCreatedAt(initialData.createdAt || today);
      setUpdatedAt(today);
      setControls(initialData.controls || []);
    } else {
      const nextNum = Math.floor(Math.random() * 800 + 100);
      setCode(`CHK-SEC-${nextNum}`);
      setTitle('');
      const defaultModId = modules[0]?.id || 'MOD-SAST';
      setModuleId(defaultModId);
      setAgentName(
        defaultModId === 'MOD-SAST' ? 'sast_agent' :
        defaultModId === 'MOD-SCA' ? 'sca_agent' :
        defaultModId === 'MOD-DAST' ? 'dast_agent' :
        defaultModId === 'MOD-SECRETS' ? 'secrets_agent' :
        defaultModId === 'MOD-IAC' ? 'iac_agent' :
        defaultModId === 'MOD-AI_SECURITY' ? 'ai_security_agent' :
        defaultModId === 'MOD-CONTAINER' ? 'container_agent' :
        defaultModId === 'MOD-API_SECURITY' ? 'api_contract_agent' :
        defaultModId === 'MOD-PRIVACY' ? 'privacy_agent' :
        defaultModId === 'MOD-VERIFIER' ? 'poc_verifier_agent' :
        defaultModId === 'MOD-RECON' ? 'recon_critic_agent' :
        defaultModId === 'MOD-GATE' ? 'delta_gate_agent' : 'sast_agent'
      );
      setProjectName('All Projects');
      setVersion('v1.0.0');
      setOwnerPolicySource('CISO InfoSec Directive §3.2');
      setComplianceFramework('OWASP ASVS');
      setStandardRef('Section 4.1');
      setPurpose('Ensure strict verification against unauthorized access, data leaks, and insecure interfaces.');
      setRiskAddressed('Broken Access Control (OWASP A01), Unauthorized Data Exfiltration');
      setRequiredEvidence('Automated CI/CD Scanner Artifact + Security Review Attestation');
      setSeverity('HIGH');
      setEnforcement('BLOCKING');
      setStatus('ACTIVE');
      setSlaDays(7);
      setDefaultSelected(true);
      setSelected(true);
      setApplicableScope('Production & Staging Environments');
      setApplicableProjectTypeIds(projectTypes.slice(0, 3).map((p) => p.id));
      setDescription('Mandatory security verification standard executed during pipeline builds.');
      setCreatedAt(today);
      setUpdatedAt(today);
      setControls([
        {
          id: 'CTRL-01',
          title: 'Automated static security rule execution in build pipeline',
          method: 'AUTOMATED',
          ruleBinding: 'sonar:S-DEFAULT',
          passCriteria: 'Zero critical or high blocking violations detected',
          remediationGuidance: 'Remediate detected flaws using approved framework parameterization patterns',
        },
      ]);
    }
  }, [initialData, isOpen, modules, projectTypes]);

  // Archetype Search, Domain Filter & View Mode
  const [archSearch, setArchSearch] = useState('');
  const [archDomainFilter, setArchDomainFilter] = useState('ALL');
  const [archViewMode, setArchViewMode] = useState<'grouped' | 'grid'>('grouped');
  const [showSelectedOnly, setShowSelectedOnly] = useState(false);

  // Dynamic domain counts
  const domainCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    projectTypes.forEach((pt) => {
      const d = pt.domain || 'General Archetypes';
      counts[d] = (counts[d] || 0) + 1;
    });
    return counts;
  }, [projectTypes]);

  // Check if an archetype is selected (supporting legacy ID aliases)
  const isArchetypeChecked = (pt: ProjectType) => {
    return (
      applicableProjectTypeIds.includes(pt.id) ||
      applicableProjectTypeIds.includes(pt.code) ||
      (pt.aliases && pt.aliases.some((a) => applicableProjectTypeIds.includes(a)))
    );
  };

  const toggleProjectType = (pt: ProjectType | string) => {
    const targetPt = typeof pt === 'string' ? projectTypes.find((p) => p.id === pt || p.code === pt) : pt;
    if (!targetPt) {
      const id = typeof pt === 'string' ? pt : pt.id;
      setApplicableProjectTypeIds((prev) =>
        prev.includes(id) ? prev.filter((p) => p !== id) : [...prev, id]
      );
      return;
    }

    const checked = isArchetypeChecked(targetPt);
    if (checked) {
      const idsToRemove = new Set([targetPt.id, targetPt.code, ...(targetPt.aliases || [])]);
      setApplicableProjectTypeIds((prev) => prev.filter((id) => !idsToRemove.has(id)));
    } else {
      setApplicableProjectTypeIds((prev) => [...prev, targetPt.id]);
    }
  };

  const handleSelectAllArchetypes = () => {
    setApplicableProjectTypeIds(projectTypes.map((p) => p.id));
  };

  const handleClearAllArchetypes = () => {
    setApplicableProjectTypeIds([]);
  };

  const handleToggleDomainGroup = (domainName: string) => {
    const domainTypes = projectTypes.filter((p) => (p.domain || 'General Archetypes') === domainName);
    const domainIds = domainTypes.map((p) => p.id);
    const allSelected = domainTypes.every((p) => isArchetypeChecked(p));
    if (allSelected) {
      const idsToRemove = new Set(domainTypes.flatMap((p) => [p.id, p.code, ...(p.aliases || [])]));
      setApplicableProjectTypeIds((prev) => prev.filter((id) => !idsToRemove.has(id)));
    } else {
      setApplicableProjectTypeIds((prev) => Array.from(new Set([...prev, ...domainIds])));
    }
  };

  const filteredArchetypes = useMemo(() => {
    return projectTypes.filter((pt) => {
      const matchDomain = archDomainFilter === 'ALL' || (pt.domain || 'General Archetypes') === archDomainFilter;
      const matchSelected = !showSelectedOnly || isArchetypeChecked(pt);
      const q = archSearch.toLowerCase().trim();
      const matchQuery =
        q === '' ||
        pt.name.toLowerCase().includes(q) ||
        pt.code.toLowerCase().includes(q) ||
        (pt.domain && pt.domain.toLowerCase().includes(q)) ||
        (pt.category && pt.category.toLowerCase().includes(q)) ||
        pt.techStackTags.some((t) => t.toLowerCase().includes(q)) ||
        pt.description.toLowerCase().includes(q);
      return matchDomain && matchSelected && matchQuery;
    });
  }, [projectTypes, archDomainFilter, archSearch, showSelectedOnly, applicableProjectTypeIds]);

  const groupedArchetypes = useMemo(() => {
    const groups: Record<string, ProjectType[]> = {};
    filteredArchetypes.forEach((pt) => {
      const d = pt.domain || 'General Archetypes';
      if (!groups[d]) groups[d] = [];
      groups[d].push(pt);
    });
    return groups;
  }, [filteredArchetypes]);

  if (!isOpen) return null;

  const handleAddControl = () => {
    if (!newCtrlTitle.trim()) return;
    const ctrlItem: ChecklistControlItem = {
      id: `CTRL-${String(controls.length + 1).padStart(2, '0')}`,
      title: newCtrlTitle.trim(),
      method: newCtrlMethod,
      ruleBinding: newCtrlRule.trim() || undefined,
      passCriteria: newCtrlPass.trim() || 'Verification passes without error',
      remediationGuidance: newCtrlRemediation.trim() || 'Follow standard secure coding guidelines',
    };
    setControls((prev) => [...prev, ctrlItem]);
    setNewCtrlTitle('');
    setNewCtrlRule('');
    setNewCtrlPass('');
    setNewCtrlRemediation('');
    setShowAddCtrl(false);
  };

  const handleRemoveControl = (index: number) => {
    setControls((prev) => prev.filter((_, i) => i !== index));
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!title.trim() || !code.trim()) return;

    const selectedMod = modules.find((m) => m.id === moduleId);
    const today = new Date().toISOString().split('T')[0];
    const matchingPt = projectTypes.find((p) => p.name === projectName || p.id === projectName || p.code === projectName);

    const checklistToSave: SecurityChecklist = {
      id: initialData?.id || code.toLowerCase().replace(/[^a-z0-9]/g, '-'),
      code: code.trim(),
      title: title.trim(),
      moduleId,
      moduleName: selectedMod ? selectedMod.name : 'General Security Module',
      agentName,
      agent_name: agentName,
      projectName: projectName.trim() || 'All Projects',
      project_name: projectName.trim() || 'All Projects',
      projectId: projectId || (matchingPt ? matchingPt.id : ''),
      project_id: projectId || (matchingPt ? matchingPt.id : ''),
      version: version.trim() || 'v1.0.0',
      ownerPolicySource: ownerPolicySource.trim() || 'CISO InfoSec Policy',
      complianceFramework,
      standardRef: standardRef.trim() || 'General Policy',
      purpose: purpose.trim() || title.trim(),
      riskAddressed: riskAddressed.trim() || 'General Security Risk',
      requiredEvidence: requiredEvidence.trim() || 'Automated CI/CD Scanner Artifact',
      severity,
      enforcement,
      status,
      slaDays: Number(slaDays) || 7,
      defaultSelected,
      selected,
      applicableScope: applicableScope.trim() || 'Production & Staging Environments',
      applicableProjectTypeIds,
      description: description.trim() || purpose.trim(),
      author: initialData?.author || 'Current Administrator',
      createdAt: createdAt || today,
      updatedAt: today,
      controls: controls.length > 0 ? controls : [
        {
          id: 'CTRL-01',
          title: 'Automated test suite verification',
          method: 'AUTOMATED',
          passCriteria: 'Zero blocking violations reported',
          remediationGuidance: 'Remediate finding in source repository',
        },
      ],
    };

    onSave(checklistToSave);
    onClose();
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm animate-in fade-in">
      <div className="w-full max-w-4xl bg-surface-container-low border border-surface-container-high rounded-2xl shadow-2xl flex flex-col max-h-[92vh] overflow-hidden">
        {/* Modal Header */}
        <div className="p-6 bg-surface-container border-b border-surface-container-high/60 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-primary/10 border border-primary/30 flex items-center justify-center text-primary">
              <span className="material-symbols-outlined text-[24px]">
                {isEditing ? 'edit_note' : 'post_add'}
              </span>
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h2 className="text-lg font-headline font-bold text-on-surface">
                  {isEditing ? 'Update Security Checklist & Policy' : 'Create New Security Checklist'}
                </h2>
                <span className="px-2 py-0.5 rounded bg-primary/10 text-primary font-mono text-[10px] font-bold border border-primary/30">
                  {code || 'NEW'}
                </span>
              </div>
              <p className="text-xs text-outline mt-0.5">
                Configure purpose, risks addressed, required evidence, policy authority, default selection, and pass controls.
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

        {/* Modal Form */}
        <form onSubmit={handleSubmit} className="flex-1 overflow-y-auto p-6 space-y-6">
          {/* SECTION 1: Identification & Code */}
          <div className="p-4 sm:p-5 rounded-2xl bg-surface-container border border-surface-container-high space-y-4">
            <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-primary">
              <span className="material-symbols-outlined text-[16px]">fingerprint</span>
              <span>1. Identification & Execution Module</span>
            </div>

            {/* Row 1: Code (1 col), Title (2 cols), Version (1 col) */}
            <div className="grid grid-cols-1 sm:grid-cols-4 gap-3.5">
              <div>
                <label className="block text-xs font-semibold text-outline uppercase tracking-wider mb-1.5">
                  Checklist Code *
                </label>
                <input
                  type="text"
                  required
                  value={code}
                  onChange={(e) => setCode(e.target.value.toUpperCase())}
                  placeholder="CHK-AUTH-01"
                  className="w-full h-10 px-3.5 rounded-xl bg-surface-container-low border border-surface-container-high text-on-surface font-mono text-xs focus:outline-none focus:border-primary font-bold shadow-xs"
                />
              </div>

              <div className="sm:col-span-2">
                <label className="block text-xs font-semibold text-outline uppercase tracking-wider mb-1.5">
                  Checklist Title / Rule Name *
                </label>
                <input
                  type="text"
                  required
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  placeholder="e.g. Cryptographic Token & Session Hygiene"
                  className="w-full h-10 px-3.5 rounded-xl bg-surface-container-low border border-surface-container-high text-on-surface text-xs focus:outline-none focus:border-primary font-medium shadow-xs"
                />
              </div>

              <div>
                <label className="block text-xs font-semibold text-outline uppercase tracking-wider mb-1.5">
                  Version
                </label>
                <input
                  type="text"
                  value={version}
                  onChange={(e) => setVersion(e.target.value)}
                  placeholder="v1.0.0"
                  className="w-full h-10 px-3.5 rounded-xl bg-surface-container-low border border-surface-container-high text-on-surface text-xs font-mono focus:outline-none focus:border-primary shadow-xs"
                />
              </div>
            </div>

            {/* Row 2: Assigned Security Module (1/2) & Responsible AI Agent (1/2) */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
              <div>
                <label className="block text-xs font-semibold text-outline uppercase tracking-wider mb-1.5">
                  Assigned Security Module *
                </label>
                <div className="relative">
                  <select
                    value={moduleId}
                    onChange={(e) => {
                      const newMod = e.target.value;
                      setModuleId(newMod);
                      if (newMod === 'MOD-SAST') setAgentName('sast_agent');
                      else if (newMod === 'MOD-SCA') setAgentName('sca_agent');
                      else if (newMod === 'MOD-DAST') setAgentName('dast_agent');
                      else if (newMod === 'MOD-SECRETS') setAgentName('secrets_agent');
                      else if (newMod === 'MOD-IAC') setAgentName('iac_agent');
                      else if (newMod === 'MOD-AI_SECURITY') setAgentName('ai_security_agent');
                      else if (newMod === 'MOD-CONTAINER') setAgentName('container_agent');
                      else if (newMod === 'MOD-API_SECURITY') setAgentName('api_contract_agent');
                      else if (newMod === 'MOD-PRIVACY') setAgentName('privacy_agent');
                      else if (newMod === 'MOD-VERIFIER') setAgentName('poc_verifier_agent');
                      else if (newMod === 'MOD-RECON') setAgentName('recon_critic_agent');
                      else if (newMod === 'MOD-GATE') setAgentName('delta_gate_agent');
                    }}
                    className="w-full h-10 pl-3.5 pr-9 rounded-xl bg-surface-container-low border border-surface-container-high text-on-surface text-xs focus:outline-none focus:border-primary appearance-none cursor-pointer shadow-xs font-medium"
                  >
                    {modules.map((m) => (
                      <option key={m.id} value={m.id}>
                        {m.code} — {m.name}
                      </option>
                    ))}
                  </select>
                  <span className="material-symbols-outlined absolute right-3 top-2.5 text-[18px] text-outline pointer-events-none">
                    expand_more
                  </span>
                </div>
              </div>

              <div>
                <label className="block text-xs font-semibold text-outline uppercase tracking-wider mb-1.5">
                  Responsible AI Agent *
                </label>
                <div className="relative">
                  <select
                    value={agentName}
                    onChange={(e) => setAgentName(e.target.value)}
                    className="w-full h-10 pl-3.5 pr-9 rounded-xl bg-surface-container-low border border-surface-container-high text-on-surface text-xs focus:outline-none focus:border-primary appearance-none cursor-pointer shadow-xs font-semibold text-primary"
                  >
                    <option value="sast_agent">🤖 SAST Agent (Static Analysis)</option>
                    <option value="sca_agent">📦 SCA Agent (Dependencies)</option>
                    <option value="dast_agent">🌐 DAST Agent (Dynamic API)</option>
                    <option value="secrets_agent">🔑 Secrets Agent (Credentials)</option>
                    <option value="iac_agent">🏗️ IaC Agent (Cloud &amp; Infra)</option>
                    <option value="ai_security_agent">🧠 AI Security Agent (LLM &amp; Guardrails)</option>
                    <option value="container_agent">🐳 Container Agent (Docker &amp; K8s)</option>
                    <option value="api_contract_agent">⚡ API Contract Agent (BOLA &amp; Schema)</option>
                    <option value="privacy_agent">🛡️ Privacy Agent (GDPR &amp; PII)</option>
                    <option value="poc_verifier_agent">🔬 PoC Verifier (Adversarial Exploit)</option>
                    <option value="recon_critic_agent">🗺️ Recon Critic (Surface &amp; Ledger)</option>
                    <option value="delta_gate_agent">⚖️ Delta Gate Arbiter (Quality)</option>
                  </select>
                  <span className="material-symbols-outlined absolute right-3 top-2.5 text-[18px] text-primary pointer-events-none">
                    expand_more
                  </span>
                </div>
              </div>
            </div>

            {/* Row 3: Target Project Type, Enforcement Gate, Remediation SLA */}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3.5">
              <div>
                <label className="block text-xs font-semibold text-outline uppercase tracking-wider mb-1.5">
                  Target Project Type *
                </label>
                <div className="relative">
                  <select
                    value={projectName}
                    onChange={(e) => {
                      const selectedVal = e.target.value;
                      setProjectName(selectedVal);
                      const matchingPt = projectTypes.find(
                        (p) => p.name === selectedVal || p.id === selectedVal || p.code === selectedVal
                      );
                      if (matchingPt) {
                        setProjectId(matchingPt.id);
                        if (!applicableProjectTypeIds.includes(matchingPt.id)) {
                          setApplicableProjectTypeIds((prev) => [...prev, matchingPt.id]);
                        }
                      } else {
                        setProjectId('');
                      }
                    }}
                    className="w-full h-10 pl-9 pr-9 rounded-xl bg-surface-container-low border border-surface-container-high text-on-surface text-xs focus:outline-none focus:border-primary appearance-none cursor-pointer shadow-xs font-medium truncate"
                  >
                    <option value="All Projects">🌐 All Project Types (Global Baseline)</option>
                    {Object.entries(groupedProjectTypes).map(([domain, types]) => (
                      <optgroup key={domain} label={domain}>
                        {types.map((pt) => (
                          <option key={pt.id} value={pt.name}>
                            {pt.name} ({pt.code || pt.id})
                          </option>
                        ))}
                      </optgroup>
                    ))}
                  </select>
                  <span className="material-symbols-outlined absolute left-3 top-2.5 text-[16px] text-outline pointer-events-none">
                    category
                  </span>
                  <span className="material-symbols-outlined absolute right-3 top-2.5 text-[18px] text-outline pointer-events-none">
                    expand_more
                  </span>
                </div>
              </div>

              <div>
                <label className="block text-xs font-semibold text-outline uppercase tracking-wider mb-1.5">
                  Enforcement Gate *
                </label>
                <div className="relative">
                  <select
                    value={enforcement}
                    onChange={(e) =>
                      setEnforcement(e.target.value as SecurityChecklist['enforcement'])
                    }
                    className="w-full h-10 pl-3.5 pr-9 rounded-xl bg-surface-container-low border border-surface-container-high text-on-surface text-xs focus:outline-none focus:border-primary font-semibold appearance-none cursor-pointer shadow-xs"
                  >
                    <option value="BLOCKING">⛔ BLOCKING (Fails CI/CD Gate)</option>
                    <option value="WARNING">⚠️ WARNING (Audit Flag Only)</option>
                    <option value="INFORMATIONAL">ℹ️ INFORMATIONAL (Advisory)</option>
                  </select>
                  <span className="material-symbols-outlined absolute right-3 top-2.5 text-[18px] text-outline pointer-events-none">
                    expand_more
                  </span>
                </div>
              </div>

              <div>
                <label className="block text-xs font-semibold text-outline uppercase tracking-wider mb-1.5">
                  Remediation SLA *
                </label>
                <div className="flex items-center h-10 px-3.5 rounded-xl bg-surface-container-low border border-surface-container-high focus-within:border-primary focus-within:ring-1 focus-within:ring-primary/25 shadow-xs transition-all">
                  <span className="material-symbols-outlined text-[16px] text-outline mr-2 shrink-0">
                    schedule
                  </span>
                  <input
                    type="number"
                    min="1"
                    max="90"
                    value={slaDays}
                    onChange={(e) => setSlaDays(Number(e.target.value))}
                    className="w-12 bg-transparent text-on-surface font-bold text-xs focus:outline-none text-center"
                  />
                  <span className="text-xs text-outline font-medium">days to remediate</span>
                </div>
              </div>
            </div>
          </div>

          {/* SECTION 2: Policy Source, Purpose & Risk Addressed */}
          <div className="p-4 sm:p-5 rounded-2xl bg-surface-container border border-surface-container-high space-y-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-secondary">
                <span className="material-symbols-outlined text-[16px]">verified_user</span>
                <span>2. Policy Source, Purpose & Risk Governance</span>
              </div>
              <span className="text-[11px] text-outline">
                GRC & Compliance Governance Alignment
              </span>
            </div>

            {/* Row 1: Owner Policy Source (Col 1), Framework (Col 2), Standard Ref (Col 3) */}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3.5">
              <div>
                <label className="block text-xs font-semibold text-outline uppercase tracking-wider mb-1.5">
                  Owner / Policy Source *
                </label>
                <input
                  type="text"
                  required
                  value={ownerPolicySource}
                  onChange={(e) => setOwnerPolicySource(e.target.value)}
                  placeholder="e.g. CISO InfoSec Directive §3.1"
                  className="w-full h-10 px-3.5 rounded-xl bg-surface-container-low border border-surface-container-high text-on-surface text-xs focus:outline-none focus:border-primary font-medium shadow-xs"
                />
              </div>

              <div>
                <label className="block text-xs font-semibold text-outline uppercase tracking-wider mb-1.5">
                  Compliance Framework *
                </label>
                <div className="relative">
                  <select
                    value={complianceFramework}
                    onChange={(e) =>
                      setComplianceFramework(e.target.value as SecurityChecklist['complianceFramework'])
                    }
                    className="w-full h-10 pl-3.5 pr-9 rounded-xl bg-surface-container-low border border-surface-container-high text-on-surface text-xs focus:outline-none focus:border-primary appearance-none cursor-pointer shadow-xs font-medium"
                  >
                    <option value="OWASP ASVS">OWASP ASVS</option>
                    <option value="PCI-DSS v4.0">PCI-DSS v4.0</option>
                    <option value="SOC2 Type II">SOC2 Type II</option>
                    <option value="NIST 800-53">NIST 800-53</option>
                    <option value="ISO 27001">ISO 27001</option>
                    <option value="CIS Benchmark">CIS Benchmark</option>
                    <option value="Internal SecOps">Internal SecOps</option>
                  </select>
                  <span className="material-symbols-outlined absolute right-3 top-2.5 text-[18px] text-outline pointer-events-none">
                    expand_more
                  </span>
                </div>
              </div>

              <div>
                <label className="block text-xs font-semibold text-outline uppercase tracking-wider mb-1.5">
                  Article / Standard Section Ref
                </label>
                <input
                  type="text"
                  value={standardRef}
                  onChange={(e) => setStandardRef(e.target.value)}
                  placeholder="e.g. Section 4.1 / Req 6.2"
                  className="w-full h-10 px-3.5 rounded-xl bg-surface-container-low border border-surface-container-high text-on-surface text-xs focus:outline-none focus:border-primary shadow-xs"
                />
              </div>
            </div>

            {/* Suggestions Chips Row */}
            <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
              <span className="text-[10px] text-outline font-semibold">Policy Suggestions:</span>
              {[
                'CISO InfoSec Directive',
                'PCI-DSS v4.0 Req 6.2',
                'SOC2 CC6.1 Standard',
                'NIST SP 800-53',
                'CIS Benchmark v1.8',
                'AppSec Guild Charter',
              ].map((s) => (
                <button
                  key={s}
                  type="button"
                  onClick={() => setOwnerPolicySource(s)}
                  className="px-2.5 py-1 rounded-lg bg-surface-container-low hover:bg-surface-container-highest text-[10px] text-outline hover:text-on-surface border border-surface-container-high transition-colors cursor-pointer"
                >
                  {s}
                </button>
              ))}
            </div>

            {/* Row 2: Purpose & Risk Addressed Textareas */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5 pt-1">
              <div>
                <label className="block text-xs font-semibold text-outline uppercase tracking-wider mb-1.5">
                  Purpose / Business Objective (purpose) *
                </label>
                <textarea
                  rows={3}
                  required
                  value={purpose}
                  onChange={(e) => setPurpose(e.target.value)}
                  placeholder="State the explicit security objective, requirement rationale, and validation purpose..."
                  className="w-full h-24 p-3 rounded-xl bg-surface-container-low border border-surface-container-high text-on-surface text-xs focus:outline-none focus:border-primary resize-none shadow-xs leading-relaxed"
                />
              </div>

              <div>
                <label className="block text-xs font-semibold text-outline uppercase tracking-wider mb-1.5">
                  Risk Addressed (risk_addre) *
                </label>
                <textarea
                  rows={3}
                  required
                  value={riskAddressed}
                  onChange={(e) => setRiskAddressed(e.target.value)}
                  placeholder="e.g. Broken Authentication, SQL Injection, Privilege Escalation, Credential Leakage..."
                  className="w-full h-24 p-3 rounded-xl bg-surface-container-low border border-surface-container-high text-on-surface text-xs focus:outline-none focus:border-primary resize-none shadow-xs leading-relaxed"
                />
              </div>
            </div>

            {/* Quick Threat Chips for Risk Addressed */}
            <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
              <span className="text-[10px] text-outline font-semibold">Quick Threat Tags:</span>
              {[
                'Broken Access Control',
                'SQL/NoSQL Injection',
                'Credential Leakage',
                'Session Hijacking',
                'Container Escape',
                'BOLA/IDOR',
                'Supply Chain Poisoning',
                'PII Data Exposure',
              ].map((threat) => (
                <button
                  key={threat}
                  type="button"
                  onClick={() =>
                    setRiskAddressed((prev) =>
                      prev ? `${prev}, ${threat}` : threat
                    )
                  }
                  className="px-2.5 py-1 rounded-lg bg-secondary/10 hover:bg-secondary/20 text-secondary text-[10.5px] font-medium border border-secondary/25 transition-colors cursor-pointer"
                >
                  +{threat}
                </button>
              ))}
            </div>

            {/* Row 3: Required Evidence (required_e) */}
            <div className="pt-1">
              <label className="block text-xs font-semibold text-outline uppercase tracking-wider mb-1.5">
                Required Evidence for Sign-Off (required_e) *
              </label>
              <input
                type="text"
                required
                value={requiredEvidence}
                onChange={(e) => setRequiredEvidence(e.target.value)}
                placeholder="e.g. Automated SAST Scan Artifact, Clean DAST Report, CycloneDX SBOM Proof..."
                className="w-full h-10 px-3.5 rounded-xl bg-surface-container-low border border-surface-container-high text-on-surface text-xs focus:outline-none focus:border-primary shadow-xs"
              />
              <div className="flex flex-wrap gap-1.5 mt-2">
                <span className="text-[10px] text-outline font-semibold self-center">Evidence Presets:</span>
                {[
                  'Automated SAST Scan Log (Zero Critical)',
                  'DAST Dynamic Endpoint Attestation',
                  'CycloneDX SBOM Attestation Document',
                  'GitLeaks Zero-Credential Proof',
                  'Checkov IaC Gatekeeper Audit Log',
                  'Code Review Sign-Off Artifact',
                ].map((ev) => (
                  <button
                    key={ev}
                    type="button"
                    onClick={() => setRequiredEvidence(ev)}
                    className="px-2.5 py-1 rounded-lg bg-surface-container-low hover:bg-surface-container-highest text-[10px] text-outline hover:text-on-surface border border-surface-container-high transition-colors cursor-pointer"
                  >
                    {ev}
                  </button>
                ))}
              </div>
            </div>
          </div>

          {/* SECTION 3: Severity, Defaults & Selection Flags */}
          <div className="p-4 sm:p-5 rounded-2xl bg-surface-container border border-surface-container-high space-y-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-tertiary">
                <span className="material-symbols-outlined text-[16px]">tune</span>
                <span>3. Severity, Scope & Selection Defaults</span>
              </div>
              <span className="text-[11px] text-outline">
                Target Calibration & Pre-selection
              </span>
            </div>

            {/* Row 1: Severity (Col 1), Scope (Col 2), Lifecycle Status (Col 3) - All h-10 aligned! */}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3.5">
              <div>
                <label className="block text-xs font-semibold text-outline uppercase tracking-wider mb-1.5">
                  Severity Rating *
                </label>
                <div className="grid grid-cols-4 gap-1.5 h-10">
                  {(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const).map((sev) => (
                    <button
                      key={sev}
                      type="button"
                      onClick={() => setSeverity(sev)}
                      className={`h-full rounded-xl text-[10.5px] font-bold border transition-all flex items-center justify-center cursor-pointer ${
                        severity === sev
                          ? sev === 'CRITICAL'
                            ? 'bg-error text-on-error border-error shadow-sm'
                            : sev === 'HIGH'
                            ? 'bg-tertiary text-on-tertiary border-tertiary shadow-sm'
                            : sev === 'MEDIUM'
                            ? 'bg-sky-500 text-black border-sky-500 shadow-sm'
                            : 'bg-primary text-on-primary border-primary shadow-sm'
                          : 'bg-surface-container-low text-outline border-surface-container-high hover:text-on-surface'
                      }`}
                    >
                      {sev.slice(0, 4)}
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <label className="block text-xs font-semibold text-outline uppercase tracking-wider mb-1.5">
                  Applicable Scope
                </label>
                <input
                  type="text"
                  value={applicableScope}
                  onChange={(e) => setApplicableScope(e.target.value)}
                  placeholder="e.g. Production & Staging Enclaves"
                  className="w-full h-10 px-3.5 rounded-xl bg-surface-container-low border border-surface-container-high text-on-surface text-xs focus:outline-none focus:border-primary shadow-xs"
                />
              </div>

              <div>
                <label className="block text-xs font-semibold text-outline uppercase tracking-wider mb-1.5">
                  Lifecycle Status
                </label>
                <div className="relative">
                  <select
                    value={status}
                    onChange={(e) =>
                      setStatus(e.target.value as SecurityChecklist['status'])
                    }
                    className="w-full h-10 pl-3.5 pr-9 rounded-xl bg-surface-container-low border border-surface-container-high text-on-surface text-xs focus:outline-none focus:border-primary appearance-none cursor-pointer shadow-xs font-medium"
                  >
                    <option value="ACTIVE">ACTIVE (Arming Live Scans)</option>
                    <option value="DRAFT">DRAFT (Under Review)</option>
                    <option value="DEPRECATED">DEPRECATED</option>
                  </select>
                  <span className="material-symbols-outlined absolute right-3 top-2.5 text-[18px] text-outline pointer-events-none">
                    expand_more
                  </span>
                </div>
              </div>
            </div>

            {/* Row 2: Toggle Switches for default_selected and selected */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5 pt-1">
              {/* default_sel Toggle */}
              <div className="p-4 rounded-xl bg-surface-container-low border border-surface-container-high flex items-center justify-between min-h-[74px]">
                <div className="space-y-0.5 pr-3">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-bold text-on-surface">
                      Default Selected (default_sel)
                    </span>
                    <span
                      className={`px-1.5 py-0.2 rounded text-[9px] font-bold ${
                        defaultSelected
                          ? 'bg-secondary/20 text-secondary'
                          : 'bg-outline/20 text-outline'
                      }`}
                    >
                      {defaultSelected ? 'ENABLED' : 'DISABLED'}
                    </span>
                  </div>
                  <span className="text-[11px] text-outline block leading-relaxed">
                    Auto-selected and armed by default when new projects or baseline scans are created.
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => setDefaultSelected(!defaultSelected)}
                  className={`w-12 h-6 flex items-center rounded-full p-1 transition-colors shrink-0 cursor-pointer ${
                    defaultSelected ? 'bg-secondary justify-end' : 'bg-surface-container-highest justify-start'
                  }`}
                >
                  <div className="w-4 h-4 rounded-full bg-surface-container-lowest shadow-md" />
                </button>
              </div>

              {/* selected Toggle */}
              <div className="p-4 rounded-xl bg-surface-container-low border border-surface-container-high flex items-center justify-between min-h-[74px]">
                <div className="space-y-0.5 pr-3">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-bold text-on-surface">
                      Active Selection (selected)
                    </span>
                    <span
                      className={`px-1.5 py-0.2 rounded text-[9px] font-bold ${
                        selected
                          ? 'bg-primary/20 text-primary'
                          : 'bg-outline/20 text-outline'
                      }`}
                    >
                      {selected ? 'ACTIVE' : 'INACTIVE'}
                    </span>
                  </div>
                  <span className="text-[11px] text-outline block leading-relaxed">
                    Currently included and evaluated in the fleet validation roster.
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => setSelected(!selected)}
                  className={`w-12 h-6 flex items-center rounded-full p-1 transition-colors shrink-0 cursor-pointer ${
                    selected ? 'bg-primary justify-end' : 'bg-surface-container-highest justify-start'
                  }`}
                >
                  <div className="w-4 h-4 rounded-full bg-surface-container-lowest shadow-md" />
                </button>
              </div>
            </div>

            {/* Enhanced Bound Architecture Types Section */}
            <div className="space-y-3 pt-1">
              {/* Header with Title, Counts & Bulk Actions */}
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div className="flex items-center gap-2 flex-wrap">
                  <label className="text-xs font-bold text-outline uppercase tracking-wider">
                    Bound Architecture Types
                  </label>
                  <span className="px-2 py-0.5 rounded-full bg-primary/15 text-primary text-[11px] font-mono font-bold border border-primary/25">
                    {applicableProjectTypeIds.length} of {projectTypes.length} selected
                  </span>
                </div>

                <div className="flex items-center gap-1.5 flex-wrap">
                  <button
                    type="button"
                    onClick={handleSelectAllArchetypes}
                    className="px-2.5 py-1 rounded-lg bg-surface-container-highest hover:bg-surface-bright text-[11px] font-semibold text-on-surface transition-colors cursor-pointer border border-surface-container-high"
                  >
                    Select All ({projectTypes.length})
                  </button>
                  {applicableProjectTypeIds.length > 0 && (
                    <button
                      type="button"
                      onClick={handleClearAllArchetypes}
                      className="px-2.5 py-1 rounded-lg bg-error-container/20 hover:bg-error-container/30 text-[11px] font-semibold text-error transition-colors cursor-pointer border border-error/30"
                    >
                      Clear Selection
                    </button>
                  )}
                  <div className="h-4 w-px bg-surface-container-high mx-0.5 hidden sm:block" />
                  <button
                    type="button"
                    onClick={() => setShowSelectedOnly(!showSelectedOnly)}
                    className={`px-2.5 py-1 rounded-lg text-[11px] font-semibold transition-colors cursor-pointer border ${
                      showSelectedOnly
                        ? 'bg-primary text-white border-primary shadow-xs'
                        : 'bg-surface-container hover:bg-surface-container-high text-outline hover:text-on-surface border-surface-container-high'
                    }`}
                  >
                    Selected ({applicableProjectTypeIds.length})
                  </button>
                  <button
                    type="button"
                    onClick={() => setArchViewMode(archViewMode === 'grouped' ? 'grid' : 'grouped')}
                    className="px-2.5 py-1 rounded-lg bg-surface-container hover:bg-surface-container-high text-[11px] font-semibold text-outline hover:text-on-surface transition-colors cursor-pointer border border-surface-container-high flex items-center gap-1"
                    title={archViewMode === 'grouped' ? 'Switch to Flat Grid' : 'Switch to Grouped by Domain'}
                  >
                    <span className="material-symbols-outlined text-[13px]">
                      {archViewMode === 'grouped' ? 'grid_view' : 'folder'}
                    </span>
                    <span>{archViewMode === 'grouped' ? 'Grouped' : 'Flat'}</span>
                  </button>
                </div>
              </div>

              {/* Search Bar & Domain Filters */}
              <div className="space-y-2">
                <div className="relative">
                  <span className="material-symbols-outlined absolute left-3 top-2.5 text-[16px] text-outline">
                    search
                  </span>
                  <input
                    type="text"
                    value={archSearch}
                    onChange={(e) => setArchSearch(e.target.value)}
                    placeholder="Search 90 archetypes by name, code, domain, or technology..."
                    className="w-full pl-9 pr-8 py-2 rounded-xl bg-surface-container-low border border-surface-container-high text-on-surface text-xs placeholder:text-outline/60 focus:outline-none focus:border-primary transition-colors"
                  />
                  {archSearch && (
                    <button
                      type="button"
                      onClick={() => setArchSearch('')}
                      className="absolute right-2.5 top-2.5 text-outline hover:text-on-surface cursor-pointer"
                    >
                      <span className="material-symbols-outlined text-[15px]">close</span>
                    </button>
                  )}
                </div>

                {/* Domain Filter Pills Bar */}
                <div className="flex items-center gap-1 overflow-x-auto pb-1 scrollbar-none">
                  <button
                    type="button"
                    onClick={() => setArchDomainFilter('ALL')}
                    className={`px-2.5 py-1 rounded-full text-[10.5px] font-semibold whitespace-nowrap transition-all cursor-pointer border ${
                      archDomainFilter === 'ALL'
                        ? 'bg-primary text-white border-primary shadow-xs'
                        : 'bg-surface-container-low hover:bg-surface-container-high text-outline hover:text-on-surface border-surface-container-high'
                    }`}
                  >
                    All Domains ({projectTypes.length})
                  </button>
                  {Object.entries(domainCounts).map(([domainName, count]) => {
                    const domainItems = projectTypes.filter((p) => (p.domain || 'General Archetypes') === domainName);
                    const selectedCount = domainItems.filter((p) => isArchetypeChecked(p)).length;

                    return (
                      <button
                        key={domainName}
                        type="button"
                        onClick={() => setArchDomainFilter(domainName)}
                        className={`px-2.5 py-1 rounded-full text-[10.5px] font-semibold whitespace-nowrap transition-all cursor-pointer border flex items-center gap-1.5 ${
                          archDomainFilter === domainName
                            ? 'bg-primary text-white border-primary shadow-xs'
                            : 'bg-surface-container-low hover:bg-surface-container-high text-outline hover:text-on-surface border-surface-container-high'
                        }`}
                      >
                        <span>{domainName}</span>
                        <span className={`px-1 py-0.2 rounded-full text-[9px] ${
                          archDomainFilter === domainName ? 'bg-white/20 text-white' : 'bg-surface-container-highest text-outline'
                        }`}>
                          {selectedCount > 0 ? `${selectedCount}/${count}` : count}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Selected Archetypes Chips Quick Preview */}
              {applicableProjectTypeIds.length > 0 && !showSelectedOnly && (
                <div className="p-2.5 rounded-xl bg-surface-container-low/70 border border-primary/20 space-y-1.5 animate-in fade-in">
                  <div className="flex items-center justify-between text-[11px]">
                    <span className="font-semibold text-primary flex items-center gap-1">
                      <span className="material-symbols-outlined text-[14px]">check_circle</span>
                      <span>Active Enforced Archetypes ({applicableProjectTypeIds.length}):</span>
                    </span>
                    <button
                      type="button"
                      onClick={handleClearAllArchetypes}
                      className="text-[10px] text-outline hover:text-error transition-colors cursor-pointer"
                    >
                      Deselect all
                    </button>
                  </div>
                  <div className="flex flex-wrap gap-1 max-h-20 overflow-y-auto pr-1">
                    {projectTypes
                      .filter((p) => isArchetypeChecked(p))
                      .map((pt) => (
                        <span
                          key={pt.id}
                          className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-primary/10 border border-primary/30 text-primary text-[10.5px] font-medium"
                        >
                          <span className="truncate max-w-[200px]" title={pt.name}>
                            {pt.name}
                          </span>
                          <button
                            type="button"
                            onClick={() => toggleProjectType(pt)}
                            className="hover:text-error cursor-pointer"
                            title={`Remove ${pt.name}`}
                          >
                            <span className="material-symbols-outlined text-[12px]">close</span>
                          </button>
                        </span>
                      ))}
                  </div>
                </div>
              )}

              {/* Scrollable Archetypes Card Area */}
              <div className="p-3 rounded-xl bg-surface-container-low border border-surface-container-high max-h-72 sm:max-h-80 overflow-y-auto space-y-3">
                {filteredArchetypes.length === 0 ? (
                  <div className="py-8 text-center text-outline space-y-2">
                    <span className="material-symbols-outlined text-[28px] opacity-40">
                      manage_search
                    </span>
                    <p className="text-xs">
                      No architecture types match your filter &ldquo;{archSearch}&rdquo;.
                    </p>
                    <button
                      type="button"
                      onClick={() => {
                        setArchSearch('');
                        setArchDomainFilter('ALL');
                        setShowSelectedOnly(false);
                      }}
                      className="px-3 py-1 rounded-lg bg-surface-container hover:bg-surface-container-high text-xs font-semibold text-primary transition-colors cursor-pointer"
                    >
                      Reset Filters
                    </button>
                  </div>
                ) : archViewMode === 'grouped' ? (
                  /* GROUPED VIEW BY DOMAIN */
                  Object.entries(groupedArchetypes).map(([domainName, items]) => {
                    const allSelected = items.every((p) => isArchetypeChecked(p));
                    const selectedCount = items.filter((p) => isArchetypeChecked(p)).length;

                    return (
                      <div key={domainName} className="space-y-2">
                        {/* Domain Group Header */}
                        <div className="flex items-center justify-between py-1 px-1.5 border-b border-surface-container-high/60 bg-surface-container-low/90 sticky top-0 z-10 backdrop-blur-xs">
                          <div className="flex items-center gap-2">
                            <span className="text-xs font-bold text-on-surface">
                              {domainName}
                            </span>
                            <span className="px-1.5 py-0.2 rounded-full text-[9px] font-mono font-bold bg-primary/10 text-primary border border-primary/25">
                              {selectedCount} / {items.length} bound
                            </span>
                          </div>
                          <button
                            type="button"
                            onClick={() => handleToggleDomainGroup(domainName)}
                            className="text-[10px] font-semibold text-secondary hover:underline cursor-pointer"
                          >
                            {allSelected ? 'Deselect All in Domain' : `Select All in ${domainName}`}
                          </button>
                        </div>

                        {/* Domain Archetypes Grid */}
                        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                          {items.map((pt) => {
                            const checked = isArchetypeChecked(pt);

                            return (
                              <button
                                key={pt.id}
                                type="button"
                                onClick={() => toggleProjectType(pt)}
                                className={`flex items-start gap-2.5 p-2.5 rounded-xl text-left transition-all border cursor-pointer group ${
                                  checked
                                    ? 'bg-primary/10 border-primary text-on-surface shadow-xs'
                                    : 'bg-surface-container/60 hover:bg-surface-container border-transparent hover:border-surface-container-high text-outline hover:text-on-surface'
                                }`}
                              >
                                <span className={`material-symbols-outlined text-[18px] shrink-0 mt-0.5 ${
                                  checked ? 'text-primary' : 'text-outline group-hover:text-on-surface'
                                }`}>
                                  {checked ? 'check_box' : 'check_box_outline_blank'}
                                </span>
                                <div className="min-w-0 flex-1">
                                  <div className="flex items-center justify-between gap-1 mb-0.5">
                                    <span className="font-mono text-[9px] font-bold text-primary px-1.5 py-0.2 rounded bg-surface-container-highest">
                                      {pt.code}
                                    </span>
                                    <span className={`text-[9px] font-bold px-1 py-0.2 rounded ${
                                      pt.riskTier.includes('Tier 1')
                                        ? 'bg-error-container/20 text-error'
                                        : pt.riskTier.includes('Tier 2')
                                        ? 'bg-tertiary-container/20 text-tertiary'
                                        : 'bg-primary/10 text-primary'
                                    }`}>
                                      {pt.riskTier.split(' - ')[0]}
                                    </span>
                                  </div>
                                  <div className="text-xs font-semibold text-inherit leading-snug" title={pt.name}>
                                    {pt.name}
                                  </div>
                                  {pt.category && (
                                    <div className="text-[10px] text-outline truncate mt-0.5">
                                      {pt.category}
                                    </div>
                                  )}
                                </div>
                              </button>
                            );
                          })}
                        </div>
                      </div>
                    );
                  })
                ) : (
                  /* FLAT GRID VIEW */
                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                    {filteredArchetypes.map((pt) => {
                      const checked = isArchetypeChecked(pt);

                      return (
                        <button
                          key={pt.id}
                          type="button"
                          onClick={() => toggleProjectType(pt)}
                          className={`flex items-start gap-2.5 p-2.5 rounded-xl text-left transition-all border cursor-pointer group ${
                            checked
                              ? 'bg-primary/10 border-primary text-on-surface shadow-xs'
                              : 'bg-surface-container/60 hover:bg-surface-container border-transparent hover:border-surface-container-high text-outline hover:text-on-surface'
                          }`}
                        >
                          <span className={`material-symbols-outlined text-[18px] shrink-0 mt-0.5 ${
                            checked ? 'text-primary' : 'text-outline group-hover:text-on-surface'
                          }`}>
                            {checked ? 'check_box' : 'check_box_outline_blank'}
                          </span>
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center justify-between gap-1 mb-0.5">
                              <span className="font-mono text-[9px] font-bold text-primary px-1.5 py-0.2 rounded bg-surface-container-highest">
                                {pt.code}
                              </span>
                              {pt.domain && (
                                <span className="text-[9px] font-semibold text-secondary truncate max-w-[100px]" title={pt.domain}>
                                  {pt.domain}
                                </span>
                              )}
                            </div>
                            <div className="text-xs font-semibold text-inherit leading-snug" title={pt.name}>
                              {pt.name}
                            </div>
                            {pt.category && (
                              <div className="text-[10px] text-outline truncate mt-0.5">
                                {pt.category}
                              </div>
                            )}
                          </div>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* SECTION 4: Sub-Control Checks */}
          <div className="p-4 rounded-xl bg-surface-container border border-surface-container-high space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-on-surface">
                <span className="material-symbols-outlined text-secondary text-[16px]">
                  checklist
                </span>
                <span>4. Control Verification Items ({controls.length})</span>
              </div>

              {!showAddCtrl && (
                <button
                  type="button"
                  onClick={() => setShowAddCtrl(true)}
                  className="px-2.5 py-1 rounded-lg bg-surface-container-high hover:bg-surface-bright text-xs text-primary transition-colors flex items-center gap-1 cursor-pointer"
                >
                  <span className="material-symbols-outlined text-[15px]">add</span>
                  <span>Add Control Check</span>
                </button>
              )}
            </div>

            {/* Current controls */}
            <div className="space-y-2">
              {controls.map((ctrl, idx) => (
                <div
                  key={ctrl.id || idx}
                  className="p-3 rounded-xl bg-surface-container-low border border-surface-container-high flex items-start justify-between gap-3 text-xs"
                >
                  <div className="space-y-1 flex-1 min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="px-1.5 py-0.5 rounded bg-surface-container-highest font-mono text-[10px] text-primary font-bold">
                        {ctrl.id || `CTRL-${idx + 1}`}
                      </span>
                      <span className="font-semibold text-on-surface truncate">
                        {ctrl.title}
                      </span>
                      <span className="px-1.5 py-0.2 rounded bg-primary/15 text-primary text-[10px] uppercase font-bold">
                        {ctrl.method}
                      </span>
                    </div>
                    {ctrl.ruleBinding && (
                      <div className="text-[11px] font-mono text-outline">
                        Rule: <span className="text-secondary">{ctrl.ruleBinding}</span>
                      </div>
                    )}
                    <div className="text-[11px] text-outline-variant">
                      Pass: <span className="text-on-surface-variant">{ctrl.passCriteria}</span>
                    </div>
                  </div>

                  <button
                    type="button"
                    onClick={() => handleRemoveControl(idx)}
                    className="p-1 rounded text-outline hover:text-error hover:bg-error-container/20 transition-colors"
                    title="Remove Control"
                  >
                    <span className="material-symbols-outlined text-[16px]">close</span>
                  </button>
                </div>
              ))}
            </div>

            {/* Sub-form to Add Control */}
            {showAddCtrl && (
              <div className="p-4 rounded-xl bg-surface-container-low border border-primary/30 space-y-3 animate-in fade-in">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold text-primary">New Verification Control</span>
                  <button
                    type="button"
                    onClick={() => setShowAddCtrl(false)}
                    className="text-outline hover:text-on-surface text-xs"
                  >
                    Cancel
                  </button>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <div className="sm:col-span-2">
                    <input
                      type="text"
                      value={newCtrlTitle}
                      onChange={(e) => setNewCtrlTitle(e.target.value)}
                      placeholder="Control Requirement Title (e.g. Prevent JWT alg none downgrade)"
                      className="w-full px-3 py-1.5 rounded-lg bg-surface-container border border-surface-container-high text-xs text-on-surface focus:outline-none focus:border-primary"
                    />
                  </div>
                  <div>
                    <select
                      value={newCtrlMethod}
                      onChange={(e) =>
                        setNewCtrlMethod(e.target.value as 'AUTOMATED' | 'HYBRID' | 'MANUAL')
                      }
                      className="w-full px-3 py-1.5 rounded-lg bg-surface-container border border-surface-container-high text-xs text-on-surface focus:outline-none focus:border-primary"
                    >
                      <option value="AUTOMATED">AUTOMATED</option>
                      <option value="HYBRID">HYBRID</option>
                      <option value="MANUAL">MANUAL</option>
                    </select>
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <input
                    type="text"
                    value={newCtrlRule}
                    onChange={(e) => setNewCtrlRule(e.target.value)}
                    placeholder="Scanner Rule Binding (e.g. sonar:S5659)"
                    className="w-full px-3 py-1.5 rounded-lg bg-surface-container border border-surface-container-high text-xs text-on-surface font-mono focus:outline-none focus:border-primary"
                  />
                  <input
                    type="text"
                    value={newCtrlPass}
                    onChange={(e) => setNewCtrlPass(e.target.value)}
                    placeholder="Pass Criteria (e.g. 0 matching violations)"
                    className="w-full px-3 py-1.5 rounded-lg bg-surface-container border border-surface-container-high text-xs text-on-surface focus:outline-none focus:border-primary"
                  />
                </div>

                <input
                  type="text"
                  value={newCtrlRemediation}
                  onChange={(e) => setNewCtrlRemediation(e.target.value)}
                  placeholder="Remediation Guidance (e.g. Whitelist RS256/ES256 in jwt.verify)"
                  className="w-full px-3 py-1.5 rounded-lg bg-surface-container border border-surface-container-high text-xs text-on-surface focus:outline-none focus:border-primary"
                />

                <div className="flex justify-end gap-2 pt-1">
                  <button
                    type="button"
                    onClick={handleAddControl}
                    className="px-3 py-1.5 rounded-lg bg-primary text-on-primary text-xs font-bold hover:bg-primary-fixed transition-colors"
                  >
                    Save Control Check
                  </button>
                </div>
              </div>
            )}
          </div>

          {/* Audit Timestamp Footnote */}
          <div className="flex items-center justify-between text-[11px] text-outline px-1">
            <div className="flex items-center gap-4">
              <span>
                <strong>created_at:</strong> {createdAt || 'Auto-generated on save'}
              </span>
              <span>
                <strong>updated_at:</strong> {new Date().toISOString().split('T')[0]}
              </span>
            </div>
            <span>Standard Format: Sentinel Enterprise Schema v4.2</span>
          </div>

          {/* Form Actions Footer */}
          <div className="pt-4 border-t border-surface-container-high/60 flex items-center justify-end gap-3">
            <button
              type="button"
              onClick={onClose}
              className="h-10 px-5 rounded-xl bg-surface-container-high hover:bg-surface-bright text-xs font-semibold text-on-surface transition-colors cursor-pointer border border-surface-container-high"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="h-10 px-6 rounded-xl bg-primary text-on-primary hover:bg-primary-fixed text-xs font-bold transition-all shadow-md flex items-center gap-2 cursor-pointer shadow-sky-500/20"
            >
              <span className="material-symbols-outlined text-[18px]">save</span>
              <span>{isEditing ? 'Save Policy Changes' : 'Create & Register Checklist'}</span>
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
