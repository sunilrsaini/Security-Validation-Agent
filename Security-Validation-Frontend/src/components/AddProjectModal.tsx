import React, { useState, useEffect, useRef } from 'react';
import { MonitoredProject, UserRole } from '../types';
import { projectFormSchema } from '../schemas/projectSchema';
import { projectService } from '../services/projectService';
import { complianceService } from '../services/complianceService';
import { gitCloneService, GitValidateResponse } from '../services/gitCloneService';


interface AddProjectModalProps {
  isOpen: boolean;
  onClose: () => void;
  onAddProject: (project: MonitoredProject) => void;
  userRole: UserRole;
  onRoleChange?: (role: UserRole) => void;
}

export const AddProjectModal: React.FC<AddProjectModalProps> = ({
  isOpen,
  onClose,
  onAddProject,
  userRole,
  onRoleChange,
}) => {
  // Check if role is authorized (System Admin, Security Admin, Security User)
  const isAuthorized =
    userRole === 'system-admin' ||
    userRole === 'security-admin' ||
    userRole === 'security-user';

  // Backend submission & network states
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [apiError, setApiError] = useState<string | null>(null);

  // 1. Target Identification & VCS Source
  const [projectId, setProjectId] = useState('');
  const [name, setName] = useState('');
  const [gitlabUrl, setGitlabUrl] = useState('');
  const [defaultBranch, setDefaultBranch] = useState('main');
  const [isValidatingGit, setIsValidatingGit] = useState(false);
  const [gitValidationResult, setGitValidationResult] = useState<GitValidateResponse | null>(null);
  const [cloneOnSubmit, setCloneOnSubmit] = useState(false);
  const [projectType, setProjectType] = useState('Cloud-Native Microservices (MICRO-K8S)');

  // 2. Ownership & Governance
  const [leadArchitect, setLeadArchitect] = useState('');
  const [securityOwner, setSecurityOwner] = useState('');
  const [approvalGroup, setApprovalGroup] = useState('SecOps-Core-Reviewers');
  const [criticalityTier, setCriticalityTier] = useState('Tier-0 (Mission Critical / Ingress Enclave)');

  // 3. Classification, Environment & Cadence
  const [dataClassification, setDataClassification] = useState(
    'Restricted / PCI-DSS & PII (Level 4 - Maximum Enclave)'
  );
  const [environment, setEnvironment] = useState('Production (prod-primary-eu-west1)');
  const [reviewFrequency, setReviewFrequency] = useState(
    'Continuous / Every PR & Git Push (Real-Time)'
  );

  // 4. Description (Text Box)
  const [description, setDescription] = useState('');

  // 5. Governance & Environment Scope Tags
  const [selectedTags, setSelectedTags] = useState<string[]>([]);
  const [tagDropdownSelect, setTagDropdownSelect] = useState('');
  const [customTag, setCustomTag] = useState('');

  // 6. Baseline Compliance SLA Target
  const [complianceScore, setComplianceScore] = useState(100);
  const [healthState, setHealthState] = useState<'PASSED' | 'DEGRADED' | 'CRITICAL'>('PASSED');

  // Form error dictionary populated by Zod schema validation
  const [errors, setErrors] = useState<{ [key: string]: string }>({});

  // Multi-select dropdown state
  const [isTagDropdownOpen, setIsTagDropdownOpen] = useState(false);
  const [tagSearchFilter, setTagSearchFilter] = useState('');
  const tagDropdownRef = useRef<HTMLDivElement>(null);

  const availableTags = [
    'tier-0',
    'pci-scope',
    'zero-trust',
    'aws-east',
    'gcp-prod',
    'k8s-mesh',
    'hipaa',
    'soc2-type-2',
    'graphql-api',
    'sox-audit',
    'iso27001',
    'identity',
    'oauth2',
    'bigdata',
    'mtls',
    'internal-vpn',
  ];

  const [catalogDomains, setCatalogDomains] = useState<string[]>([]);
  const [catalogCategories, setCatalogCategories] = useState<string[]>([]);
  const [catalogItems, setCatalogItems] = useState<any[]>([]);

  useEffect(() => {
    async function loadCatalog() {
      try {
        const [domains, categories, allItems] = await Promise.all([
          projectService.getCatalogDomains(),
          projectService.getCatalogCategories(),
          projectService.getProjectCatalog(),
        ]);
        if (domains && domains.length > 0) {
          setCatalogDomains(domains);
        }
        if (categories && categories.length > 0) {
          setCatalogCategories(categories);
        }
        if (allItems && allItems.length > 0) {
          setCatalogItems(allItems);
        }
      } catch (err) {
        console.error('Failed to load project catalog standards:', err);
      }
    }
    loadCatalog();
  }, []);




  const dataClassificationOptions = [
    'Restricted / PCI-DSS & PII (Level 4 - Maximum Enclave)',
    'Confidential / Financial & Proprietary (Level 3)',
    'Internal / Enterprise Business Operations (Level 2)',
    'Public / Open Data & Non-Sensitive (Level 1)',
  ];

  const environmentOptions = [
    'Production (prod-primary-eu-west1)',
    'Production Multi-Region (prod-global-mesh)',
    'Staging & Pre-Prod (stage-us-east4)',
    'DMZ / External Ingress Edge',
    'Internal Enclave / Zero-Trust VPC',
    'Sandbox & Developer Testing',
  ];

  const reviewFrequencyOptions = [
    'Continuous / Every PR & Git Push (Real-Time)',
    'Daily Nightly Automated Scan (Scheduled)',
    'Weekly Sprint Security Gate',
    'Bi-Weekly Release Triage',
    'Monthly Comprehensive Governance Audit',
    'Quarterly Executive Compliance Attestation',
  ];

  const approvalGroupOptions = [
    'SecOps-Core-Reviewers',
    'AppSec Architecture Board',
    'Compliance & Risk Committee',
    'DevSecOps Production Signoff',
    'Payment Enclave Oversight Group',
  ];

  const criticalityTierOptions = [
    'Tier-0 (Mission Critical / Ingress Enclave)',
    'Tier-1 (High Impact / Internal Core)',
    'Tier-2 (Standard / Experimental)',
    'Tier-3 (Support / Internal Low Risk)',
  ];

  // Helper to remove error key as soon as the user starts correcting the field
  const clearError = (field: string) => {
    if (errors[field]) {
      setErrors((prev) => {
        const next = { ...prev };
        delete next[field];
        return next;
      });
    }
  };

  // Auto-generate project ID when name changes if not manually set
  useEffect(() => {
    if (name.trim()) {
      const slug = name
        .toUpperCase()
        .replace(/[^A-Z0-9]/g, '')
        .slice(0, 4);
      const randNum = Math.floor(10 + Math.random() * 89);
      if (!projectId || projectId.startsWith('PRJ-')) {
        setProjectId(`PRJ-${slug || 'APP'}-${randNum}`);
      }
    }
  }, [name]);

  // Handle escape key
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && isOpen) onClose();
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  // Handle click outside to close tag dropdown
  useEffect(() => {
    const handleClickOutside = (e: MouseEvent) => {
      if (tagDropdownRef.current && !tagDropdownRef.current.contains(e.target as Node)) {
        setIsTagDropdownOpen(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

  if (!isOpen) return null;

  const handleToggleTag = (tag: string) => {
    clearError('tags');
    if (selectedTags.includes(tag)) {
      setSelectedTags(selectedTags.filter((t) => t !== tag));
    } else {
      setSelectedTags([...selectedTags, tag]);
    }
  };

  const handleSelectTagFromDropdown = (e: React.ChangeEvent<HTMLSelectElement>) => {
    clearError('tags');
    const tag = e.target.value;
    if (tag && !selectedTags.includes(tag)) {
      setSelectedTags([...selectedTags, tag]);
    }
    setTagDropdownSelect('');
  };

  const handleAddCustomTag = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter' && customTag.trim()) {
      e.preventDefault();
      clearError('tags');
      const clean = customTag.trim().toLowerCase().replace(/\s+/g, '-');
      if (!selectedTags.includes(clean)) {
        setSelectedTags([...selectedTags, clean]);
      }
      setCustomTag('');
    }
  };


  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();

    if (!isAuthorized) {
      setErrors({ auth: 'Auditor role is restricted to read-only views.' });
      return;
    }

    // 1. Prepare raw form values for Zod validation
    const candidateData = {
      id: projectId.trim().toUpperCase(),
      name: name.trim().toLowerCase().replace(/\s+/g, '-'),
      gitlab_url: gitlabUrl.trim(),
      default_branch: defaultBranch.trim(),
      project_type: projectType.trim(),
      leadArchitect: leadArchitect.trim(),
      security_owner: securityOwner.trim(),
      description: description.trim(),
      data_classification: dataClassification.trim(),
      environment: environment.trim(),
      review_frequency: reviewFrequency.trim(),
      approval_group: approvalGroup.trim(),
      criticality_tier: criticalityTier.trim(),
      tags: selectedTags,
      complianceScore,
      healthState,
    };

    // 2. Validate strictly with Zod schema
    const validation = projectFormSchema.safeParse(candidateData);

    if (!validation.success) {
      const fieldErrors: { [key: string]: string } = {};
      validation.error.issues.forEach((issue) => {
        const path = issue.path[0] as string;
        if (path && !fieldErrors[path]) {
          fieldErrors[path] = issue.message;
        }
      });
      setErrors(fieldErrors);
      return;
    }

    // 3. Clear errors if validation succeeded
    setErrors({});
    setApiError(null);
    setIsSubmitting(true);

    const validatedData = validation.data;

    const initials = validatedData.leadArchitect
      .split(' ')
      .map((part) => part[0])
      .join('')
      .toUpperCase()
      .slice(0, 2) || 'SE';

    const isTier0 = validatedData.criticality_tier.includes('Tier-0');
    const isTier1 = validatedData.criticality_tier.includes('Tier-1');

    try {
      const backendPayload = {
        id: validatedData.id,
        name: validatedData.name,
        gitlab_url: validatedData.gitlab_url,
        default_branch: validatedData.default_branch || 'main',
        project_type: validatedData.project_type,
        owner: validatedData.leadArchitect,
        security_owner: validatedData.security_owner,
        description: validatedData.description,
        data_classification: validatedData.data_classification,
        environment: validatedData.environment,
        review_frequency: validatedData.review_frequency,
        approval_group: validatedData.approval_group,
        criticality_tier: validatedData.criticality_tier,
        governance_tags: validatedData.tags.length > 0 ? validatedData.tags : ['tier-0'],
        automated_validation_engines: {},
        tags: validatedData.tags.length > 0 ? validatedData.tags : ['tier-0'],
        armed_engines: {},
        leadArchitect: {
          name: validatedData.leadArchitect,
          initials,
          avatarColor: isTier0
            ? 'bg-primary/20 text-primary'
            : isTier1
              ? 'bg-secondary/20 text-secondary'
              : 'bg-surface-container-high text-on-surface',
        },
        complianceScore: validatedData.complianceScore,
        healthState: validatedData.healthState,
      };

      const createdProject = await projectService.createProject(backendPayload);

      // Trigger automatic background clone if user checked cloneOnSubmit
      if (cloneOnSubmit && createdProject?.id) {
        gitCloneService
          .cloneProject(createdProject.id, {
            branch_override: validatedData.default_branch,
          })
          .catch((err) => {
            console.warn('Initial git clone warning:', err);
          });
      }

      onAddProject(createdProject);
      onClose();
    } catch (err: any) {
      console.error('Failed to register project in backend:', err);
      const detail =
        err.detail ||
        err.message ||
        'Failed to register project target in backend fleet database. Please verify connection.';
      setApiError(detail);
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-3 sm:p-4 bg-black/70 backdrop-blur-xs animate-in fade-in duration-150">
      <div className="bg-surface-container-lowest border border-surface-container-high rounded-2xl max-w-4xl w-full max-h-[92vh] flex flex-col shadow-2xl overflow-hidden animate-in zoom-in-95 duration-150">
        {/* Modal Header */}
        <div className="px-space-md sm:px-space-lg py-space-md bg-surface-container-low border-b border-surface-container/60 flex items-center justify-between shrink-0">
          <div className="flex items-center gap-space-sm flex-wrap">
            <div className="p-2 rounded-xl bg-primary/15 text-primary">
              <span className="material-symbols-outlined text-[24px]">
                create_new_folder
              </span>
            </div>
            <div>
              <div className="flex items-center gap-2 flex-wrap">
                <h2 className="font-headline-sm text-lg sm:text-xl font-bold text-on-surface">
                  Onboard Target Project
                </h2>
                {isAuthorized ? (
                  <span className="font-code-sm text-[11px] px-2 py-0.5 rounded-full bg-secondary/15 text-secondary font-semibold flex items-center gap-1">
                    <span className="w-1.5 h-1.5 rounded-full bg-secondary"></span>
                    RBAC: AUTHORIZED
                  </span>
                ) : (
                  <span className="font-code-sm text-[11px] px-2 py-0.5 rounded-full bg-error-container text-error font-semibold flex items-center gap-1">
                    <span className="w-1.5 h-1.5 rounded-full bg-error"></span>
                    READ ONLY (AUDITOR)
                  </span>
                )}
                {/* Zod Integrity Shield Badge */}
                <span className="font-code-sm text-[10px] px-2 py-0.5 rounded-full bg-primary/10 border border-primary/20 text-primary font-bold flex items-center gap-1">
                  <span className="material-symbols-outlined text-[13px]">verified_user</span>
                  ZOD SCHEMA ACTIVE
                </span>
              </div>
              <p className="font-body-sm text-xs text-outline">
                Register repository target with complete governance schema, ownership matrix &amp; validation engines.
              </p>
            </div>
          </div>

          <button
            onClick={onClose}
            className="text-outline hover:text-on-surface p-1.5 rounded-xl hover:bg-surface-container transition-colors cursor-pointer"
            type="button"
          >
            <span className="material-symbols-outlined text-[22px]">close</span>
          </button>
        </div>

        {/* Modal Body / Scrollable Content */}
        <form onSubmit={handleSubmit} className="flex-1 overflow-y-auto p-space-md sm:p-space-lg space-y-space-md">
          {/* Validation Error Summary Alert */}
          {Object.keys(errors).length > 0 && (
            <div className="p-3.5 rounded-xl bg-error-container/20 border border-error/50 flex items-start gap-3 text-xs text-error font-body-sm animate-in fade-in duration-150">
              <span className="material-symbols-outlined text-[20px] shrink-0 text-error mt-0.5">
                warning
              </span>
              <div className="space-y-1">
                <div className="font-bold font-code-sm text-sm text-error">
                  Validation Failed ({Object.keys(errors).length} requirement{Object.keys(errors).length > 1 ? 's' : ''} not met):
                </div>
                <p className="text-on-surface-variant text-[11px]">
                  Please resolve the following schema constraints enforced by Zod before proceeding with registration:
                </p>
                <ul className="list-disc list-inside space-y-0.5 pt-0.5 font-code-sm text-[11px] text-error">
                  {Object.entries(errors).map(([field, msg]) => (
                    <li key={field}>
                      <strong className="underline">{field}</strong>: {msg}
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          )}

          {/* Backend API Error Banner */}
          {apiError && (
            <div className="p-3.5 rounded-xl bg-error-container/30 border border-error flex items-start justify-between gap-3 text-xs text-error font-body-sm animate-in fade-in duration-150">
              <div className="flex items-start gap-3">
                <span className="material-symbols-outlined text-[20px] shrink-0 text-error mt-0.5">
                  cloud_off
                </span>
                <div className="space-y-1">
                  <div className="font-bold font-code-sm text-sm text-error">
                    Backend Integration Error
                  </div>
                  <p className="text-on-surface text-[12px] font-medium">
                    {apiError}
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setApiError(null)}
                className="text-error hover:opacity-80 p-1 cursor-pointer"
              >
                <span className="material-symbols-outlined text-[16px]">close</span>
              </button>
            </div>
          )}

          {/* Permission Notice Banner */}
          {!isAuthorized ? (
            <div className="p-space-sm rounded-xl bg-error-container/20 border border-error/40 flex items-center justify-between gap-3 text-body-sm">
              <div className="flex items-center gap-2 text-error">
                <span className="material-symbols-outlined text-[20px]">block</span>
                <span>
                  Your active role (<strong>{userRole}</strong>) is read-only. System Admin, Security Admin, and Security Users can onboard projects.
                </span>
              </div>
              {onRoleChange && (
                <button
                  type="button"
                  onClick={() => onRoleChange('security-admin')}
                  className="px-2.5 py-1 rounded-lg bg-primary text-on-primary font-code-sm text-xs font-semibold hover:bg-primary-container transition-colors whitespace-nowrap cursor-pointer"
                >
                  Switch to Security Admin
                </button>
              )}
            </div>
          ) : (
            /* Authorized Active Role Indicator */
            <div className="flex items-center justify-between p-space-xs px-3 rounded-lg bg-surface-container-low border border-surface-container/40 text-xs font-code-sm flex-wrap gap-2">
              <div className="flex items-center gap-2">
                <span className="material-symbols-outlined text-secondary text-[16px]">
                  verified_user
                </span>
                <span className="text-outline">Active Role:</span>
                <span className="text-on-surface font-semibold capitalize">
                  {userRole.replace('-', ' ')}
                </span>
                <span className="text-secondary font-bold">
                  (Permitted: act:project.lifecycle_mgmt)
                </span>
              </div>
            </div>
          )}

          {/* Section 1: Target Identification & GitLab VCS Source */}
          <div className="space-y-space-sm">
            <div className="flex items-center justify-between border-b border-surface-container/40 pb-1">
              <h3 className="font-label-caps text-label-caps text-outline uppercase font-bold tracking-wider flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-primary"></span>
                1. Target Identity, GitLab VCS &amp; Type
              </h3>
              <span className="font-code-sm text-[10px] text-outline">
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-space-md">
              {/* id = Column(String, primary_key=True) */}
              <div>
                <label className="block font-body-sm text-xs font-semibold text-on-surface mb-1">
                  Project Key / Primary Key (<code className="font-mono text-primary font-bold">id</code>) <span className="text-error">*</span>
                </label>
                <div className="relative">
                  <input
                    type="text"
                    value={projectId}
                    onChange={(e) => {
                      setProjectId(e.target.value.toUpperCase());
                      clearError('id');
                    }}
                    placeholder="e.g. PRJ-MATC-87"
                    className={`w-full bg-surface-container-low text-primary font-mono px-3 py-2 rounded-xl text-body-sm focus:outline-none focus:ring-1 border shadow-inner font-bold transition-colors ${errors.id
                        ? 'border-error focus:ring-error bg-error/5'
                        : 'border-surface-container-high/60 focus:ring-primary'
                      }`}
                  />
                  <span className="absolute right-3 top-2.5 font-code-sm text-[10px] px-1.5 py-0.5 rounded bg-primary/10 text-primary font-bold">
                    PRIMARY KEY
                  </span>
                </div>
                {errors.id && (
                  <p className="text-error text-xs mt-1 font-code-sm flex items-center gap-1 animate-in fade-in duration-100">
                    <span className="material-symbols-outlined text-[14px]">error</span>
                    <span>{errors.id}</span>
                  </p>
                )}
              </div>

              {/* name = Column(String, nullable=False) */}
              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="block font-body-sm text-xs font-semibold text-on-surface">
                    Project Name (<code className="font-mono text-primary font-bold">name</code>) <span className="text-error">*</span>
                  </label>
                  {catalogItems.length > 0 && (
                    <span className="text-[10px] text-primary font-mono font-semibold">
                      90 Catalog Presets Available
                    </span>
                  )}
                </div>
                <input
                  type="text"
                  list="catalog-project-names"
                  value={name}
                  onChange={(e) => {
                    const val = e.target.value;
                    setName(val);
                    clearError('name');
                    // Auto-select standard domain & archetype if user typed/picked a standard project name
                    const matched = catalogItems.find(
                      (item) => item.name.toLowerCase() === val.trim().toLowerCase()
                    );
                    if (matched) {
                      setProjectType(`${matched.domain} (Standard Domain)`);
                    }
                  }}
                  placeholder="e.g. Enterprise RAG Knowledge Assistant or custom-name"
                  className={`w-full bg-surface-container-low text-on-surface placeholder:text-outline px-3 py-2 rounded-xl text-body-sm font-body-sm focus:outline-none focus:ring-1 border shadow-inner transition-colors ${errors.name
                      ? 'border-error focus:ring-error bg-error/5'
                      : 'border-surface-container-high/60 focus:ring-primary'
                    }`}
                />
                <datalist id="catalog-project-names">
                  {catalogItems.map((item) => (
                    <option key={item.id} value={item.name}>
                      [{item.domain}] {item.category}
                    </option>
                  ))}
                </datalist>
                {errors.name && (
                  <p className="text-error text-xs mt-1 font-code-sm flex items-center gap-1 animate-in fade-in duration-100">
                    <span className="material-symbols-outlined text-[14px]">error</span>
                    <span>{errors.name}</span>
                  </p>
                )}
              </div>
            </div>


            <div className="grid grid-cols-1 md:grid-cols-3 gap-space-md pt-1">
              {/* gitlab_url = Column(String, nullable=False) */}
              <div className="md:col-span-2">
                <label className="block font-body-sm text-xs font-semibold text-on-surface mb-1">
                  GitLab Repository URL (<code className="font-mono text-primary font-bold">gitlab_url</code>) <span className="text-error">*</span>
                </label>
                <div className="relative flex items-center">
                  <span className="material-symbols-outlined absolute left-3 text-primary text-[18px]">
                    terminal
                  </span>
                  <input
                    type="text"
                    value={gitlabUrl}
                    onChange={(e) => {
                      setGitlabUrl(e.target.value);
                      clearError('gitlab_url');
                    }}
                    placeholder="https://gitlab.corp.internal/payments/core-payment-gateway.git or git@gitlab.com:org/repo.git"
                    className={`w-full bg-surface-container-low text-on-surface placeholder:text-outline pl-9 pr-3 py-2 rounded-xl text-body-sm font-mono text-xs focus:outline-none focus:ring-1 border shadow-inner transition-colors ${errors.gitlab_url
                        ? 'border-error focus:ring-error bg-error/5'
                        : 'border-surface-container-high/60 focus:ring-primary'
                      }`}
                  />
                </div>
                {errors.gitlab_url && (
                  <p className="text-error text-xs mt-1 font-code-sm flex items-center gap-1 animate-in fade-in duration-100">
                    <span className="material-symbols-outlined text-[14px]">error</span>
                    <span>{errors.gitlab_url}</span>
                  </p>
                )}
              </div>

              {/* default_branch = Column(String, nullable=False) */}
              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="block font-body-sm text-xs font-semibold text-on-surface">
                    Branch Name (<code className="font-mono text-primary font-bold">default_branch</code>) <span className="text-error">*</span>
                  </label>
                  {gitlabUrl.trim() && (
                    <button
                      type="button"
                      disabled={isValidatingGit}
                      onClick={async () => {
                        setIsValidatingGit(true);
                        setGitValidationResult(null);
                        try {
                          const res = await gitCloneService.validateRepository({
                            repo_url: gitlabUrl.trim(),
                            branch: defaultBranch.trim() || 'main',
                          });
                          setGitValidationResult(res);
                        } catch (err: any) {
                          setGitValidationResult({
                            valid: false,
                            accessible: false,
                            branch_exists: false,
                            branches: [],
                            message: 'Could not connect to remote repository.',
                            error: err.detail || err.message,
                          });
                        } finally {
                          setIsValidatingGit(false);
                        }
                      }}
                      className="text-[10px] text-primary hover:underline font-semibold flex items-center gap-0.5 cursor-pointer disabled:opacity-50"
                      title="Validate branch existence via GitCloneService"
                    >
                      <span className="material-symbols-outlined text-[13px] animate-spin" style={{ display: isValidatingGit ? 'inline-block' : 'none' }}>
                        progress_activity
                      </span>
                      <span>{isValidatingGit ? 'Checking...' : 'Verify Branch'}</span>
                    </button>
                  )}
                </div>
                <div className="relative flex items-center">
                  <span className="material-symbols-outlined absolute left-3 text-outline text-[18px]">
                    fork_right
                  </span>
                  <input
                    type="text"
                    value={defaultBranch}
                    onChange={(e) => {
                      setDefaultBranch(e.target.value);
                      clearError('default_branch');
                      setGitValidationResult(null);
                    }}
                    placeholder="main"
                    className={`w-full bg-surface-container-low text-on-surface font-mono pl-9 pr-3 py-2 rounded-xl text-body-sm text-xs focus:outline-none focus:ring-1 border shadow-inner transition-colors ${errors.default_branch
                        ? 'border-error focus:ring-error bg-error/5'
                        : 'border-surface-container-high/60 focus:ring-primary'
                      }`}
                  />
                </div>
                {errors.default_branch && (
                  <p className="text-error text-xs mt-1 font-code-sm flex items-center gap-1 animate-in fade-in duration-100">
                    <span className="material-symbols-outlined text-[14px]">error</span>
                    <span>{errors.default_branch}</span>
                  </p>
                )}
              </div>
            </div>

            {/* Git Branch Validation Feedback Banner & Clone Onboard Option */}
            {gitValidationResult && (
              <div
                className={`p-3 rounded-xl border text-xs flex items-start gap-2.5 animate-in fade-in duration-150 ${gitValidationResult.branch_exists
                    ? 'bg-secondary/10 border-secondary/30 text-secondary'
                    : gitValidationResult.accessible
                      ? 'bg-sky-500/10 border-sky-500/30 text-sky-300'
                      : 'bg-error/10 border-error/30 text-error'
                  }`}
              >
                <span className="material-symbols-outlined text-[18px] shrink-0 mt-0.5">
                  {gitValidationResult.branch_exists
                    ? 'check_circle'
                    : gitValidationResult.accessible
                      ? 'help'
                      : 'cancel'}
                </span>
                <div className="space-y-1 flex-1">
                  <div className="font-semibold">{gitValidationResult.message}</div>
                  {gitValidationResult.branches && gitValidationResult.branches.length > 0 && (
                    <div className="flex items-center gap-1.5 flex-wrap pt-1 text-[11px]">
                      <span className="text-outline">Remote branches detected:</span>
                      {gitValidationResult.branches.slice(0, 5).map((b) => (
                        <button
                          key={b}
                          type="button"
                          onClick={() => {
                            setDefaultBranch(b);
                            clearError('default_branch');
                          }}
                          className={`px-1.5 py-0.5 rounded font-mono text-[10px] cursor-pointer ${defaultBranch === b
                              ? 'bg-primary text-white font-bold'
                              : 'bg-surface-container hover:bg-surface-container-high text-on-surface'
                            }`}
                        >
                          {b}
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* Optional Clone Repository on Onboard Checkbox */}
            <div className="flex items-center justify-between p-2.5 rounded-xl bg-surface-container-low/60 border border-surface-container/60 text-xs">
              <label className="flex items-center gap-2 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={cloneOnSubmit}
                  onChange={(e) => setCloneOnSubmit(e.target.checked)}
                  className="rounded border-outline text-primary focus:ring-primary w-4 h-4 cursor-pointer"
                />
                <span className="text-on-surface font-medium">
                  Clone repository workspace immediately from branch <code className="font-mono text-primary font-bold">"{defaultBranch || 'main'}"</code>
                </span>
              </label>
              <span className="text-[10px] font-mono text-outline px-2 py-0.5 rounded bg-surface-container">
                GitCloneService
              </span>
            </div>

            {/* project_type = Column(String, nullable=False) --- this is dropdown */}
            <div className="pt-1">
              <label className="block font-body-sm text-xs font-semibold text-on-surface mb-1">
                Project Type (<code className="font-mono text-primary font-bold">project_type</code>) <span className="text-secondary font-bold text-[11px]">(Dropdown)</span> <span className="text-error">*</span>
              </label>
              <select
                value={projectType}
                onChange={(e) => {
                  const val = e.target.value;
                  setProjectType(val);
                  clearError('project_type');
                }}
                className={`w-full bg-surface-container-low text-on-surface px-3 py-2 rounded-xl text-body-sm focus:outline-none focus:ring-1 border shadow-inner cursor-pointer font-medium transition-colors ${errors.project_type
                    ? 'border-error focus:ring-error bg-error/5'
                    : 'border-surface-container-high/60 focus:ring-primary'
                  }`}
              >

                <option value="">-- Select Target Project Architecture / Type --</option>
                {catalogDomains.length > 0 && (
                  <optgroup label="── 9 Standard Security Catalog Domains ──" className="font-bold text-primary">
                    {catalogDomains.map((dom) => (
                      <option key={dom} value={`${dom} (Standard Domain)`} className="text-on-surface font-normal">
                        {dom}
                      </option>
                    ))}
                  </optgroup>
                )}
                {catalogCategories.length > 0 && (
                  <optgroup label="── Catalog Architectural Categories & Archetypes ──" className="font-bold text-secondary">
                    {catalogCategories.map((cat) => (
                      <option key={cat} value={cat} className="text-on-surface font-normal">
                        {cat}
                      </option>
                    ))}
                  </optgroup>
                )}
              </select>


              {errors.project_type && (
                <p className="text-error text-xs mt-1 font-code-sm flex items-center gap-1 animate-in fade-in duration-100">
                  <span className="material-symbols-outlined text-[14px]">error</span>
                  <span>{errors.project_type}</span>
                </p>
              )}
            </div>
          </div>

          {/* Section 2: Ownership, Governance & Criticality */}
          <div className="space-y-space-sm pt-space-xs border-t border-surface-container/40">
            <div className="flex items-center justify-between border-b border-surface-container/40 pb-1">
              <h3 className="font-label-caps text-label-caps text-outline uppercase font-bold tracking-wider flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-secondary"></span>
                2. Ownership, Governance &amp; Criticality
              </h3>
              <span className="font-code-sm text-[10px] text-outline">
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-space-md">
              {/* Lead Architect / AppSec Owner = Column(String, nullable=False) */}
              <div>
                <label className="block font-body-sm text-xs font-semibold text-on-surface mb-1">
                  Lead Architect / AppSec Owner <span className="text-error">*</span>
                </label>
                <div className="relative flex items-center">
                  <span className="material-symbols-outlined absolute left-3 text-outline text-[18px]">
                    person
                  </span>
                  <input
                    type="text"
                    value={leadArchitect}
                    onChange={(e) => {
                      setLeadArchitect(e.target.value);
                      clearError('leadArchitect');
                    }}
                    placeholder="e.g. Elena Vance"
                    className={`w-full bg-surface-container-low text-on-surface pl-9 pr-3 py-2 rounded-xl text-body-sm font-body-sm focus:outline-none focus:ring-1 border shadow-inner transition-colors ${errors.leadArchitect
                        ? 'border-error focus:ring-error bg-error/5'
                        : 'border-surface-container-high/60 focus:ring-primary'
                      }`}
                  />
                </div>
                {errors.leadArchitect && (
                  <p className="text-error text-xs mt-1 font-code-sm flex items-center gap-1 animate-in fade-in duration-100">
                    <span className="material-symbols-outlined text-[14px]">error</span>
                    <span>{errors.leadArchitect}</span>
                  </p>
                )}
              </div>

              {/* security_owner = Column(String, nullable=False) */}
              <div>
                <label className="block font-body-sm text-xs font-semibold text-on-surface mb-1">
                  Security Owner (<code className="font-mono text-primary font-bold">security_owner</code>) <span className="text-error">*</span>
                </label>
                <div className="relative flex items-center">
                  <span className="material-symbols-outlined absolute left-3 text-outline text-[18px]">
                    security
                  </span>
                  <input
                    type="text"
                    value={securityOwner}
                    onChange={(e) => {
                      setSecurityOwner(e.target.value);
                      clearError('security_owner');
                    }}
                    placeholder="e.g. Elena Vance (AppSec Lead)"
                    className={`w-full bg-surface-container-low text-on-surface pl-9 pr-3 py-2 rounded-xl text-body-sm font-body-sm focus:outline-none focus:ring-1 border shadow-inner transition-colors ${errors.security_owner
                        ? 'border-error focus:ring-error bg-error/5'
                        : 'border-surface-container-high/60 focus:ring-primary'
                      }`}
                  />
                </div>
                {errors.security_owner && (
                  <p className="text-error text-xs mt-1 font-code-sm flex items-center gap-1 animate-in fade-in duration-100">
                    <span className="material-symbols-outlined text-[14px]">error</span>
                    <span>{errors.security_owner}</span>
                  </p>
                )}
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-space-md pt-1">
              {/* approval_group = Column(String, nullable=False) */}
              <div>
                <label className="block font-body-sm text-xs font-semibold text-on-surface mb-1">
                  Approval Group (<code className="font-mono text-primary font-bold">approval_group</code>) <span className="text-error">*</span>
                </label>
                <select
                  value={approvalGroup}
                  onChange={(e) => {
                    setApprovalGroup(e.target.value);
                    clearError('approval_group');
                  }}
                  className={`w-full bg-surface-container-low text-on-surface px-3 py-2 rounded-xl text-body-sm focus:outline-none focus:ring-1 border shadow-inner cursor-pointer transition-colors ${errors.approval_group
                      ? 'border-error focus:ring-error bg-error/5'
                      : 'border-surface-container-high/60 focus:ring-primary'
                    }`}
                >
                  <option value="">-- Choose Assigned Approval Group --</option>
                  {approvalGroupOptions.map((grp) => (
                    <option key={grp} value={grp}>
                      {grp}
                    </option>
                  ))}
                </select>
                {errors.approvalGroup && (
                  <p className="text-error text-xs mt-1 font-code-sm flex items-center gap-1 animate-in fade-in duration-100">
                    <span className="material-symbols-outlined text-[14px]">error</span>
                    <span>{errors.approvalGroup}</span>
                  </p>
                )}
              </div>

              {/* Criticality Tier = Column(String, nullable=False) */}
              <div>
                <label className="block font-body-sm text-xs font-semibold text-on-surface mb-1">
                  Criticality Tier (<code className="font-mono text-primary font-bold">Criticality Tier</code>) <span className="text-error">*</span>
                </label>
                <select
                  value={criticalityTier}
                  onChange={(e) => {
                    setCriticalityTier(e.target.value);
                    clearError('criticality_tier');
                  }}
                  className={`w-full bg-surface-container-low text-on-surface px-3 py-2 rounded-xl text-body-sm focus:outline-none focus:ring-1 border shadow-inner cursor-pointer transition-colors ${errors.criticality_tier
                      ? 'border-error focus:ring-error bg-error/5'
                      : 'border-surface-container-high/60 focus:ring-primary'
                    }`}
                >
                  <option value="">-- Choose Criticality Tier --</option>
                  {criticalityTierOptions.map((tier) => (
                    <option key={tier} value={tier}>
                      {tier}
                    </option>
                  ))}
                </select>
                {errors.criticality_tier && (
                  <p className="text-error text-xs mt-1 font-code-sm flex items-center gap-1 animate-in fade-in duration-100">
                    <span className="material-symbols-outlined text-[14px]">error</span>
                    <span>{errors.criticality_tier}</span>
                  </p>
                )}
              </div>
            </div>
          </div>

          {/* Section 3: Classification, Environment & Review Cadence */}
          <div className="space-y-space-sm pt-space-xs border-t border-surface-container/40">
            <div className="flex items-center justify-between border-b border-surface-container/40 pb-1">
              <h3 className="font-label-caps text-label-caps text-outline uppercase font-bold tracking-wider flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-tertiary"></span>
                3. Classification, Environment &amp; Cadence
              </h3>
              <span className="font-code-sm text-[10px] text-outline">
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-space-md">
              {/* data_classification = Column(String, nullable=False)--- this is dropdown */}
              <div>
                <label className="block font-body-sm text-xs font-semibold text-on-surface mb-1">
                  Data Classification <span className="text-secondary font-bold text-[11px]">(Dropdown)</span> <span className="text-error">*</span>
                </label>
                <select
                  value={dataClassification}
                  onChange={(e) => {
                    setDataClassification(e.target.value);
                    clearError('data_classification');
                  }}
                  className={`w-full bg-surface-container-low text-on-surface px-3 py-2 rounded-xl text-body-sm focus:outline-none focus:ring-1 border shadow-inner cursor-pointer transition-colors ${errors.data_classification
                      ? 'border-error focus:ring-error bg-error/5'
                      : 'border-surface-container-high/60 focus:ring-primary'
                    }`}
                >
                  <option value="">-- Choose Classification Level --</option>
                  {dataClassificationOptions.map((cls) => (
                    <option key={cls} value={cls}>
                      {cls}
                    </option>
                  ))}
                </select>
                {errors.data_classification && (
                  <p className="text-error text-xs mt-1 font-code-sm flex items-center gap-1 animate-in fade-in duration-100">
                    <span className="material-symbols-outlined text-[14px]">error</span>
                    <span>{errors.data_classification}</span>
                  </p>
                )}
              </div>

              {/* environment = Column(String, nullable=False) */}
              <div>
                <label className="block font-body-sm text-xs font-semibold text-on-surface mb-1">
                  Environment (<code className="font-mono text-primary font-bold">environment</code>) <span className="text-error">*</span>
                </label>
                <select
                  value={environment}
                  onChange={(e) => {
                    setEnvironment(e.target.value);
                    clearError('environment');
                  }}
                  className={`w-full bg-surface-container-low text-on-surface px-3 py-2 rounded-xl text-body-sm focus:outline-none focus:ring-1 border shadow-inner cursor-pointer transition-colors ${errors.environment
                      ? 'border-error focus:ring-error bg-error/5'
                      : 'border-surface-container-high/60 focus:ring-primary'
                    }`}
                >
                  <option value="">-- Choose Target Environment --</option>
                  {environmentOptions.map((env) => (
                    <option key={env} value={env}>
                      {env}
                    </option>
                  ))}
                </select>
                {errors.environment && (
                  <p className="text-error text-xs mt-1 font-code-sm flex items-center gap-1 animate-in fade-in duration-100">
                    <span className="material-symbols-outlined text-[14px]">error</span>
                    <span>{errors.environment}</span>
                  </p>
                )}
              </div>

              {/* review_frequency = Column(String, nullable=False) --- this is dropdown */}
              <div>
                <label className="block font-body-sm text-xs font-semibold text-on-surface mb-1">
                  Review Frequency <span className="text-secondary font-bold text-[11px]">(Dropdown)</span> <span className="text-error">*</span>
                </label>
                <select
                  value={reviewFrequency}
                  onChange={(e) => {
                    setReviewFrequency(e.target.value);
                    clearError('review_frequency');
                  }}
                  className={`w-full bg-surface-container-low text-on-surface px-3 py-2 rounded-xl text-body-sm focus:outline-none focus:ring-1 border shadow-inner cursor-pointer transition-colors ${errors.review_frequency
                      ? 'border-error focus:ring-error bg-error/5'
                      : 'border-surface-container-high/60 focus:ring-primary'
                    }`}
                >
                  <option value="">-- Choose Review Cadence --</option>
                  {reviewFrequencyOptions.map((freq) => (
                    <option key={freq} value={freq}>
                      {freq}
                    </option>
                  ))}
                </select>
                {errors.review_frequency && (
                  <p className="text-error text-xs mt-1 font-code-sm flex items-center gap-1 animate-in fade-in duration-100">
                    <span className="material-symbols-outlined text-[14px]">error</span>
                    <span>{errors.review_frequency}</span>
                  </p>
                )}
              </div>
            </div>
          </div>

          {/* Section 4: description = Column(String, nullable=False) -- this is text box */}
          <div className="space-y-space-sm pt-space-xs border-t border-surface-container/40">
            <div className="flex items-center justify-between border-b border-surface-container/40 pb-1">
              <label className="font-label-caps text-label-caps text-outline uppercase font-bold tracking-wider flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-primary-fixed"></span>
                4. Project Architectural Description (<code className="font-mono text-primary font-bold">description</code>) <span className="text-secondary font-bold text-[11px]">(Text Box)</span> <span className="text-error">*</span>
              </label>
              <span className="font-code-sm text-[10px] text-outline">
                Min 10 characters (Audit mandate)
              </span>
            </div>

            <textarea
              rows={3}
              value={description}
              onChange={(e) => {
                setDescription(e.target.value);
                clearError('description');
              }}
              placeholder="Detailed description of architectural scope, system boundaries, data flows, and risk factors (at least 10 characters)..."
              className={`w-full bg-surface-container-low text-on-surface placeholder:text-outline p-3 rounded-xl text-body-sm font-body-sm focus:outline-none focus:ring-1 border shadow-inner resize-y leading-relaxed transition-colors ${errors.description
                  ? 'border-error focus:ring-error bg-error/5'
                  : 'border-surface-container-high/60 focus:ring-primary'
                }`}
            />
            {errors.description && (
              <p className="text-error text-xs mt-1 font-code-sm flex items-center gap-1 animate-in fade-in duration-100">
                <span className="material-symbols-outlined text-[14px]">error</span>
                <span>{errors.description}</span>
              </p>
            )}
          </div>

          {/* Section 5: Governance & Environment Scope Tags (Interactive Multi-Select Dropdown with Checkboxes) */}
          <div className="space-y-space-sm pt-space-xs border-t border-surface-container/40">
            <div className="flex items-center justify-between border-b border-surface-container/40 pb-1">
              <h3 className="font-label-caps text-label-caps text-outline uppercase font-bold tracking-wider flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-secondary-fixed"></span>
                5. Governance &amp; Environment Scope Tags <span className="text-secondary font-bold text-[11px]">(Dropdown with Checkboxes)</span>
              </h3>
              <span className="font-code-sm text-[10px] text-outline">
                Selected: <strong className="text-secondary">{selectedTags.length}</strong> tag(s)
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-space-sm items-start">
              {/* Custom Multi-Select Dropdown with Checkboxes */}
              <div className="sm:col-span-2 relative" ref={tagDropdownRef}>
                <label className="block font-body-sm text-[11px] font-semibold text-outline mb-1">
                  Select Scope Tag from Catalog Dropdown:
                </label>

                {/* Dropdown Toggle Anchor Button */}
                <button
                  type="button"
                  onClick={() => setIsTagDropdownOpen((prev) => !prev)}
                  className="w-full min-h-[42px] bg-surface-container-low text-left px-3 py-2 rounded-xl text-body-sm text-xs border border-surface-container-high/60 shadow-inner flex items-center justify-between gap-2 hover:border-primary/50 transition-colors cursor-pointer"
                >
                  <div className="flex flex-wrap gap-1.5 items-center flex-1 min-w-0">
                    {selectedTags.length === 0 ? (
                      <span className="text-outline">-- Choose Governance Scope Tags --</span>
                    ) : (
                      selectedTags.map((tag) => (
                        <span
                          key={tag}
                          className="px-2 py-0.5 rounded-md bg-primary/15 text-primary border border-primary/30 font-code-sm text-[11px] font-bold flex items-center gap-1 shrink-0"
                          onClick={(e) => {
                            e.stopPropagation();
                            handleToggleTag(tag);
                          }}
                        >
                          #{tag}
                          <span className="material-symbols-outlined text-[13px] hover:text-error">close</span>
                        </span>
                      ))
                    )}
                  </div>
                  <span className={`material-symbols-outlined text-outline text-[20px] transition-transform duration-200 shrink-0 ${isTagDropdownOpen ? 'rotate-180 text-primary' : ''}`}>
                    expand_more
                  </span>
                </button>

                {/* Dropdown Menu Overlay */}
                {isTagDropdownOpen && (
                  <div className="absolute left-0 right-0 top-full mt-1.5 z-40 bg-surface-container-lowest border border-surface-container-high rounded-xl shadow-2xl p-2.5 space-y-2 animate-in fade-in zoom-in-95 duration-100 max-h-72 flex flex-col">
                    {/* Search filter within dropdown */}
                    <div className="relative">
                      <span className="material-symbols-outlined absolute left-2.5 top-2 text-[16px] text-outline">
                        search
                      </span>
                      <input
                        type="text"
                        value={tagSearchFilter}
                        onChange={(e) => setTagSearchFilter(e.target.value)}
                        placeholder="Search scope tags..."
                        className="w-full bg-surface-container text-on-surface placeholder:text-outline pl-8 pr-2.5 py-1.5 rounded-lg text-xs focus:outline-none focus:ring-1 focus:ring-primary border border-surface-container-high"
                        onClick={(e) => e.stopPropagation()}
                      />
                    </div>

                    {/* Scrollable Checkbox List grouped by Category */}
                    <div className="overflow-y-auto flex-1 space-y-2.5 pr-1 divide-y divide-surface-container/40">
                      {/* Regulatory */}
                      <div className="pt-1">
                        <span className="text-[10px] font-bold text-primary font-code-sm uppercase tracking-wider block px-1 mb-1">
                          Compliance &amp; Regulatory
                        </span>
                        <div className="space-y-0.5">
                          {['pci-scope', 'hipaa', 'soc2-type-2', 'sox-audit', 'iso27001']
                            .filter((t) => t.toLowerCase().includes(tagSearchFilter.toLowerCase()))
                            .map((tag) => {
                              const checked = selectedTags.includes(tag);
                              return (
                                <label
                                  key={tag}
                                  className={`flex items-center gap-2.5 px-2 py-1.5 rounded-lg text-xs cursor-pointer select-none transition-colors ${
                                    checked ? 'bg-primary/10 text-on-surface font-semibold' : 'hover:bg-surface-container text-on-surface-variant'
                                  }`}
                                >
                                  <input
                                    type="checkbox"
                                    checked={checked}
                                    onChange={() => handleToggleTag(tag)}
                                    className="rounded text-primary focus:ring-primary h-4 w-4 bg-surface-container-highest cursor-pointer"
                                  />
                                  <span className="font-mono">#{tag}</span>
                                </label>
                              );
                            })}
                        </div>
                      </div>

                      {/* Architecture */}
                      <div className="pt-2">
                        <span className="text-[10px] font-bold text-secondary font-code-sm uppercase tracking-wider block px-1 mb-1">
                          Architecture &amp; Identity
                        </span>
                        <div className="space-y-0.5">
                          {['tier-0', 'zero-trust', 'identity', 'oauth2', 'mtls', 'internal-vpn']
                            .filter((t) => t.toLowerCase().includes(tagSearchFilter.toLowerCase()))
                            .map((tag) => {
                              const checked = selectedTags.includes(tag);
                              return (
                                <label
                                  key={tag}
                                  className={`flex items-center gap-2.5 px-2 py-1.5 rounded-lg text-xs cursor-pointer select-none transition-colors ${
                                    checked ? 'bg-secondary/10 text-on-surface font-semibold' : 'hover:bg-surface-container text-on-surface-variant'
                                  }`}
                                >
                                  <input
                                    type="checkbox"
                                    checked={checked}
                                    onChange={() => handleToggleTag(tag)}
                                    className="rounded text-secondary focus:ring-secondary h-4 w-4 bg-surface-container-highest cursor-pointer"
                                  />
                                  <span className="font-mono">#{tag}</span>
                                </label>
                              );
                            })}
                        </div>
                      </div>

                      {/* Cloud & Infrastructure */}
                      <div className="pt-2">
                        <span className="text-[10px] font-bold text-sky-400 font-code-sm uppercase tracking-wider block px-1 mb-1">
                          Cloud &amp; Infrastructure
                        </span>
                        <div className="space-y-0.5">
                          {['aws-east', 'gcp-prod', 'k8s-mesh', 'graphql-api', 'bigdata']
                            .filter((t) => t.toLowerCase().includes(tagSearchFilter.toLowerCase()))
                            .map((tag) => {
                              const checked = selectedTags.includes(tag);
                              return (
                                <label
                                  key={tag}
                                  className={`flex items-center gap-2.5 px-2 py-1.5 rounded-lg text-xs cursor-pointer select-none transition-colors ${
                                    checked ? 'bg-sky-400/10 text-on-surface font-semibold' : 'hover:bg-surface-container text-on-surface-variant'
                                  }`}
                                >
                                  <input
                                    type="checkbox"
                                    checked={checked}
                                    onChange={() => handleToggleTag(tag)}
                                    className="rounded text-sky-400 focus:ring-sky-400 h-4 w-4 bg-surface-container-highest cursor-pointer"
                                  />
                                  <span className="font-mono">#{tag}</span>
                                </label>
                              );
                            })}
                        </div>
                      </div>

                      {/* Custom Tags */}
                      {selectedTags.some((t) => !availableTags.includes(t)) && (
                        <div className="pt-2">
                          <span className="text-[10px] font-bold text-primary font-code-sm uppercase tracking-wider block px-1 mb-1">
                            Custom Added Tags
                          </span>
                          <div className="space-y-0.5">
                            {selectedTags
                              .filter((t) => !availableTags.includes(t))
                              .map((custom) => (
                                <label
                                  key={custom}
                                  className="flex items-center justify-between px-2 py-1.5 rounded-lg text-xs bg-primary/10 text-on-surface font-semibold cursor-pointer"
                                >
                                  <div className="flex items-center gap-2.5">
                                    <input
                                      type="checkbox"
                                      checked={true}
                                      onChange={() => handleToggleTag(custom)}
                                      className="rounded text-primary focus:ring-primary h-4 w-4 bg-surface-container-highest cursor-pointer"
                                    />
                                    <span className="font-mono">#{custom}</span>
                                  </div>
                                  <span className="text-[10px] text-outline font-normal">Custom</span>
                                </label>
                              ))}
                          </div>
                        </div>
                      )}
                    </div>

                    {/* Bottom toolbar inside dropdown */}
                    <div className="pt-2 border-t border-surface-container flex items-center justify-between text-[11px] shrink-0">
                      <span className="text-outline">
                        {selectedTags.length} active tag{selectedTags.length !== 1 ? 's' : ''}
                      </span>
                      <div className="flex items-center gap-2">
                        {selectedTags.length > 0 && (
                          <button
                            type="button"
                            onClick={() => setSelectedTags([])}
                            className="text-error hover:underline cursor-pointer"
                          >
                            Reset
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => setIsTagDropdownOpen(false)}
                          className="px-2.5 py-1 rounded bg-surface-container hover:bg-surface-container-high text-on-surface font-semibold cursor-pointer"
                        >
                          Done
                        </button>
                      </div>
                    </div>
                  </div>
                )}
              </div>

              {/* Add Custom Tag */}
              <div className="space-y-1">
                <label className="block font-body-sm text-[11px] font-semibold text-outline mb-1">
                  Or Add Custom Scope Tag:
                </label>
                <div className="flex items-center gap-1.5">
                  <input
                    type="text"
                    value={customTag}
                    onChange={(e) => setCustomTag(e.target.value)}
                    onKeyDown={handleAddCustomTag}
                    placeholder="e.g. sovereign-cloud"
                    className="flex-1 bg-surface-container-low text-on-surface placeholder:text-outline px-3 py-2 rounded-xl text-body-sm text-xs focus:outline-none focus:ring-1 focus:ring-primary border border-surface-container-high/60 shadow-inner"
                  />
                  <button
                    type="button"
                    onClick={() => {
                      if (customTag.trim()) {
                        clearError('tags');
                        const clean = customTag.trim().toLowerCase().replace(/\s+/g, '-');
                        if (!selectedTags.includes(clean)) {
                          setSelectedTags([...selectedTags, clean]);
                        }
                        setCustomTag('');
                      }
                    }}
                    className="px-3 py-2 rounded-xl bg-primary text-on-primary font-bold text-xs hover:bg-primary-container transition-colors cursor-pointer"
                  >
                    Add
                  </button>
                </div>
              </div>
            </div>

            {errors.tags && (
              <p className="text-error text-xs mt-1 font-code-sm flex items-center gap-1 animate-in fade-in duration-100">
                <span className="material-symbols-outlined text-[14px]">error</span>
                <span>{errors.tags}</span>
              </p>
            )}
          </div>

          {/* Section 6: Baseline Compliance SLA Target */}
          <div className="space-y-space-sm pt-space-xs border-t border-surface-container/40">
            <div className="flex items-center justify-between border-b border-surface-container/40 pb-1">
              <h3 className="font-label-caps text-label-caps text-outline uppercase font-bold tracking-wider flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-secondary"></span>
                6. Baseline Compliance SLA Target
              </h3>
              <span className="font-code-sm text-sm font-bold text-secondary">
                {complianceScore}% Threshold
              </span>
            </div>

            <div className="space-y-1">
              <input
                type="range"
                min="50"
                max="100"
                value={complianceScore}
                onChange={(e) => {
                  setComplianceScore(Number(e.target.value));
                  clearError('complianceScore');
                }}
                className="w-full accent-primary cursor-pointer h-2 bg-surface-container-highest rounded-lg appearance-none"
              />
              <div className="flex justify-between font-code-sm text-[10px] text-outline">
                <span>50% (Relaxed/Dev)</span>
                <span>80% (Standard Enterprise)</span>
                <span>95%+ (PCI-DSS Tier-0 Enclave)</span>
              </div>
            </div>

            <div className="pt-1">
              <label className="block font-body-sm text-xs font-semibold text-on-surface mb-1">
                Initial Health State Baseline
              </label>
              <select
                value={healthState}
                onChange={(e) =>
                  setHealthState(e.target.value as 'PASSED' | 'DEGRADED' | 'CRITICAL')
                }
                className="w-full bg-surface-container-low text-on-surface px-3 py-2 rounded-xl text-body-sm focus:outline-none focus:ring-1 focus:ring-primary border border-surface-container-high/60 shadow-inner cursor-pointer"
              >
                <option value="PASSED">Healthy / Compliant (Passed Initial Baseline)</option>
                <option value="DEGRADED">Degraded (Needs Review)</option>
                <option value="CRITICAL">Critical (High Severity Flaws Flagged)</option>
              </select>
            </div>
          </div>

          {/* Backend Auto-Handled Timestamps Information Box */}
          {/* <div className="p-3.5 rounded-xl bg-surface-container-low border border-surface-container/60 flex items-start gap-3">
            <div className="p-1.5 rounded-lg bg-secondary/15 text-secondary shrink-0 mt-0.5">
              <span className="material-symbols-outlined text-[18px]">database</span>
            </div>
            <div className="space-y-0.5 text-xs">
              <div className="font-semibold text-on-surface font-code-sm flex items-center gap-2">
                <span>Backend Automated Timestamp Handlers</span>
                <span className="px-1.5 py-0.2 rounded bg-secondary/20 text-secondary text-[10px] font-bold">
                  SQLAlchemy ORM
                </span>
              </div>
              <p className="text-outline font-body-sm leading-relaxed">
                Columns <code className="text-primary font-mono text-[11px] font-bold">created_at</code> (<code className="text-on-surface font-mono text-[10px]">server_default=func.now()</code>) and <code className="text-primary font-mono text-[11px] font-bold">updated_at</code> (<code className="text-on-surface font-mono text-[10px]">onupdate=func.now()</code>) are automatically generated and handled by the backend database upon project registration.
              </p>
            </div>
          </div> */}

          {/* Modal Footer */}
          <div className="pt-space-md border-t border-surface-container/60 flex items-center justify-between gap-space-sm flex-wrap shrink-0">
            <div className="font-code-sm text-xs text-outline flex items-center gap-1.5">
              <span className="material-symbols-outlined text-[16px] text-secondary">
                shield
              </span>
              <span>Target validated via Zod schema before registration</span>
            </div>

            <div className="flex items-center gap-space-sm">
              <button
                type="button"
                onClick={onClose}
                className="px-4 py-2 rounded-xl bg-surface-container hover:bg-surface-container-high text-on-surface text-body-sm font-medium transition-colors cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={!isAuthorized || isSubmitting}
                className={`flex items-center gap-2 px-5 py-2 rounded-xl font-body-sm text-body-sm font-semibold transition-all shadow-md cursor-pointer ${isAuthorized && !isSubmitting
                    ? 'bg-primary text-on-primary hover:bg-primary-container hover:text-on-primary-container'
                    : 'bg-surface-container-high text-outline cursor-not-allowed opacity-60'
                  }`}
              >
                {isSubmitting ? (
                  <>
                    <span className="material-symbols-outlined text-[18px] animate-spin">
                      progress_activity
                    </span>
                    <span>Saving to Fleet Database...</span>
                  </>
                ) : (
                  <>
                    <span className="material-symbols-outlined text-[18px]">
                      add_task
                    </span>
                    <span>Register &amp; Arm Project Target</span>
                  </>
                )}
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
};
