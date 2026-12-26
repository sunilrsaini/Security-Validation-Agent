import React, { useState } from 'react';
import { SecurityChecklist, SecurityModule, ProjectType } from '../../types';

interface ImportExportModalProps {
  isOpen: boolean;
  onClose: () => void;
  checklists: SecurityChecklist[];
  onImport: (newChecklists: SecurityChecklist[]) => void;
  modules: SecurityModule[];
  projectTypes: ProjectType[];
}

export const ImportExportModal: React.FC<ImportExportModalProps> = ({
  isOpen,
  onClose,
  checklists,
  onImport,
  modules,
  projectTypes,
}) => {
  const [activeTab, setActiveTab] = useState<'export' | 'import'>('export');
  const [exportFilter, setExportFilter] = useState<'ALL' | 'DEFAULT_ONLY' | 'BLOCKING_ONLY'>('ALL');
  const [importText, setImportText] = useState('');
  const [parsedPreview, setParsedPreview] = useState<SecurityChecklist[]>([]);
  const [parseError, setParseError] = useState<string | null>(null);
  const [copySuccess, setCopySuccess] = useState(false);

  if (!isOpen) return null;

  // Filter checklists for export
  const checklistsToExport = checklists.filter((c) => {
    if (exportFilter === 'DEFAULT_ONLY') return c.defaultSelected;
    if (exportFilter === 'BLOCKING_ONLY') return c.enforcement === 'BLOCKING';
    return true;
  });

  // Generate CSV text matching user's requested columns
  const generateCsv = (): string => {
    const headers = [
      'code',
      'title',
      'purpose',
      'risk_addre',
      'required_e',
      'severity',
      'default_sel',
      'applicable_',
      'owner_policy_source',
      'selected',
      'created_at',
      'updated_at',
    ];

    const escapeCsv = (val: any): string => {
      if (val === null || val === undefined) return '""';
      const str = String(val).replace(/"/g, '""');
      return `"${str}"`;
    };

    const rows = checklistsToExport.map((c) => [
      escapeCsv(c.code),
      escapeCsv(c.title),
      escapeCsv(c.purpose || c.description),
      escapeCsv(c.riskAddressed || ''),
      escapeCsv(c.requiredEvidence || ''),
      escapeCsv(c.severity),
      escapeCsv(c.defaultSelected ? 'TRUE' : 'FALSE'),
      escapeCsv(c.applicableScope || c.applicableProjectTypeIds.join(';')),
      escapeCsv(c.ownerPolicySource || c.complianceFramework),
      escapeCsv(c.selected ? 'TRUE' : 'FALSE'),
      escapeCsv(c.createdAt || '2026-08-15'),
      escapeCsv(c.updatedAt || '2026-10-02'),
    ]);

    return [headers.join(','), ...rows.map((r) => r.join(','))].join('\n');
  };

  const handleDownloadCsv = () => {
    const csvContent = generateCsv();
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.setAttribute('download', `security_catalog_checklists_${exportFilter.toLowerCase()}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  const handleDownloadJson = () => {
    const jsonContent = JSON.stringify(checklistsToExport, null, 2);
    const blob = new Blob([jsonContent], { type: 'application/json;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.setAttribute('download', `security_catalog_checklists.json`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  const handleCopyCsv = () => {
    navigator.clipboard.writeText(generateCsv());
    setCopySuccess(true);
    setTimeout(() => setCopySuccess(false), 2500);
  };

  // Parse imported text (CSV or JSON)
  const handleParseImport = (text: string) => {
    setImportText(text);
    setParseError(null);
    setParsedPreview([]);

    if (!text.trim()) return;

    try {
      // 1. Try parsing as JSON first
      if (text.trim().startsWith('[') || text.trim().startsWith('{')) {
        const parsed = JSON.parse(text);
        const arrayData = Array.isArray(parsed) ? parsed : [parsed];
        const validChecklists: SecurityChecklist[] = arrayData.map((item, idx) => ({
          id: item.id || `CHK-IMP-${Date.now()}-${idx}`,
          code: item.code || `CHK-IMP-${idx + 1}`,
          title: item.title || 'Imported Security Standard',
          moduleId: item.moduleId || modules[0]?.id || 'MOD-SAST',
          moduleName: item.moduleName || modules[0]?.name || 'SAST Engine',
          applicableProjectTypeIds: item.applicableProjectTypeIds || [projectTypes[0]?.id || 'PRJTYP-MICRO'],
          applicableScope: item.applicableScope || item['applicable_'] || 'Production & Staging',
          severity: item.severity || 'HIGH',
          complianceFramework: item.complianceFramework || 'OWASP ASVS',
          standardRef: item.standardRef || 'General Standard',
          description: item.description || item.purpose || 'Imported requirement',
          purpose: item.purpose || item.description || 'Verification standard',
          riskAddressed: item.riskAddressed || item['risk_addre'] || 'General Security Risk',
          requiredEvidence: item.requiredEvidence || item['required_e'] || 'Automated Scan Log',
          defaultSelected: item.defaultSelected !== undefined ? Boolean(item.defaultSelected) : true,
          selected: item.selected !== undefined ? Boolean(item.selected) : true,
          ownerPolicySource: item.ownerPolicySource || item['owner_policy_source'] || 'CISO InfoSec Policy',
          enforcement: item.enforcement || 'BLOCKING',
          status: item.status || 'ACTIVE',
          slaDays: Number(item.slaDays) || 7,
          controls: item.controls || [
            {
              id: 'CTRL-01',
              title: 'Standard Automated Verification',
              method: 'AUTOMATED',
              passCriteria: 'Zero blocking violations reported',
              remediationGuidance: 'Remediate in repository source',
            },
          ],
          createdAt: item.createdAt || item['created_at'] || new Date().toISOString().split('T')[0],
          updatedAt: item.updatedAt || item['updated_at'] || new Date().toISOString().split('T')[0],
          author: item.author || 'Imported Batch',
          version: item.version || 'v1.0.0',
        }));
        setParsedPreview(validChecklists);
        return;
      }

      // 2. Parse CSV / TSV
      const lines = text.split(/\r?\n/).filter((l) => l.trim().length > 0);
      if (lines.length < 2) {
        setParseError('CSV must contain a header row and at least one data row.');
        return;
      }

      // Header row
      const delimiter = lines[0].includes('\t') ? '\t' : ',';
      const headers = lines[0]
        .split(delimiter)
        .map((h) => h.replace(/^["']|["']$/g, '').trim().toLowerCase());

      const codeIdx = headers.findIndex((h) => h === 'code');
      const titleIdx = headers.findIndex((h) => h === 'title');
      const purposeIdx = headers.findIndex((h) => h === 'purpose');
      const riskIdx = headers.findIndex((h) => h.includes('risk'));
      const evIdx = headers.findIndex((h) => h.includes('evidence') || h === 'required_e');
      const sevIdx = headers.findIndex((h) => h === 'severity');
      const defIdx = headers.findIndex((h) => h.includes('default') || h === 'default_sel');
      const scopeIdx = headers.findIndex((h) => h.includes('applicable'));
      const ownerIdx = headers.findIndex((h) => h.includes('owner') || h.includes('policy'));

      const parsedItems: SecurityChecklist[] = [];
      const today = new Date().toISOString().split('T')[0];

      for (let i = 1; i < lines.length; i++) {
        const line = lines[i];
        // Split with regex handling quotes
        const regex = new RegExp(`(?:^|${delimiter})(?:"([^"]*(?:""[^"]*)*)"|([^"${delimiter}]*))`, 'g');
        const values: string[] = [];
        let match;
        while ((match = regex.exec(line)) !== null) {
          const val = match[1] !== undefined ? match[1].replace(/""/g, '"') : match[2];
          values.push(val.trim());
        }

        if (values.length === 0) continue;

        const codeVal = codeIdx !== -1 && values[codeIdx] ? values[codeIdx] : `CHK-BATCH-${100 + i}`;
        const titleVal = titleIdx !== -1 && values[titleIdx] ? values[titleIdx] : `Security Standard ${i}`;
        const purposeVal = purposeIdx !== -1 && values[purposeIdx] ? values[purposeIdx] : titleVal;
        const riskVal = riskIdx !== -1 && values[riskIdx] ? values[riskIdx] : 'Common Vulnerability & Exposure';
        const evVal = evIdx !== -1 && values[evIdx] ? values[evIdx] : 'Automated SAST Scan Log';
        const sevValRaw = sevIdx !== -1 && values[sevIdx] ? values[sevIdx].toUpperCase() : 'HIGH';
        const sevVal: SecurityChecklist['severity'] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(sevValRaw)
          ? (sevValRaw as any)
          : 'HIGH';
        const defVal = defIdx !== -1 ? values[defIdx].toUpperCase() === 'TRUE' || values[defIdx] === '1' : true;
        const scopeVal = scopeIdx !== -1 && values[scopeIdx] ? values[scopeIdx] : 'Production & Staging';
        const ownerVal = ownerIdx !== -1 && values[ownerIdx] ? values[ownerIdx] : 'CISO InfoSec Policy';

        parsedItems.push({
          id: codeVal.toLowerCase().replace(/[^a-z0-9]/g, '-'),
          code: codeVal,
          title: titleVal,
          moduleId: modules[0]?.id || 'MOD-SAST',
          moduleName: modules[0]?.name || 'SAST Engine',
          applicableProjectTypeIds: [projectTypes[0]?.id || 'PRJTYP-MICRO'],
          applicableScope: scopeVal,
          severity: sevVal,
          complianceFramework: 'OWASP ASVS',
          standardRef: 'SecOps Baseline',
          description: purposeVal,
          purpose: purposeVal,
          riskAddressed: riskVal,
          requiredEvidence: evVal,
          defaultSelected: defVal,
          selected: true,
          ownerPolicySource: ownerVal,
          enforcement: 'BLOCKING',
          status: 'ACTIVE',
          slaDays: sevVal === 'CRITICAL' ? 1 : 7,
          controls: [
            {
              id: 'CTRL-01',
              title: `Automated ${titleVal} verification`,
              method: 'AUTOMATED',
              passCriteria: 'Zero critical or high violations detected in CI gate',
              remediationGuidance: 'Remediate detected flaws using approved standard parameters',
            },
          ],
          createdAt: today,
          updatedAt: today,
          author: 'Batch CSV Importer',
          version: 'v1.0.0',
        });
      }

      setParsedPreview(parsedItems);
    } catch (err: any) {
      setParseError(`Parse failed: ${err.message || 'Check CSV / JSON formatting'}`);
    }
  };

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = (event) => {
      const content = event.target?.result as string;
      handleParseImport(content);
    };
    reader.readAsText(file);
  };

  const handleCommitImport = () => {
    if (parsedPreview.length === 0) return;
    onImport(parsedPreview);
    onClose();
  };

  return (
    <div className="fixed inset-0 z-60 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm animate-in fade-in">
      <div className="w-full max-w-4xl bg-surface-container-low border border-surface-container-high rounded-2xl shadow-2xl flex flex-col max-h-[92vh] overflow-hidden">
        {/* Header */}
        <div className="p-6 bg-surface-container border-b border-surface-container-high/60 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-primary/10 border border-primary/30 flex items-center justify-center text-primary">
              <span className="material-symbols-outlined text-[24px]">
                {activeTab === 'export' ? 'ios_share' : 'publish'}
              </span>
            </div>
            <div>
              <h2 className="text-lg font-headline font-bold text-on-surface">
                {activeTab === 'export'
                  ? 'Export Security Standards & Catalog'
                  : 'Bulk Import Checklists (CSV / JSON)'}
              </h2>
              <p className="text-xs text-outline">
                {activeTab === 'export'
                  ? 'Generate audit-ready spreadsheets and schemas matching enterprise GRC columns'
                  : 'Upload spreadsheets or paste rows matching purpose, risk_addre, required_e, default_sel'}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {/* Mode Switcher Tabs */}
            <div className="bg-surface-container-low p-1 rounded-xl border border-surface-container-high flex items-center gap-1 text-xs">
              <button
                onClick={() => setActiveTab('export')}
                className={`px-3 py-1.5 rounded-lg font-bold transition-colors ${
                  activeTab === 'export'
                    ? 'bg-primary text-on-primary shadow-sm'
                    : 'text-outline hover:text-on-surface'
                }`}
              >
                Export
              </button>
              <button
                onClick={() => setActiveTab('import')}
                className={`px-3 py-1.5 rounded-lg font-bold transition-colors ${
                  activeTab === 'import'
                    ? 'bg-secondary text-on-secondary shadow-sm'
                    : 'text-outline hover:text-on-surface'
                }`}
              >
                Import
              </button>
            </div>

            <button
              onClick={onClose}
              className="p-1.5 rounded-lg text-outline hover:text-on-surface hover:bg-surface-container-high transition-colors"
            >
              <span className="material-symbols-outlined text-[20px]">close</span>
            </button>
          </div>
        </div>

        {/* Modal Body */}
        <div className="flex-1 overflow-y-auto p-6 space-y-5">
          {/* TAB 1: EXPORT VIEW */}
          {activeTab === 'export' && (
            <div className="space-y-4">
              <div className="p-4 rounded-xl bg-surface-container border border-surface-container-high flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <span className="text-xs font-bold text-on-surface block">
                    Export Scope Filter
                  </span>
                  <span className="text-[11px] text-outline block">
                    Choose which checklists are included in the generated audit file
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <select
                    value={exportFilter}
                    onChange={(e) => setExportFilter(e.target.value as any)}
                    className="px-3 py-1.5 rounded-xl bg-surface-container-low border border-surface-container-high text-xs text-on-surface focus:outline-none focus:border-primary"
                  >
                    <option value="ALL">All Standards ({checklists.length})</option>
                    <option value="DEFAULT_ONLY">Default Selected Only</option>
                    <option value="BLOCKING_ONLY">Blocking Gates Only</option>
                  </select>
                </div>
              </div>

              {/* Action Buttons */}
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <button
                  onClick={handleDownloadCsv}
                  className="p-4 rounded-xl bg-surface-container hover:bg-surface-container-high border border-surface-container-high text-left transition-all group flex flex-col justify-between space-y-2 cursor-pointer"
                >
                  <div className="flex items-center justify-between">
                    <span className="material-symbols-outlined text-secondary text-[24px]">
                      csv
                    </span>
                    <span className="text-[10px] px-2 py-0.5 rounded bg-secondary/15 text-secondary font-mono">
                      EXCEL / SHEETS
                    </span>
                  </div>
                  <div>
                    <h4 className="text-xs font-bold text-on-surface group-hover:text-primary">
                      Download CSV Spreadsheet
                    </h4>
                    <p className="text-[11px] text-outline mt-0.5">
                      Formatted with purpose, risk_addre, required_e & default_sel
                    </p>
                  </div>
                </button>

                <button
                  onClick={handleDownloadJson}
                  className="p-4 rounded-xl bg-surface-container hover:bg-surface-container-high border border-surface-container-high text-left transition-all group flex flex-col justify-between space-y-2 cursor-pointer"
                >
                  <div className="flex items-center justify-between">
                    <span className="material-symbols-outlined text-primary text-[24px]">
                      data_object
                    </span>
                    <span className="text-[10px] px-2 py-0.5 rounded bg-primary/15 text-primary font-mono">
                      DEVSECOPS / CI
                    </span>
                  </div>
                  <div>
                    <h4 className="text-xs font-bold text-on-surface group-hover:text-primary">
                      Download JSON Schema
                    </h4>
                    <p className="text-[11px] text-outline mt-0.5">
                      Full structured schema with control steps & scanner IDs
                    </p>
                  </div>
                </button>

                <button
                  onClick={handleCopyCsv}
                  className="p-4 rounded-xl bg-surface-container hover:bg-surface-container-high border border-surface-container-high text-left transition-all group flex flex-col justify-between space-y-2 cursor-pointer"
                >
                  <div className="flex items-center justify-between">
                    <span className="material-symbols-outlined text-tertiary text-[24px]">
                      {copySuccess ? 'check' : 'content_copy'}
                    </span>
                    <span className="text-[10px] px-2 py-0.5 rounded bg-tertiary/15 text-tertiary font-mono">
                      CLIPBOARD
                    </span>
                  </div>
                  <div>
                    <h4 className="text-xs font-bold text-on-surface group-hover:text-primary">
                      {copySuccess ? 'Copied to Clipboard!' : 'Copy CSV Text'}
                    </h4>
                    <p className="text-[11px] text-outline mt-0.5">
                      Paste directly into Google Sheets, Excel, or Confluence
                    </p>
                  </div>
                </button>
              </div>

              {/* Preview Box */}
              <div className="p-4 rounded-xl bg-surface-container border border-surface-container-high space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold uppercase tracking-wider text-outline">
                    CSV Output Preview ({checklistsToExport.length} records)
                  </span>
                </div>
                <pre className="p-3 rounded-xl bg-surface-container-lowest text-[11px] font-mono text-outline overflow-x-auto max-h-48 border border-surface-container-high leading-relaxed">
                  {generateCsv()}
                </pre>
              </div>
            </div>
          )}

          {/* TAB 2: IMPORT VIEW */}
          {activeTab === 'import' && (
            <div className="space-y-4">
              <div className="p-4 rounded-xl bg-surface-container border border-surface-container-high flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="space-y-0.5">
                  <span className="text-xs font-bold text-on-surface block">
                    Choose Input Method
                  </span>
                  <span className="text-[11px] text-outline block">
                    Upload a .csv / .json file or paste raw rows directly from a spreadsheet
                  </span>
                </div>

                <label className="px-4 py-2 rounded-xl bg-secondary text-on-secondary hover:bg-secondary-fixed text-xs font-bold cursor-pointer transition-colors flex items-center gap-1.5 self-start sm:self-auto shadow-sm">
                  <span className="material-symbols-outlined text-[16px]">upload_file</span>
                  <span>Upload File (.csv / .json)</span>
                  <input
                    type="file"
                    accept=".csv,.tsv,.json,.txt"
                    onChange={handleFileUpload}
                    className="hidden"
                  />
                </label>
              </div>

              {/* Textarea for pasting */}
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <label className="text-xs font-semibold text-outline uppercase tracking-wider">
                    Paste CSV Rows or JSON Payload
                  </label>
                  <button
                    type="button"
                    onClick={() => {
                      const sampleCsv = `code,title,purpose,risk_addre,required_e,severity,default_sel,applicable_,owner_policy_source,selected,created_at,updated_at\nCHK-SQLI-09,"Parameterized SQL Query Enforcement","Prevent SQL injection through mandatory parameter bindings in ORM and raw statements","SQL Injection (CWE-89)","SonarQube SAST S2077 Zero-Violation Log",CRITICAL,TRUE,"Financial Services Enclave","PCI-DSS v4.0 Req 6.2.4",TRUE,2026-10-02,2026-10-02\nCHK-CORS-10,"Strict Origin Whitelist Header Validation","Ensure wildcard CORS origins are blocked on payment endpoints","CORS Misconfiguration (CWE-942)","OWASP ZAP 10038 Header Report",HIGH,TRUE,"Public API Gateways","CISO InfoSec Directive §4.2",TRUE,2026-10-02,2026-10-02`;
                      handleParseImport(sampleCsv);
                    }}
                    className="text-[11px] text-primary hover:underline flex items-center gap-1"
                  >
                    <span className="material-symbols-outlined text-[13px]">auto_fix_high</span>
                    <span>Load Sample Data</span>
                  </button>
                </div>
                <textarea
                  rows={4}
                  value={importText}
                  onChange={(e) => handleParseImport(e.target.value)}
                  placeholder="Paste CSV with columns: code, title, purpose, risk_addre, required_e, severity, default_sel..."
                  className="w-full p-3 rounded-xl bg-surface-container-low border border-surface-container-high text-xs text-on-surface font-mono focus:outline-none focus:border-secondary resize-none"
                />
              </div>

              {/* Parsing status / error */}
              {parseError && (
                <div className="p-3 rounded-xl bg-error-container/20 border border-error/30 text-error text-xs flex items-center gap-2">
                  <span className="material-symbols-outlined text-sm">error</span>
                  <span>{parseError}</span>
                </div>
              )}

              {/* Parsed Preview Table */}
              {parsedPreview.length > 0 && (
                <div className="space-y-2">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-bold text-secondary flex items-center gap-1.5">
                      <span className="material-symbols-outlined text-[16px]">check_circle</span>
                      <span>Ready to Import ({parsedPreview.length} Validated Checklists)</span>
                    </span>
                    <span className="text-[11px] text-outline">
                      Review items before committing to catalog
                    </span>
                  </div>

                  <div className="rounded-xl border border-surface-container-high overflow-x-auto max-h-48">
                    <table className="w-full text-left text-xs border-collapse">
                      <thead>
                        <tr className="bg-surface-container text-outline border-b border-surface-container-high font-semibold text-[11px]">
                          <th className="p-2.5">CODE</th>
                          <th className="p-2.5">TITLE</th>
                          <th className="p-2.5">PURPOSE</th>
                          <th className="p-2.5">RISK ADDRESSED</th>
                          <th className="p-2.5">SEVERITY</th>
                          <th className="p-2.5">DEFAULT_SEL</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-surface-container-high/40">
                        {parsedPreview.map((item, idx) => (
                          <tr key={idx} className="hover:bg-surface-container-high/40">
                            <td className="p-2.5 font-mono text-primary font-bold">
                              {item.code}
                            </td>
                            <td className="p-2.5 font-semibold text-on-surface truncate max-w-xs">
                              {item.title}
                            </td>
                            <td className="p-2.5 text-outline truncate max-w-xs">
                              {item.purpose}
                            </td>
                            <td className="p-2.5 text-tertiary truncate max-w-xs">
                              {item.riskAddressed}
                            </td>
                            <td className="p-2.5 font-bold">
                              <span className="px-1.5 py-0.5 rounded bg-surface-container-highest text-[10px]">
                                {item.severity}
                              </span>
                            </td>
                            <td className="p-2.5">
                              <span
                                className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                                  item.defaultSelected
                                    ? 'bg-secondary/15 text-secondary'
                                    : 'bg-outline/15 text-outline'
                                }`}
                              >
                                {item.defaultSelected ? 'TRUE' : 'FALSE'}
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="p-4 bg-surface-container border-t border-surface-container-high/60 flex items-center justify-between">
          <button
            type="button"
            onClick={onClose}
            className="px-4 py-2 rounded-xl bg-surface-container-high hover:bg-surface-bright text-xs font-semibold text-on-surface transition-colors"
          >
            Close
          </button>

          {activeTab === 'import' && (
            <button
              type="button"
              onClick={handleCommitImport}
              disabled={parsedPreview.length === 0}
              className={`px-5 py-2 rounded-xl text-xs font-bold transition-all shadow-md flex items-center gap-1.5 ${
                parsedPreview.length > 0
                  ? 'bg-secondary text-on-secondary hover:bg-secondary-fixed cursor-pointer'
                  : 'bg-surface-container-high text-outline cursor-not-allowed opacity-50'
              }`}
            >
              <span className="material-symbols-outlined text-[16px]">library_add</span>
              <span>Commit & Import {parsedPreview.length} Checklists</span>
            </button>
          )}
        </div>
      </div>
    </div>
  );
};
