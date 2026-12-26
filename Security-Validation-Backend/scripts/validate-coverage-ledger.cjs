/**
 * Sentinel Coverage Ledger Deterministic Validator
 * Validates coverage-ledger.json structure, entrypoint accounting, and schema compliance.
 * Usage: node scripts/validate-coverage-ledger.cjs [path_to_ledger]
 */

const fs = require('fs');
const path = require('path');

function validateCoverageLedger(filePath) {
    const targetPath = filePath || path.resolve(process.cwd(), 'coverage-ledger.json');
    console.log(`[Coverage Validator] Inspecting ledger: ${targetPath}`);

    if (!fs.existsSync(targetPath)) {
        console.error(`[FAIL] Coverage ledger file not found at: ${targetPath}`);
        process.exit(1);
    }

    let ledger;
    try {
        const raw = fs.readFileSync(targetPath, 'utf8');
        ledger = JSON.parse(raw);
    } catch (err) {
        console.error(`[FAIL] Failed to parse JSON in coverage ledger: ${err.message}`);
        process.exit(1);
    }

    const errors = [];

    // Verify required top-level attributes
    const requiredKeys = ['repository', 'branch', 'framework', 'entrypoints', 'trust_boundaries', 'summary'];
    for (const key of requiredKeys) {
        if (ledger[key] === undefined || ledger[key] === null) {
            errors.push(`Missing required top-level key: '${key}'`);
        }
    }

    // Verify entrypoints array
    if (!Array.isArray(ledger.entrypoints)) {
        errors.push("Field 'entrypoints' must be an array.");
    } else {
        ledger.entrypoints.forEach((ep, idx) => {
            if (!ep.method || !ep.path || !ep.file_path) {
                errors.push(`Entrypoint at index ${idx} is missing required fields (method, path, file_path).`);
            }
        });
    }

    // Verify trust boundaries
    if (!Array.isArray(ledger.trust_boundaries)) {
        errors.push("Field 'trust_boundaries' must be an array.");
    }

    // Verify summary metrics
    if (!ledger.summary || typeof ledger.summary.coverage_percent !== 'number') {
        errors.push("Summary must contain a numeric 'coverage_percent'.");
    }

    if (errors.length > 0) {
        console.error("[FAIL] Coverage Ledger Schema Validation Failed:");
        errors.forEach(e => console.error(`  - ${e}`));
        process.exit(1);
    }

    console.log("[PASS] Coverage Ledger is valid.");
    console.log(`  - Framework: ${ledger.framework}`);
    console.log(`  - Entrypoints Discovered: ${ledger.entrypoints.length}`);
    console.log(`  - Trust Boundaries: ${ledger.trust_boundaries.length}`);
    console.log(`  - Audit Coverage: ${ledger.summary.coverage_percent}%`);
    process.exit(0);
}

const targetFile = process.argv[2];
validateCoverageLedger(targetFile);

