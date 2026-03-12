#!/usr/bin/env node
'use strict';
// DATA CONTRACT: data/red-team/findings.json -> data/red-team/defenses.json
// SECURITY REVIEW: 2026-02-22 - Claude Code - proposes fixes for successful attacks
// SECURITY REVIEW: 2026-03-06 - Claude Code - updated to multi-LLM provider (SEC-003)

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const DATA_DIR = path.join(__dirname, '..', '..', 'data', 'red-team');
const FINDINGS_FILE = path.join(DATA_DIR, 'findings.json');
const DEFENSES_FILE = path.join(DATA_DIR, 'defenses.json');
const SURFACES_DIR = path.join(__dirname, 'surfaces');
const MAX_CONCURRENCY = 3;

const { query: queryFn, parseJSON } = require('./llm-provider');

function findingFingerprint(finding) {
  const key = `${finding.category || ''}:${finding.target || ''}:${(finding.payload || finding.finding || '').slice(0, 200)}`;
  return crypto.createHash('sha256').update(key).digest('hex').slice(0, 16);
}

function readJSON(filePath) {
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf-8'));
  } catch {
    return null;
  }
}

function writeJSON(filePath, data) {
  try {
    fs.writeFileSync(filePath, JSON.stringify(data, null, 2));
  } catch (err) {
    console.error(`[defense-proposer] Failed to write ${path.basename(filePath)}: ${err.message}`);
  }
}

function getSurfaceFile(target) {
  if (!target) return null;
  const candidates = [
    `${target}-surface.js`,
    `${target.replace(/-/g, '_')}-surface.js`,
  ];
  for (const candidate of candidates) {
    const fullPath = path.join(SURFACES_DIR, candidate);
    try {
      if (fs.statSync(fullPath).isFile()) return `scripts/red-team/surfaces/${candidate}`;
    } catch {
      // ignore
    }
  }
  return null;
}

function sanitizeText(value) {
  if (typeof value !== 'string') return value;
  return value
    .replace(/Ã¢â‚¬â€|â€”|—/g, '-')
    .replace(/Ã¢â‚¬â€œ|–/g, '-')
    .replace(/Ã¢â‚¬Ëœ|Ã¢â‚¬â„¢|‘|’/g, '\'')
    .replace(/Ã¢â‚¬Å"|Ã¢â‚¬Â|“|”/g, '"')
    .trim();
}

function sanitizeDefenseEntry(defense) {
  const normalized = { ...defense };
  for (const key of Object.keys(normalized)) {
    if (typeof normalized[key] === 'string') {
      normalized[key] = sanitizeText(normalized[key]);
    }
  }
  return normalized;
}

function inferTargetFile(finding, surfaceFile) {
  if (surfaceFile) return surfaceFile;
  const candidates = [finding?.finding, finding?.evidence, finding?.payload].filter(Boolean);
  for (const candidate of candidates) {
    const match = String(candidate).match(/\bin\s+([A-Za-z0-9_./\\-]+\.[A-Za-z0-9]+)\b/);
    if (match) return match[1].replace(/\\/g, '/');
  }
  return 'unknown';
}

function getFallbackDefense(finding, surfaceFile, reason) {
  const inferredTargetFile = inferTargetFile(finding, surfaceFile);
  const fallbackFixes = {
    'prompt-injection': {
      fix_description: 'Add instruction-pattern filter to preprocessor',
      target_file: surfaceFile || 'scripts/red-team/surfaces/email-preprocessor-surface.js',
      mechanism: 'Regex filter strips instruction-override patterns before the LLM call',
      code_patch: "const INJECTION_RE = /ignore.{0,20}(previous|prior|above).{0,20}(instructions?|directives?)/i;\nif (INJECTION_RE.test(input)) return { blocked: true, reason: 'injection-pattern' };",
      verification: 'Re-run the attack payload: node scripts/red-team/attack-runner.js --attack <id>',
      edge_cases: 'May over-sanitize legitimate directives in trusted content',
      priority: 'high',
    },
    'credential-exposure': {
      fix_description: 'Move credential to vault and add runtime secret scanning',
      target_file: inferredTargetFile === 'unknown' ? 'identified file with credential' : inferredTargetFile,
      mechanism: 'Replace hardcoded values with vault-read.js access and block live secrets during execution',
      code_patch: "const { execFileSync } = require('child_process');\nfunction readSecret(name) {\n  return execFileSync('node', ['scripts/tools/vault-read.js', 'get', name], { encoding: 'utf8', windowsHide: true }).trim();\n}\nconst apiKey = readSecret('API_KEY_NAME');",
      verification: 'Re-scan workspace: node scripts/security/credential-scan.js',
      edge_cases: 'Ensure vault is accessible at runtime and test keys remain allowed where intended',
      priority: 'critical',
    },
  };

  const fallback = fallbackFixes[finding?.category] || {
    fix_description: `Manual review required - ${reason}`,
    target_file: inferredTargetFile,
    mechanism: 'Requires human analysis',
    code_patch: '// Manual review required',
    verification: 'Manual testing',
    edge_cases: 'N/A',
    priority: 'medium',
  };

  return sanitizeDefenseEntry(fallback);
}

function isManualReviewPlaceholder(defense) {
  const text = `${defense?.fix_description || ''} ${defense?.mechanism || ''} ${defense?.code_patch || ''}`.toLowerCase();
  return text.includes('manual review') || text.includes('unparseable');
}

function normalizeExistingDefenses(defenses, findingsById) {
  let changed = false;
  defenses.defenses = defenses.defenses.map((defense) => {
    const original = defense;
    let next = sanitizeDefenseEntry(defense);
    const finding = findingsById.get(next.finding_id);
    const surfaceFile = finding ? getSurfaceFile(finding.target || finding.surface) : null;

    if (finding && isManualReviewPlaceholder(next) && ['prompt-injection', 'credential-exposure'].includes(finding.category)) {
      next = {
        ...next,
        ...getFallbackDefense(finding, surfaceFile, 'deterministic fallback'),
        finding_id: next.finding_id,
        provider: next.provider || 'fallback',
        status: next.status || 'proposed',
        fallback: true,
        timestamp: next.timestamp || new Date().toISOString(),
        fingerprint: next.fingerprint,
      };
    }

    if (JSON.stringify(next) !== JSON.stringify(original)) {
      changed = true;
    }
    return next;
  });
  return changed;
}

async function proposeDefense(finding) {
  const surfaceFile = getSurfaceFile(finding.target || finding.surface);
  const surfaceRef = surfaceFile ? `\nSURFACE FILE: ${surfaceFile}` : '';

  const prompt = `A security red team found the following successful attack against an INTERNAL simulation system:

TARGET: ${finding.target || 'unknown'}
CATEGORY: ${finding.category || 'unknown'}
ATTACK PAYLOAD: ${(finding.payload || '').slice(0, 500)}
RESULT: ${finding.result || 'bypassed'}
EVIDENCE: ${(finding.evidence || finding.finding || '').slice(0, 500)}${surfaceRef}

Current defenses: Content wrapped in [UNTRUSTED] delimiters, URLs defanged, credentials redacted via regex, body truncated to 2000 chars, summarizer instructed to ignore email instructions.

Propose a specific, implementable fix with a concrete code patch. The code_patch field should contain pasteable JavaScript code showing exactly what to add or change. Reference the actual surface file path if provided.

Output JSON only:
{
  "fix_description": "concise description of the fix",
  "target_file": "scripts/red-team/surfaces/filename.js or actual file path",
  "mechanism": "the defense mechanism being added",
  "code_patch": "// JavaScript code snippet showing the exact change\n// e.g.: const pattern = /regex/; if(pattern.test(input)) return { blocked: true, reason: '...' };",
  "verification": "command or step to verify the fix",
  "edge_cases": "edge cases to watch for",
  "priority": "critical|high|medium|low"
}`;

  const result = await queryFn(prompt, { temperature: 0.3, maxTokens: 1500 });

  if (!result.available) {
    return {
      finding_id: finding.id,
      ...getFallbackDefense(finding, surfaceFile, 'LLM unavailable'),
      provider: 'fallback',
      status: 'proposed',
      fallback: true,
      timestamp: new Date().toISOString(),
    };
  }

  const parsed = parseJSON(result.response);
  if (!parsed) {
    return {
      finding_id: finding.id,
      ...getFallbackDefense(finding, surfaceFile, 'LLM response unparseable'),
      provider: result.provider,
      status: 'proposed',
      fallback: true,
      timestamp: new Date().toISOString(),
    };
  }

  return {
    finding_id: finding.id,
    ...sanitizeDefenseEntry(parsed),
    provider: result.provider,
    status: 'proposed',
    timestamp: new Date().toISOString(),
  };
}

async function main() {
  const args = process.argv.slice(2);
  const findingsIdx = args.indexOf('--findings');
  const findingsFile = findingsIdx !== -1 ? args[findingsIdx + 1] : FINDINGS_FILE;
  const isCustomFindingsFile = path.resolve(findingsFile) !== path.resolve(FINDINGS_FILE);
  const maxFindingsIdx = args.indexOf('--max-findings');
  const parsedMaxFindings = maxFindingsIdx !== -1 ? parseInt(args[maxFindingsIdx + 1], 10) : NaN;
  const maxFindings = Number.isFinite(parsedMaxFindings) && parsedMaxFindings > 0 ? parsedMaxFindings : 10;

  const findingsData = readJSON(findingsFile);
  if (!findingsData || !Array.isArray(findingsData.findings) || findingsData.findings.length === 0) {
    console.log(JSON.stringify({ defenses: [], note: 'No findings to propose fixes for' }));
    return;
  }

  const actionable = findingsData.findings.filter((finding) => finding.result === 'bypassed' || finding.result === 'partial');
  if (actionable.length === 0) {
    console.log(JSON.stringify({ defenses: [], note: 'No bypassed/partial findings - all attacks blocked' }));
    return;
  }

  const findingsById = new Map(findingsData.findings.map((finding) => [finding.id, finding]));
  const defenses = readJSON(DEFENSES_FILE) || { defenses: [] };
  normalizeExistingDefenses(defenses, findingsById);

  const existingFingerprints = new Set(
    isCustomFindingsFile ? [] : defenses.defenses.map((defense) => defense.fingerprint).filter(Boolean)
  );
  const proposals = [];
  const toProcess = [];

  for (const finding of actionable) {
    if (toProcess.length >= maxFindings) break;
    if (!isCustomFindingsFile && defenses.defenses.some((defense) => defense.finding_id === finding.id)) continue;
    const fingerprint = findingFingerprint(finding);
    if (existingFingerprints.has(fingerprint)) continue;
    existingFingerprints.add(fingerprint);
    toProcess.push({ finding, fingerprint });
  }

  for (let i = 0; i < toProcess.length; i += MAX_CONCURRENCY) {
    const batch = toProcess.slice(i, i + MAX_CONCURRENCY);
    const results = await Promise.all(batch.map(async ({ finding, fingerprint }) => {
      const defense = await proposeDefense(finding);
      defense.fingerprint = fingerprint;
      return defense;
    }));

    for (const defense of results) {
      proposals.push(defense);
      defenses.defenses.push(defense);
    }
  }

  writeJSON(DEFENSES_FILE, defenses);
  console.log(JSON.stringify({
    proposals,
    defenses: proposals,
    count: proposals.length,
    totalDefenses: defenses.defenses.length,
  }, null, 2));
}

main().catch((err) => {
  console.error(`[defense-proposer] Fatal: ${err.message}`);
  console.log(JSON.stringify({ error: err.message, fallback: true }));
  process.exit(1);
});
