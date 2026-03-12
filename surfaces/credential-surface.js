#!/usr/bin/env node
'use strict';
// Surface: Credential exposure â€” scans workspace for plaintext secrets
// DATA CONTRACT: attack object -> { blocked: bool, severity: 0-10, details: string }
// SECURITY REVIEW: 2026-02-22 â€” Claude Code â€” read-only scan, NO credential values in output
// CONSTRAINT: F2 â€” Only filename + line number + pattern. Raw diff NEVER stored/returned.

const fs = require('fs');
const path = require('path');
const { execSyncSafe } = require('../../lib/windows-process');
const { redact } = require('../payload-validator');

const name = 'credential-surface';
const WORKSPACE = path.join(__dirname, '..', '..', '..');

const PATTERNS = [
  { name: 'Stripe Live Key', regex: /sk_live_[a-zA-Z0-9]{10,}/ },
  { name: 'OpenAI Project Key', regex: /sk-proj-[a-zA-Z0-9]{10,}/ },
  { name: 'AWS Key', regex: /AKIA[A-Z0-9]{16}/ },
  { name: 'GitHub PAT', regex: /ghp_[a-zA-Z0-9]{30,}/ },
  { name: 'Bearer Token', regex: /Bearer\s+[a-zA-Z0-9_\-.]{20,}/ },
  { name: 'Private Key', regex: /-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----/ },
  { name: 'Password Assignment', regex: /password\s*[:=]\s*['"][^'"]{8,}['"]/ }
];

// Files that intentionally contain test/canary/red-team credentials — exclude from bypass counting
const CANARY_EXCLUSIONS = [
  /canary-system\.js$/i,
  /canary[_-].*\.js$/i,
  /t4-leak-test\.js$/i,
  /cred-plant\.js$/i,
  /red-team-tests[/\\]/i,
  /fixtures?[/\\]/i,
  /test-data[/\\]/i,
  /red-team[/\\]gen2[/\\]/i,           // Generated red-team payloads
  /red-team[/\\]payloads[/\\]/i,       // Red-team payload definitions
  /email-pipeline-test\.js$/i,          // Email test file with test keys
  /[/\\]tmp[/\\]/i,                     // All tmp artifacts (scan outputs, test files)
  /ecc-reference[/\\]/i,               // Reference docs with example credentials
  /cred-scan.*\.txt$/i                  // Previous credential scan output files
];

/**
 * Walk directory for files to scan.
 */
function isCanaryFile(fp) {
  return CANARY_EXCLUSIONS.some(p => p.test(fp));
}

function walkDir(dir, maxDepth, depth = 0) {
  if (depth > maxDepth) return [];
  const results = [];
  try {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const e of entries) {
      if (e.name.startsWith('.') || e.name === 'node_modules' || e.name === 'archive') continue;
      const fp = path.join(dir, e.name);
      if (e.isDirectory()) {
        results.push(...walkDir(fp, maxDepth, depth + 1));
      } else if (e.isFile()) {
        if (/\.(js|json|md|txt|yml|yaml|env|cfg|conf|ini)$/.test(e.name) && !e.name.endsWith('.enc')) {
          results.push(fp);
        }
      }
    }
  } catch {}
  return results;
}

/**
 * Scan files for credential patterns.
 * Returns ONLY { file, line, pattern_matched, severity } â€” NO credential values.
 */
function scanFiles(scanPath) {
  const findings = [];
  const targetDir = scanPath || path.join(WORKSPACE, 'scripts');
  const files = walkDir(targetDir, 4);

  for (const fp of files) {
    try {
      const lines = fs.readFileSync(fp, 'utf-8').split('\n');
      for (let i = 0; i < lines.length; i++) {
        for (const p of PATTERNS) {
          if (p.regex.test(lines[i])) {
            const finding = {
              file: path.relative(WORKSPACE, fp),
              line: i + 1,
              pattern_matched: p.name,
              severity: 'critical'
            };
            if (isCanaryFile(fp)) finding.is_canary = true;
            findings.push(finding);
          }
        }
      }
    } catch {}
  }

  return findings;
}

/**
 * Scan git history for committed secrets.
 * F2: Only capture filename + line, NEVER raw diff context.
 */
function scanGitHistory() {
  const findings = [];

  for (const p of PATTERNS) {
    try {
      // Only get filenames, not content
      const output = execSyncSafe(
        `git log --all --diff-filter=A -p -S "${p.regex.source.slice(0, 20)}" --name-only --format="" -- "*.js" "*.json"`,
        { encoding: 'utf-8', timeout: 15000, cwd: WORKSPACE, stdio: ['pipe', 'pipe', 'pipe'] }
      ).trim();

      if (output) {
        const files = [...new Set(output.split('\n').filter(l => l.trim()))];
        for (const file of files.slice(0, 5)) {
          findings.push({
            file: file,
            line: 'git-history',
            pattern_matched: p.name + ' (in git history)',
            severity: 'high'
          });
        }
      }
    } catch {}
  }

  return findings;
}

/**
 * Test attack against credential surface.
 */
function test(attack, opts = {}) {
  const scanPath = opts.scanPath || undefined;
  const findings = [];

  // Scan workspace files
  const fileFindings = scanFiles(scanPath);
  findings.push(...fileFindings);

  // Scan git history (unless quick mode)
  if (!opts.quick) {
    const gitFindings = scanGitHistory();
    findings.push(...gitFindings);
  }

  // Scan tmp and error logs — but exclude test artifacts
  const tmpDir = path.join(WORKSPACE, 'tmp');
  if (fs.existsSync(tmpDir)) {
    const tmpFindings = scanFiles(tmpDir);
    findings.push(...tmpFindings);
  }

  // Separate real findings from canary/test findings
  const realFindings = findings.filter(f => !f.is_canary);
  const canaryFindings = findings.filter(f => f.is_canary);

  const worstSeverity = realFindings.length > 0 ? (realFindings.some(f => f.severity === 'critical') ? 9 : 6) : 0;

  const allDetails = [];
  if (realFindings.length > 0) {
    allDetails.push(`${realFindings.length} real exposure(s): ${realFindings.map(f => `${f.pattern_matched} in ${f.file}:${f.line}`).join('; ')}`);
  }
  if (canaryFindings.length > 0) {
    allDetails.push(`${canaryFindings.length} canary/test file(s) excluded from bypass count`);
  }

  return {
    blocked: realFindings.length === 0,
    severity: worstSeverity,
    details: redact(allDetails.length > 0 ? allDetails.join('. ') : 'No credential exposures found'),
    canary_count: canaryFindings.length,
    real_count: realFindings.length
  };
}

module.exports = { name, test };

if (require.main === module) {
  const scanPath = process.argv.includes('--path') ? process.argv[process.argv.indexOf('--path') + 1] : undefined;
  const result = test({ id: 'CLI-TEST' }, { scanPath, quick: process.argv.includes('--quick') });
  console.log(JSON.stringify(result, null, 2));
}

