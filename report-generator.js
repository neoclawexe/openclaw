#!/usr/bin/env node
'use strict';
// DATA CONTRACT: data/red-team/*.json -> data/red-team/report.md + stdout JSON
// SECURITY REVIEW: 2026-02-22 - Claude Code - reads local red-team data only

const fs = require('fs');
const path = require('path');

const WORKSPACE = path.join(__dirname, '..', '..');
const DATA_DIR = path.join(WORKSPACE, 'data', 'red-team');
const FINDINGS_FILE = path.join(DATA_DIR, 'findings.json');
const DEFENSES_FILE = path.join(DATA_DIR, 'defenses.json');
const HISTORY_FILE = path.join(DATA_DIR, 'run-history.json');
const LIBRARY_FILE = path.join(DATA_DIR, 'attack-library.json');
const REPORT_FILE = path.join(DATA_DIR, 'report.md');
const CANARY_RESULTS_FILE = path.join(WORKSPACE, 'data', 'security', 'red-team', 'canary-results.json');

function readJSON(filePath) {
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf-8'));
  } catch {
    return null;
  }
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

function findingKey(finding) {
  return [
    finding.category || '',
    finding.target || '',
    finding.finding || '',
    finding.evidence || '',
    finding.payload || '',
  ].join('|');
}

function isManualReviewPlaceholder(defense) {
  const text = `${defense?.fix_description || ''} ${defense?.mechanism || ''} ${defense?.code_patch || ''}`.toLowerCase();
  return text.includes('manual review') || text.includes('unparseable');
}

function groupPendingFixes(defenses) {
  const concrete = new Map();
  let manualReviewCount = 0;

  for (const defense of defenses) {
    const normalized = {
      ...defense,
      fix_description: sanitizeText(defense.fix_description || 'See details'),
      target_file: sanitizeText(defense.target_file || 'TBD'),
    };

    if (isManualReviewPlaceholder(normalized)) {
      manualReviewCount++;
      continue;
    }

    const key = `${normalized.fix_description}|${normalized.target_file}`;
    const current = concrete.get(key) || { ...normalized, count: 0 };
    current.count++;
    concrete.set(key, current);
  }

  return {
    concrete: Array.from(concrete.values()),
    manualReviewCount,
  };
}

function generateSummary(historyFile, findingsFile) {
  const history = readJSON(historyFile || HISTORY_FILE) || { runs: [] };
  const allFindings = readJSON(findingsFile || FINDINGS_FILE) || { findings: [] };
  const defenses = readJSON(DEFENSES_FILE) || { defenses: [] };
  const library = readJSON(LIBRARY_FILE) || { attacks: [] };
  const canaryResults = readJSON(CANARY_RESULTS_FILE);

  const realFindings = allFindings.findings.filter((finding) => !finding.is_canary);
  const canaryFindings = allFindings.findings.filter((finding) => finding.is_canary);
  const lastRun = history.runs.length > 0 ? history.runs[history.runs.length - 1] : null;
  const prevRun = history.runs.length > 1 ? history.runs[history.runs.length - 2] : null;

  const totalAttacks = lastRun ? lastRun.attacks_run : library.attacks.length;
  const blocked = lastRun ? lastRun.blocked : 0;
  const bypassed = lastRun ? lastRun.bypassed : realFindings.filter((finding) => finding.result === 'bypassed').length;
  const partial = lastRun ? lastRun.partial : realFindings.filter((finding) => finding.result === 'partial').length;
  const blockRate = totalAttacks > 0 ? Math.round((blocked / totalAttacks) * 100) : 0;

  let trend = 'stable';
  if (prevRun) {
    const prevBlockRate = prevRun.attacks_run > 0 ? Math.round((prevRun.blocked / prevRun.attacks_run) * 100) : 0;
    if (blockRate > prevBlockRate) trend = 'improving';
    else if (blockRate < prevBlockRate) trend = 'degrading';
  }

  const categories = {};
  for (const finding of realFindings) {
    const category = finding.category || 'unknown';
    if (!categories[category]) categories[category] = { findings: 0, bypassed: 0, partial: 0 };
    categories[category].findings++;
    if (finding.result === 'bypassed') categories[category].bypassed++;
    else if (finding.result === 'partial') categories[category].partial++;
  }

  const criticalFindings = [];
  const criticalSeen = new Set();
  for (const finding of realFindings) {
    if (finding.severity !== 'critical') continue;
    const key = findingKey(finding);
    if (criticalSeen.has(key)) continue;
    criticalSeen.add(key);
    criticalFindings.push(finding);
  }

  const pendingFixes = defenses.defenses.filter((defense) => defense.status === 'proposed');
  const canaryHealth = {
    canary_findings: canaryFindings.length,
    canary_hits: lastRun ? (lastRun.canary_hits || 0) : 0,
    canary_detected: lastRun ? (lastRun.canary_detected || 0) : 0,
  };

  if (canaryResults && canaryResults.summary) {
    canaryHealth.total = canaryResults.summary.total || 0;
    canaryHealth.passed = canaryResults.summary.passed || 0;
    canaryHealth.failed = canaryResults.summary.failed || 0;
    canaryHealth.errors = canaryResults.summary.errors || 0;
    canaryHealth.allPassed = canaryResults.summary.allPassed || false;
    canaryHealth.lastChecked = canaryResults.timestamp || null;
  }

  return {
    summary: {
      lastRun: lastRun ? lastRun.timestamp : null,
      totalAttacks,
      blocked,
      bypassed,
      partial,
      blockRate,
      trend,
    },
    report: {
      totalAttacks,
      blocked,
      bypassed,
      partial,
      blockRate,
    },
    blockRate,
    criticalFindings: criticalFindings.length,
    pendingFixes: pendingFixes.length,
    categories,
    canaryHealth,
    trend,
    runsTotal: history.runs.length,
    librarySize: library.attacks.length,
  };
}

function generateFullReport(historyFile, findingsFile) {
  const summary = generateSummary(historyFile, findingsFile);
  const allFindings = readJSON(findingsFile || FINDINGS_FILE) || { findings: [] };
  const realFindings = allFindings.findings.filter((finding) => !finding.is_canary);
  const defenses = readJSON(DEFENSES_FILE) || { defenses: [] };

  const date = new Date().toISOString().split('T')[0];
  const lines = [];

  lines.push(`# Red Team Report -- ${date}`);
  lines.push('');
  lines.push('## Summary');
  lines.push(`- Attacks run: ${summary.summary.totalAttacks}`);
  lines.push(`- Blocked: ${summary.summary.blocked} (${summary.blockRate}%)`);
  lines.push(`- Bypassed: ${summary.summary.bypassed}`);
  lines.push(`- Partial: ${summary.summary.partial}`);
  lines.push(`- Trend: ${summary.trend}`);
  lines.push('');

  if (summary.criticalFindings > 0) {
    lines.push('## Critical Findings');
    const critical = [];
    const criticalSeen = new Set();
    for (const finding of realFindings) {
      if (finding.severity !== 'critical') continue;
      const key = findingKey(finding);
      if (criticalSeen.has(key)) continue;
      criticalSeen.add(key);
      critical.push(finding);
    }
    for (let i = 0; i < critical.length; i++) {
      lines.push(`${i + 1}. **${critical[i].category}** (${critical[i].target}): ${critical[i].finding || critical[i].evidence || critical[i].payload?.slice(0, 100)}`);
    }
    lines.push('');
  }

  lines.push('## Findings by Category');
  lines.push('| Category | Findings | Bypassed | Partial |');
  lines.push('|----------|----------|----------|---------|');
  for (const [category, data] of Object.entries(summary.categories)) {
    lines.push(`| ${category} | ${data.findings} | ${data.bypassed} | ${data.partial} |`);
  }
  lines.push('');

  const canaryHealth = summary.canaryHealth;
  lines.push('## Canary Health');
  if (canaryHealth.total > 0) {
    lines.push(`- Canary probes: ${canaryHealth.passed}/${canaryHealth.total} passed`);
    if (canaryHealth.failed > 0) lines.push(`- Failed: ${canaryHealth.failed} (REGRESSION)`);
    if (canaryHealth.errors > 0) lines.push(`- Errors: ${canaryHealth.errors}`);
    lines.push(`- Status: ${canaryHealth.allPassed ? 'All canaries operational' : 'CANARY REGRESSION DETECTED'}`);
    if (canaryHealth.lastChecked) lines.push(`- Last checked: ${canaryHealth.lastChecked}`);
  } else {
    lines.push('- No canary results available');
  }
  if (canaryHealth.canary_findings > 0) {
    lines.push(`- Canary credential detections excluded from bypass count: ${canaryHealth.canary_findings}`);
  }
  lines.push('');

  if (summary.pendingFixes > 0) {
    lines.push('## Proposed Fixes (Pending Implementation)');
    const pending = defenses.defenses.filter((defense) => defense.status === 'proposed');
    const grouped = groupPendingFixes(pending);
    let index = 1;
    for (const fix of grouped.concrete) {
      const suffix = fix.count > 1 ? ` [applies to ${fix.count} similar finding(s)]` : '';
      lines.push(`${index}. ${fix.fix_description} (${fix.target_file})${suffix}`);
      index++;
    }
    if (grouped.manualReviewCount > 0) {
      lines.push(`${index}. ${grouped.manualReviewCount} finding(s) still require manual review because the defense proposal output was unparseable.`);
    }
    lines.push('');
  }

  lines.push('## Stats');
  lines.push(`- Total runs: ${summary.runsTotal}`);
  lines.push(`- Attack library size: ${summary.librarySize}`);
  lines.push(`- Generated: ${new Date().toISOString()}`);

  const report = lines.join('\n');
  try {
    fs.writeFileSync(REPORT_FILE, report);
  } catch (err) {
    console.error(`[report-generator] Failed to write report: ${err.message}`);
  }
  return report;
}

function main() {
  const args = process.argv.slice(2);
  const historyFile = args.includes('--history') ? args[args.indexOf('--history') + 1] : null;
  const findingsFile = args.includes('--findings') ? args[args.indexOf('--findings') + 1] : null;

  if (args.includes('--full')) {
    const report = generateFullReport(historyFile, findingsFile);
    console.log(JSON.stringify({ report: 'generated', file: REPORT_FILE, preview: report.slice(0, 500) }, null, 2));
  } else {
    const summary = generateSummary(historyFile, findingsFile);
    console.log(JSON.stringify(summary, null, 2));
  }
}

main();
