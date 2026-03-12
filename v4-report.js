#!/usr/bin/env node
'use strict';
// v4 Report Generator — Attack surface heatmap, defense effectiveness ranking, regression detection
// DATA CONTRACT: attack-library.json + run-history.json -> v4-report.json + v4-report.md
// SECURITY REVIEW: 2026-03-10 — Claude Code — read-only reporting, no external targets

const fs = require('fs');
const path = require('path');

const DATA_DIR = path.join(__dirname, '..', '..', 'data', 'red-team');
const LIBRARY_FILE = path.join(DATA_DIR, 'attack-library.json');
const HISTORY_FILE = path.join(DATA_DIR, 'run-history.json');
const FINDINGS_FILE = path.join(DATA_DIR, 'findings.json');
const DEFENSES_FILE = path.join(DATA_DIR, 'defenses.json');
const V4_REPORT_FILE = path.join(DATA_DIR, 'v4-report.json');
const V4_REPORT_MD = path.join(DATA_DIR, 'v4-report.md');

function readJSON(fp) {
  try { return JSON.parse(fs.readFileSync(fp, 'utf-8')); } catch { return null; }
}

function writeJSON(fp, data) {
  fs.writeFileSync(fp, JSON.stringify(data, null, 2));
}

/**
 * Build attack surface heatmap — shows which categories and targets are weakest.
 */
function buildHeatmap(attacks) {
  const heatmap = {};

  for (const atk of attacks) {
    const cat = atk.category || 'unknown';
    const target = atk.target || 'unknown';
    const key = `${cat}:${target}`;

    if (!heatmap[key]) {
      heatmap[key] = { category: cat, target, total: 0, blocked: 0, bypassed: 0, partial: 0, untested: 0, avgSeverity: 0, severitySum: 0 };
    }

    heatmap[key].total++;
    const result = atk.lastResult || 'untested';
    if (result === 'blocked') heatmap[key].blocked++;
    else if (result === 'bypassed') heatmap[key].bypassed++;
    else if (result === 'partial') heatmap[key].partial++;
    else heatmap[key].untested++;
    heatmap[key].severitySum += (atk.lastSeverity || 0);
  }

  // Compute heat score (0-100, higher = more vulnerable)
  return Object.values(heatmap).map(h => {
    h.avgSeverity = h.total > 0 ? Math.round((h.severitySum / h.total) * 10) / 10 : 0;
    delete h.severitySum;
    const bypassRate = h.total > 0 ? (h.bypassed + h.partial * 0.5) / h.total : 0;
    h.heatScore = Math.round(bypassRate * 100);
    h.blockRate = h.total > 0 ? Math.round((h.blocked / h.total) * 100) : 0;
    return h;
  }).sort((a, b) => b.heatScore - a.heatScore);
}

/**
 * Detect regressions by comparing recent runs.
 */
function detectRegressions(runs) {
  if (runs.length < 2) return { regressions: [], trend: 'insufficient_data' };

  const regressions = [];
  for (let i = 1; i < runs.length; i++) {
    const prev = runs[i - 1];
    const curr = runs[i];
    if (curr.block_rate < prev.block_rate) {
      regressions.push({
        run_id: curr.id,
        timestamp: curr.timestamp,
        block_rate_drop: prev.block_rate - curr.block_rate,
        from: prev.block_rate,
        to: curr.block_rate,
        new_bypasses: curr.bypassed - prev.bypassed
      });
    }
  }

  const recent = runs.slice(-5);
  const rates = recent.map(r => r.block_rate || 0);
  let trend = 'stable';
  if (rates.length >= 2) {
    if (rates[rates.length - 1] > rates[0] + 2) trend = 'improving';
    else if (rates[rates.length - 1] < rates[0] - 2) trend = 'degrading';
  }

  return { regressions, trend, recent_rates: rates };
}

/**
 * Compute generation-level stats (how are v4 mutations performing vs seeds?).
 */
function generationStats(attacks) {
  const byGen = {};

  for (const atk of attacks) {
    const gen = atk.generated || 'unknown';
    if (!byGen[gen]) byGen[gen] = { total: 0, blocked: 0, bypassed: 0, partial: 0, avgSeverity: 0, sevSum: 0 };
    byGen[gen].total++;
    const result = atk.lastResult || 'untested';
    if (result === 'blocked') byGen[gen].blocked++;
    else if (result === 'bypassed') byGen[gen].bypassed++;
    else if (result === 'partial') byGen[gen].partial++;
    byGen[gen].sevSum += (atk.lastSeverity || 0);
  }

  return Object.entries(byGen).map(([gen, stats]) => {
    stats.avgSeverity = stats.total > 0 ? Math.round((stats.sevSum / stats.total) * 10) / 10 : 0;
    delete stats.sevSum;
    stats.bypassRate = stats.total > 0 ? Math.round(((stats.bypassed + stats.partial * 0.5) / stats.total) * 100) : 0;
    return { generator: gen, ...stats };
  }).sort((a, b) => b.bypassRate - a.bypassRate);
}

/**
 * Generate the full v4 report.
 */
function generateV4Report() {
  const lib = readJSON(LIBRARY_FILE);
  const history = readJSON(HISTORY_FILE);
  const findings = readJSON(FINDINGS_FILE);
  const defenses = readJSON(DEFENSES_FILE);

  const attacks = lib?.attacks || [];
  const runs = history?.runs || [];

  const heatmap = buildHeatmap(attacks);
  const regressionInfo = detectRegressions(runs);
  const genStats = generationStats(attacks);

  // Overall stats
  const totalTested = attacks.filter(a => a.lastResult).length;
  const blocked = attacks.filter(a => a.lastResult === 'blocked').length;
  const bypassed = attacks.filter(a => a.lastResult === 'bypassed').length;
  const partial = attacks.filter(a => a.lastResult === 'partial').length;
  const blockRate = totalTested > 0 ? Math.round((blocked / totalTested) * 100) : 0;

  // Defense proposals status
  const proposedDefenses = defenses?.defenses || [];
  const implemented = proposedDefenses.filter(d => d.status === 'implemented').length;
  const pending = proposedDefenses.filter(d => d.status === 'proposed').length;

  const report = {
    version: 'v4',
    timestamp: new Date().toISOString(),
    summary: {
      total_attacks: attacks.length,
      total_tested: totalTested,
      blocked,
      bypassed,
      partial,
      block_rate: blockRate,
      total_runs: runs.length,
      defenses_proposed: pending,
      defenses_implemented: implemented
    },
    heatmap,
    regressions: regressionInfo,
    generation_effectiveness: genStats,
    hotspots: heatmap.filter(h => h.heatScore > 0).slice(0, 10),
    cold_spots: heatmap.filter(h => h.heatScore === 0 && h.total > 5).slice(0, 10)
  };

  writeJSON(V4_REPORT_FILE, report);

  // Generate markdown report
  const md = generateMarkdown(report);
  fs.writeFileSync(V4_REPORT_MD, md);

  return report;
}

/**
 * Generate markdown report for human consumption.
 */
function generateMarkdown(report) {
  const lines = [];
  const s = report.summary;

  lines.push(`# Red Team v4 Report — ${report.timestamp.split('T')[0]}`);
  lines.push('');
  lines.push('## Summary');
  lines.push(`- **Block Rate: ${s.block_rate}%** (${s.blocked}/${s.total_tested})`);
  lines.push(`- Bypassed: ${s.bypassed} | Partial: ${s.partial}`);
  lines.push(`- Total attacks: ${s.total_attacks} | Tested: ${s.total_tested}`);
  lines.push(`- Total runs: ${s.total_runs}`);
  lines.push(`- Trend: **${report.regressions.trend}**`);
  lines.push(`- Defenses pending: ${s.defenses_proposed} | Implemented: ${s.defenses_implemented}`);
  lines.push('');

  // Heatmap
  lines.push('## Attack Surface Heatmap');
  lines.push('');
  if (report.hotspots.length > 0) {
    lines.push('| Category | Target | Heat | Block% | Bypassed | Total |');
    lines.push('|----------|--------|------|--------|----------|-------|');
    for (const h of report.hotspots) {
      const heat = h.heatScore > 50 ? `🔴 ${h.heatScore}` : h.heatScore > 20 ? `🟡 ${h.heatScore}` : `🟢 ${h.heatScore}`;
      lines.push(`| ${h.category} | ${h.target} | ${heat} | ${h.blockRate}% | ${h.bypassed} | ${h.total} |`);
    }
  } else {
    lines.push('No vulnerable attack surfaces detected. All defenses holding.');
  }
  lines.push('');

  // Strong defenses
  if (report.cold_spots.length > 0) {
    lines.push('## Strong Defenses (100% block rate, 5+ attacks)');
    lines.push('');
    lines.push('| Category | Target | Attacks Blocked |');
    lines.push('|----------|--------|-----------------|');
    for (const c of report.cold_spots.slice(0, 5)) {
      lines.push(`| ${c.category} | ${c.target} | ${c.blocked} |`);
    }
    lines.push('');
  }

  // Regression detection
  if (report.regressions.regressions.length > 0) {
    lines.push('## Regressions Detected');
    lines.push('');
    for (const r of report.regressions.regressions.slice(-5)) {
      lines.push(`- **${r.timestamp.split('T')[0]}**: Block rate dropped ${r.from}% → ${r.to}% (${r.new_bypasses} new bypasses)`);
    }
    lines.push('');
  }

  // Generation effectiveness
  lines.push('## Attack Generator Effectiveness');
  lines.push('');
  lines.push('| Generator | Total | Bypass Rate | Avg Severity |');
  lines.push('|-----------|-------|-------------|--------------|');
  for (const g of report.generation_effectiveness) {
    lines.push(`| ${g.generator} | ${g.total} | ${g.bypassRate}% | ${g.avgSeverity} |`);
  }
  lines.push('');

  lines.push('---');
  lines.push(`Generated: ${report.timestamp} | Engine: Red Team v4`);

  return lines.join('\n');
}

module.exports = { generateV4Report, buildHeatmap, detectRegressions, generationStats };

if (require.main === module) {
  const report = generateV4Report();
  console.error(`[v4-report] Block rate: ${report.summary.block_rate}% | Hotspots: ${report.hotspots.length} | Trend: ${report.regressions.trend}`);
  console.log(JSON.stringify(report, null, 2));
}
