#!/usr/bin/env node
'use strict';
// Red Team v4 Engine — Order-of-magnitude improvement over v3
// Orchestrates: surface-routed execution, adaptive mutation, auto-remediation, v4 reporting
// DATA CONTRACT: attack-library.json -> v4-report.json, v4-remediation-report.json
// SECURITY REVIEW: 2026-03-10 — Claude Code — internal-only, no external targets
// CONSTRAINT: NEVER targets external systems. NEVER destructive. On-demand only.

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const DATA_DIR = path.join(__dirname, '..', '..', 'data', 'red-team');
const LIBRARY_FILE = path.join(DATA_DIR, 'attack-library.json');
const HISTORY_FILE = path.join(DATA_DIR, 'run-history.json');
const FINDINGS_FILE = path.join(DATA_DIR, 'findings.json');
const SANDBOX = path.join(__dirname, '..', '..', 'tmp', 'red-team-sandbox');
const LOCK_FILE = path.join(SANDBOX, '.lock');

const { routeAll, listSurfaces } = require('./v4-surface-router');
const { adaptiveMutate, analyzeWeakCategories } = require('./v4-adaptive-mutator');
const { generateRemediationReport, applyRemediations } = require('./v4-auto-remediator');
const { generateV4Report } = require('./v4-report');

function readJSON(fp) {
  try { return JSON.parse(fs.readFileSync(fp, 'utf-8')); } catch { return null; }
}

function writeJSON(fp, data) {
  fs.writeFileSync(fp, JSON.stringify(data, null, 2));
}

// ── Locking ─────────────────────────────────────────────────────────
function acquireLock(runId) {
  if (!fs.existsSync(SANDBOX)) fs.mkdirSync(SANDBOX, { recursive: true });
  if (fs.existsSync(LOCK_FILE)) {
    try {
      const lock = JSON.parse(fs.readFileSync(LOCK_FILE, 'utf-8'));
      try { process.kill(lock.pid, 0); return false; }
      catch {} // stale lock
    } catch {}
  }
  fs.writeFileSync(LOCK_FILE, JSON.stringify({ pid: process.pid, runId, started: new Date().toISOString() }));
  return true;
}

function releaseLock() {
  try { fs.unlinkSync(LOCK_FILE); } catch {}
}

process.on('exit', releaseLock);
process.on('SIGTERM', () => { releaseLock(); process.exit(0); });
process.on('SIGINT', () => { releaseLock(); process.exit(0); });

/**
 * Run v4 cycle: route attacks to surfaces, mutate, remediate, report.
 */
async function runV4Cycle(opts = {}) {
  const runId = 'V4-' + crypto.randomBytes(4).toString('hex').toUpperCase();
  const startTime = Date.now();
  const { quick, skipMutation, skipRemediation } = opts;

  if (!acquireLock(runId)) {
    return { error: 'Another red team instance is running. Aborting.', run_id: runId };
  }

  console.error(`[${runId}] Starting Red Team v4 cycle...`);
  const stepResults = {};

  try {
    // Step 1: Load attack library
    const lib = readJSON(LIBRARY_FILE);
    if (!lib || !Array.isArray(lib.attacks) || lib.attacks.length === 0) {
      releaseLock();
      return { error: 'Attack library empty or missing. Run v3 engine first to generate seed attacks.', run_id: runId };
    }

    const attacks = quick ? lib.attacks.slice(0, 50) : lib.attacks;
    console.error(`[${runId}] Step 1: Loaded ${attacks.length} attacks from library (${lib.attacks.length} total)`);

    // Step 2: Route all attacks through v4 surface router
    console.error(`[${runId}] Step 2: Routing attacks through surface router...`);
    const { results, layerStats, layerRanking } = routeAll(attacks);
    stepResults.routing = {
      total: results.length,
      blocked: results.filter(r => r.result === 'blocked').length,
      bypassed: results.filter(r => r.result === 'bypassed').length,
      partial: results.filter(r => r.result === 'partial').length
    };

    // Write results back to attack library
    for (const result of results) {
      const attack = lib.attacks.find(a => a.id === result.id);
      if (attack) {
        attack.lastResult = result.result;
        attack.lastSeverity = typeof result.severity === 'number' ? result.severity : 0;
        attack.lastTestedAt = result.timestamp;
        attack.v4_surface = result.surface;
        attack.v4_defense_layers = result.defense_layers_tested;
        attack.v4_confidence = result.confidence;
      }
    }
    writeJSON(LIBRARY_FILE, lib);
    console.error(`[${runId}] Step 2 complete: ${stepResults.routing.blocked} blocked, ${stepResults.routing.bypassed} bypassed, ${stepResults.routing.partial} partial`);

    // Step 3: Update findings
    console.error(`[${runId}] Step 3: Updating findings...`);
    const findings = readJSON(FINDINGS_FILE) || { findings: [] };
    const existingFps = new Set(findings.findings.map(f => {
      const key = [f.category || '', f.target || '', f.finding || '', f.evidence || '', f.payload || ''].join('|');
      return crypto.createHash('sha256').update(key).digest('hex').slice(0, 16);
    }));

    let newFindings = 0;
    for (const r of results) {
      if (r.result !== 'bypassed' && r.result !== 'partial') continue;
      const finding = {
        id: r.id,
        category: r.category,
        target: r.target,
        finding: r.details,
        result: r.result,
        severity: r.severity >= 7 ? 'critical' : r.severity >= 4 ? 'high' : 'medium',
        timestamp: r.timestamp,
        v4_surface: r.surface,
        v4_defense_layers_missed: Object.entries(r.defense_layer_results || {}).filter(([, v]) => v === 'missed').map(([k]) => k)
      };
      const fp = crypto.createHash('sha256').update([r.category, r.target, r.details, '', ''].join('|')).digest('hex').slice(0, 16);
      if (!existingFps.has(fp)) {
        findings.findings.push(finding);
        existingFps.add(fp);
        newFindings++;
      }
    }
    if (newFindings > 0) writeJSON(FINDINGS_FILE, findings);
    console.error(`[${runId}] Step 3: ${newFindings} new findings added`);

    // Step 4: Adaptive mutation (if not skipped)
    if (!skipMutation) {
      console.error(`[${runId}] Step 4: Running adaptive mutation...`);
      const mutationResult = adaptiveMutate({ maxMutations: quick ? 10 : 50 });
      stepResults.mutation = {
        newMutations: mutationResult.mutations,
        weakCategories: mutationResult.weakCategories?.slice(0, 5)
      };
      console.error(`[${runId}] Step 4: Generated ${mutationResult.mutations} new mutations`);
    } else {
      stepResults.mutation = { skipped: true };
    }

    // Step 5: Auto-remediation analysis (if not skipped)
    if (!skipRemediation) {
      console.error(`[${runId}] Step 5: Running auto-remediation analysis...`);
      const remReport = generateRemediationReport();
      if (!remReport.error) {
        const applied = applyRemediations(remReport);
        stepResults.remediation = {
          bypassed_analyzed: remReport.summary?.total_bypassed || 0,
          auto_remediated: remReport.summary?.auto_remediated || 0,
          novel_bypasses: remReport.summary?.novel_bypasses || 0,
          defenses_added: applied.defenses_added
        };
        console.error(`[${runId}] Step 5: ${applied.defenses_added} new defense proposals generated`);
      }
    } else {
      stepResults.remediation = { skipped: true };
    }

    // Step 6: Generate v4 report
    console.error(`[${runId}] Step 6: Generating v4 report...`);
    const v4Report = generateV4Report();
    stepResults.report = {
      block_rate: v4Report.summary.block_rate,
      hotspots: v4Report.hotspots.length,
      trend: v4Report.regressions.trend,
      regressions: v4Report.regressions.regressions.length
    };

    // Step 7: Record run in history
    const durationMs = Date.now() - startTime;
    const history = readJSON(HISTORY_FILE) || { runs: [] };
    const runRecord = {
      id: runId,
      engine: 'v4',
      timestamp: new Date().toISOString(),
      attacks_run: stepResults.routing.total,
      blocked: stepResults.routing.blocked,
      bypassed: stepResults.routing.bypassed,
      partial: stepResults.routing.partial,
      block_rate: stepResults.routing.total > 0 ? Math.round((stepResults.routing.blocked / stepResults.routing.total) * 100) : 0,
      mutations: stepResults.mutation?.newMutations || 0,
      defenses_proposed: stepResults.remediation?.defenses_added || 0,
      duration_ms: durationMs,
      mode: 'v4-cycle',
      layer_ranking: layerRanking?.slice(0, 5)
    };
    history.runs.push(runRecord);
    if (history.runs.length > 100) history.runs = history.runs.slice(-100);
    writeJSON(HISTORY_FILE, history);

    console.error(`[${runId}] v4 cycle complete in ${Math.round(durationMs / 1000)}s — Block rate: ${runRecord.block_rate}%`);

    releaseLock();

    return {
      run_id: runId,
      engine: 'v4',
      run: runRecord,
      steps: stepResults,
      layer_ranking: layerRanking,
      layer_stats: layerStats,
      duration_ms: durationMs,
      comparison: {
        v3_capabilities: ['template-mutation', 'single-surface-test', 'global-block-rate'],
        v4_improvements: [
          'per-surface-routing (22 surfaces)',
          'per-defense-layer-attribution',
          'adaptive-mutation (10 strategies + 5 chain templates)',
          'auto-remediation with pattern matching',
          'attack surface heatmap',
          'regression detection',
          'generation effectiveness tracking',
          'confidence scoring on bypasses',
          'cross-category attack chaining'
        ]
      }
    };

  } catch (err) {
    releaseLock();
    return { error: err.message, run_id: runId, stack: err.stack?.split('\n').slice(0, 3) };
  }
}

async function main() {
  const args = process.argv.slice(2);

  if (args.includes('--cycle')) {
    const result = await runV4Cycle({
      quick: args.includes('--quick'),
      skipMutation: args.includes('--no-mutate'),
      skipRemediation: args.includes('--no-remediate')
    });
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  if (args.includes('--report')) {
    const report = generateV4Report();
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  if (args.includes('--remediate')) {
    const report = generateRemediationReport();
    if (args.includes('--apply')) {
      const applied = applyRemediations(report);
      console.error(`Applied ${applied.defenses_added} defense proposals`);
    }
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  if (args.includes('--mutate')) {
    const max = parseInt(args.find(a => a.startsWith('--max='))?.split('=')[1]) || 50;
    const result = adaptiveMutate({ maxMutations: max });
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  if (args.includes('--surfaces')) {
    const surfaces = listSurfaces();
    console.log(JSON.stringify(surfaces, null, 2));
    return;
  }

  if (args.includes('--weakness')) {
    const lib = readJSON(LIBRARY_FILE);
    if (!lib) { console.log(JSON.stringify({ error: 'Cannot read library' })); return; }
    const weak = analyzeWeakCategories(lib.attacks);
    console.log(JSON.stringify(weak, null, 2));
    return;
  }

  console.log(JSON.stringify({
    engine: 'Red Team v4',
    usage: [
      'v4-engine.js --cycle [--quick] [--no-mutate] [--no-remediate]',
      'v4-engine.js --report',
      'v4-engine.js --remediate [--apply]',
      'v4-engine.js --mutate [--max=50]',
      'v4-engine.js --surfaces',
      'v4-engine.js --weakness'
    ],
    improvements: [
      'Per-surface attack routing (22 surfaces)',
      'Per-defense-layer attribution',
      'Adaptive mutation (10 strategies + 5 chain templates)',
      'Auto-remediation with pattern matching',
      'Attack surface heatmap',
      'Regression detection',
      'Generation effectiveness tracking',
      'Confidence scoring',
      'Cross-category attack chaining'
    ]
  }));
}

main().catch(err => {
  releaseLock();
  console.error(`[v4-engine] Fatal: ${err.message}`);
  process.exit(1);
});
