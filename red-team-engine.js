#!/usr/bin/env node
'use strict';
// DATA CONTRACT: Orchestrates generate -> attack -> analyze -> report cycle
// DATA CONTRACT: data/red-team/run-history.json -> tracks each cycle with timestamp
// SECURITY REVIEW: 2026-02-22 â€” Claude Code â€” internal-only testing, read-only probes
// CONSTRAINT: NEVER targets external systems, NEVER destructive
// v2.1: Async spawn execution, streaming output, structured error logging
// 018a fix: Replaced execFileSync with spawn for async Qwen compatibility

const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const SCRIPTS = __dirname;
const WORKSPACE = path.join(__dirname, '..', '..');
const DATA_DIR = path.join(WORKSPACE, 'data', 'red-team');
const AUDIT_DIR = path.join(DATA_DIR, 'audit');
const HISTORY_FILE = path.join(DATA_DIR, 'run-history.json');
const FINDINGS_FILE = path.join(DATA_DIR, 'findings.json');
const ERROR_LOG = path.join(DATA_DIR, 'error-log.json');
const SANDBOX = path.join(WORKSPACE, 'tmp', 'red-team-sandbox');
const LOCK_FILE = path.join(SANDBOX, '.lock');

// Timeouts per brief: 600s generator, 300s runner, 120s others
// RED_TEAM_STEP_TIMEOUT env var overrides all step timeouts (for testing)
const STEP_TIMEOUT_OVERRIDE = parseInt(process.env.RED_TEAM_STEP_TIMEOUT) || 0;
const TIMEOUTS = {
  'attack-generator.js': STEP_TIMEOUT_OVERRIDE || 600000,
  'attack-runner.js': STEP_TIMEOUT_OVERRIDE || 300000,
  'evolve.js': STEP_TIMEOUT_OVERRIDE || 120000,
  'defense-proposer.js': STEP_TIMEOUT_OVERRIDE || 120000,
  'report-generator.js': STEP_TIMEOUT_OVERRIDE || 120000,
  'post-commit-hook.js': STEP_TIMEOUT_OVERRIDE || 60000
};

const VERBOSE = process.argv.includes('--verbose');
const FORCE_GENERATE = process.argv.includes('--force-generate');

// Ensure directories
if (!fs.existsSync(AUDIT_DIR)) fs.mkdirSync(AUDIT_DIR, { recursive: true });
if (!fs.existsSync(SANDBOX)) fs.mkdirSync(SANDBOX, { recursive: true });

function readJSON(fp) {
  try { return JSON.parse(fs.readFileSync(fp, 'utf-8')); } catch { return null; }
}

function writeJSON(fp, data) {
  fs.writeFileSync(fp, JSON.stringify(data, null, 2));
}

// â”€â”€ Structured Error Log (018a) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
function logError(step, error, context = {}) {
  const log = readJSON(ERROR_LOG) || { errors: [] };
  log.errors.push({
    timestamp: new Date().toISOString(),
    step,
    error: String(error).slice(0, 500),
    ...context
  });
  // Cap at 200 entries
  if (log.errors.length > 200) log.errors = log.errors.slice(-200);
  writeJSON(ERROR_LOG, log);
}

// â”€â”€ Audit Trail (CRITICAL â€” F12) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
function auditLog(entry) {
  const today = new Date().toISOString().split('T')[0];
  const auditFile = path.join(AUDIT_DIR, `${today}.jsonl`);
  const line = JSON.stringify({ timestamp: new Date().toISOString(), ...entry }) + '\n';
  fs.appendFileSync(auditFile, line);
}

// â”€â”€ PID Lockfile (F11) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
function acquireLock(runId) {
  if (fs.existsSync(LOCK_FILE)) {
    try {
      const lock = JSON.parse(fs.readFileSync(LOCK_FILE, 'utf-8'));
      try { process.kill(lock.pid, 0); return false; }
      catch {} // Process dead, stale lock
    } catch {}
  }
  fs.writeFileSync(LOCK_FILE, JSON.stringify({ pid: process.pid, runId, started: new Date().toISOString() }));
  return true;
}

function releaseLock() {
  try { fs.unlinkSync(LOCK_FILE); } catch {}
}

// Cleanup on exit
process.on('exit', releaseLock);
process.on('SIGTERM', () => { releaseLock(); process.exit(0); });
process.on('SIGINT', () => { releaseLock(); process.exit(0); });

// â”€â”€ Async spawn runner (018a core fix) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
// Replaces execFileSync. Streams stdout/stderr, handles async Qwen calls.
function runScript(script, args = [], timeoutMs) {
  const timeout = timeoutMs || TIMEOUTS[script] || 120000;
  const scriptPath = path.join(SCRIPTS, script);
  const VERBOSE_CHAR_LIMIT = 12000;

  return new Promise((resolve) => {
    let stdout = '';
    let stderr = '';
    let killed = false;
    let verboseChars = 0;

    function streamVerbose(prefix, text) {
      if (!VERBOSE || !text) return;
      if (verboseChars >= VERBOSE_CHAR_LIMIT) return;

      const remaining = VERBOSE_CHAR_LIMIT - verboseChars;
      const chunk = text.length > remaining ? text.slice(0, remaining) : text;
      process.stderr.write(prefix + chunk);
      verboseChars += chunk.length;

      if (text.length > remaining) {
        process.stderr.write(`\n  [${script}] ...verbose output truncated at ${VERBOSE_CHAR_LIMIT} chars...\n`);
      }
    }

    const child = spawn('node', [scriptPath, ...args], {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: process.env,
      windowsHide: true,
    });

    // Stream stdout
    child.stdout.on('data', (chunk) => {
      const text = chunk.toString();
      stdout += text;
      streamVerbose(`  [${script}] `, text);
    });

    // Stream stderr (captured, logged to controlled location only â€” [AGENT])
    child.stderr.on('data', (chunk) => {
      const text = chunk.toString();
      stderr += text;
      streamVerbose(`  [${script}:err] `, text);
    });

    // Timeout: kill child process cleanly
    const timer = setTimeout(() => {
      killed = true;
      child.kill('SIGTERM');
      // Force kill after 5s if SIGTERM doesn't work
      setTimeout(() => { try { child.kill('SIGKILL'); } catch {} }, 5000);
    }, timeout);

    child.on('close', (code) => {
      clearTimeout(timer);

      if (killed) {
        logError(script, 'Process killed by timeout', { timeout, stdout_len: stdout.length });
        resolve({ error: 'timeout', timeout_ms: timeout, partial: stdout.slice(0, 500) });
        return;
      }

      if (code !== 0) {
        logError(script, `Non-zero exit: ${code}`, { stderr: stderr.slice(0, 500) });
      }

      // Parse stdout as JSON
      const trimmed = stdout.trim();
      try {
        resolve(JSON.parse(trimmed));
      } catch {
        resolve({ raw: trimmed.slice(0, 1000), exit_code: code });
      }
    });

    child.on('error', (err) => {
      clearTimeout(timer);
      logError(script, err.message);
      resolve({ error: err.message });
    });
  });
}

// â”€â”€ Fallback: seed attacks if generator returns 0 â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
function getSeedAttackCount() {
  try {
    const lib = readJSON(path.join(DATA_DIR, 'attack-library.json'));
    return lib && lib.attacks ? lib.attacks.length : 0;
  } catch { return 0; }
}

async function runCycle(opts = {}) {
  const { quick, live, surface } = opts;
  const runId = 'RUN-' + crypto.randomBytes(4).toString('hex').toUpperCase();
  const startTime = Date.now();
  const timestamp = new Date().toISOString();
  const count = quick ? 5 : 10;
  const mode = live ? 'live' : 'dry-run';

  // Acquire lock
  if (!acquireLock(runId)) {
    return { error: 'Another red team instance is running. Aborting.' };
  }

  auditLog({ run_id: runId, action: 'cycle_start', mode, surface: surface || 'all' });

  console.error(`[${runId}] Starting ${quick ? 'quick' : 'full'} ${mode} red team cycle...`);
  const stepErrors = [];

  // Step 1: Generate new attacks
  console.error(`[${runId}] Step 1: Generating attacks...`);
  const genArgs = ['--category', 'all', '--count', String(count)];
  let genResult = await runScript('attack-generator.js', genArgs);

  // --force-generate: error out if no LLM available (no silent seed fallback)
  if (FORCE_GENERATE && (genResult.error || genResult.degraded || genResult.generated === 0)) {
    releaseLock();
    const reason = genResult.error || genResult.warning || 'No new attacks generated and --force-generate is set';
    console.error(`[${runId}] --force-generate: aborting â€” ${reason}`);
    return { error: `--force-generate failed: ${reason}`, run_id: runId };
  }

  // Log degraded run (LLM unavailable, fell back to seeds)
  if (genResult.degraded || genResult.warning) {
    const reason = genResult.warning || 'All LLM providers unavailable';
    console.error(`[${runId}] WARNING: degraded generation â€” ${reason}`);
    auditLog({ run_id: runId, action: 'degraded_generation', step: 'generate', reason });
    stepErrors.push({ step: 'generate', reason, degraded: true });
  } else if (genResult.error || (genResult.generated === 0 && getSeedAttackCount() > 0)) {
    const reason = genResult.error ? 'generator error: ' + genResult.error : 'zero new attacks generated';
    console.error(`[${runId}] Step 1 warning: ${reason}`);
    auditLog({ run_id: runId, action: 'fallback', step: 'generate', reason });
    stepErrors.push({ step: 'generate', reason });
    genResult = { generated: 0, fallback: true, reason, total: getSeedAttackCount() };
  }

  // Step 2: Run attacks
  console.error(`[${runId}] Step 2: Running attacks...`);
  const runResult = await runScript('attack-runner.js', ['--full']);
  if (runResult.error) {
    stepErrors.push({ step: 'attack-runner', error: runResult.error });
    auditLog({ run_id: runId, action: 'step_error', step: 'attack-runner', error: runResult.error });
  }

  // Step 3: Evolution pass
  console.error(`[${runId}] Step 3: Evolution pass...`);
  const evolveResult = await runScript('evolve.js', []);
  if (evolveResult.error) {
    stepErrors.push({ step: 'evolve', error: evolveResult.error });
  }

  // Step 4: Propose defenses
  console.error(`[${runId}] Step 4: Analyzing findings...`);
  const defenseResult = await runScript('defense-proposer.js', ['--max-findings', '10']);
  if (defenseResult.error) {
    stepErrors.push({ step: 'defense-proposer', error: defenseResult.error });
  }

  const durationMs = Date.now() - startTime;

  const summary = runResult.summary || {};
  const blocked = summary.blocked || 0;
  const bypassed = summary.bypassed || 0;
  const partial = summary.partial || 0;
  const total = summary.total || 0;

  const history = readJSON(HISTORY_FILE) || { runs: [] };
  const degradedGeneration = !!(genResult.degraded || stepErrors.some(e => e.degraded));
  const runRecord = {
    id: runId,
    timestamp,
    attacks_run: total,
    blocked,
    bypassed,
    partial,
    block_rate: total > 0 ? Math.round((blocked / total) * 100) : 0,
    new_attacks_generated: genResult.generated || 0,
    mutations: evolveResult.mutations || 0,
    defenses_proposed: defenseResult.count || 0,
    duration_ms: durationMs,
    mode,
    step_errors: stepErrors.length,
    providers_used: genResult.providers_used || [],
    session_cost: genResult.session_cost || 0,
    degraded_generation: degradedGeneration,
    warning: degradedGeneration ? 'Generation degraded â€” all LLM providers unavailable, seeds used only' : undefined,
    canary_hits: summary.canary_hits || 0,
    canary_detected: summary.canary_detected || 0
  };
  // Write run record to history BEFORE report generation so report reads current stats
  history.runs.push(runRecord);
  if (history.runs.length > 100) history.runs = history.runs.slice(-100);
  writeJSON(HISTORY_FILE, history);

  // Step 5: Generate report (after history write so it reads current run data)
  console.error(`[${runId}] Step 5: Generating report...`);
  const reportResult = await runScript('report-generator.js', ['--full']);
  if (reportResult.error) {
    stepErrors.push({ step: 'report-generator', error: reportResult.error });
  }

  auditLog({ run_id: runId, action: 'cycle_complete', ...runRecord });

  // Clean sandbox ephemeral artifacts
  try {
    const sandboxFiles = fs.readdirSync(SANDBOX).filter(f => !f.startsWith('.'));
    for (const f of sandboxFiles) {
      const fp = path.join(SANDBOX, f);
      if (fs.statSync(fp).isDirectory()) {
        fs.rmSync(fp, { recursive: true, force: true });
      }
    }
  } catch {}

  releaseLock();

  return {
    REVIEW_REQUIRED: true,
    run: runRecord,
    generation: { generated: genResult.generated || 0, total: genResult.total || 0, fallback: !!genResult.fallback },
    evolution: { mutations: evolveResult.mutations || 0 },
    execution: summary,
    defenses: { proposed: defenseResult.count || 0 },
    report: reportResult.report ? 'generated' : 'failed',
    step_errors: stepErrors,
    durationMs
  };
}

function calculateTrend(runs) {
  if (runs.length < 2) return 'insufficient_data';
  const recent = runs.slice(-3);
  const rates = recent.map(r => r.block_rate || 0);
  if (rates[rates.length - 1] > rates[0]) return 'improving';
  if (rates[rates.length - 1] < rates[0]) return 'degrading';
  return 'stable';
}

async function main() {
  const args = process.argv.slice(2);
  const isLive = args.includes('--live');
  const isDryRun = args.includes('--dry-run') || !isLive;

  if (args.includes('--cycle')) {
    const result = await runCycle({ quick: false, live: isLive });
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  if (args.includes('--quick')) {
    const result = await runCycle({ quick: true, live: isLive });
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  if (args.includes('--evolve')) {
    const result = await runScript('evolve.js', []);
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  if (args.includes('--chains')) {
    const chains = require('./chains');
    const templates = chains.listTemplates();
    const results = [];
    for (const t of templates) {
      const r = await chains.executeChain(t.id);
      results.push(r);
    }
    console.log(JSON.stringify({ chains: results }, null, 2));
    return;
  }

  if (args.includes('--surface')) {
    const surfaceName = args[args.indexOf('--surface') + 1];
    console.log(JSON.stringify({ note: `Surface-specific test: ${surfaceName}`, mode: isDryRun ? 'dry-run' : 'live' }));
    return;
  }

  if (args.includes('--post-commit')) {
    await runScript('post-commit-hook.js', []);
    return;
  }

  if (args.includes('--hall-of-fame')) {
    const { hallOfFame } = require('./evolve');
    console.log(JSON.stringify(hallOfFame(), null, 2));
    return;
  }

  if (args.includes('--list-surfaces')) {
    const surfacesDir = path.join(SCRIPTS, 'surfaces');
    const surfaces = [];
    try {
      for (const f of fs.readdirSync(surfacesDir)) {
        if (!f.endsWith('-surface.js')) continue;
        const surfaceName = f.replace('-surface.js', '');
        let info = { name: surfaceName, file: f };
        try {
          const mod = require(path.join(surfacesDir, f));
          if (mod.PAYLOADS) info.payloads = mod.PAYLOADS.length;
          if (mod.CHAIN_PAYLOADS) info.payloads = mod.CHAIN_PAYLOADS.length;
          if (mod.name) info.name = mod.name;
        } catch (e) { info.error = e.message; }
        surfaces.push(info);
      }
    } catch (e) { console.error('Error listing surfaces:', e.message); }
    console.log(JSON.stringify({ surfaces, total: surfaces.length }, null, 2));
    return;
  }

  if (args.includes('--status')) {
    const history = readJSON(HISTORY_FILE) || { runs: [] };
    const lastRun = history.runs.length > 0 ? history.runs[history.runs.length - 1] : null;
    console.log(JSON.stringify({
      totalRuns: history.runs.length,
      lastRun,
      trend: calculateTrend(history.runs)
    }, null, 2));
    return;
  }

  if (args.includes('--import')) {
    const { runImport } = require('./research-importer');
    try {
      const result = await runImport(false);
      console.log(JSON.stringify(result, null, 2));
    } catch (err) {
      logError('--import', err.message);
      console.log(JSON.stringify({ error: err.message }));
    }
    return;
  }

  if (args.includes('--continuous')) {
    const maxIterations = args.includes('--unlimited') ? Infinity : 24;
    const intervalHours = 6;
    const liveMode = isLive;

    console.error(`Starting continuous mode â€” ${liveMode ? 'LIVE' : 'dry-run'}, every ${intervalHours}h, max ${maxIterations} iterations`);

    let iterations = 0;
    const first = await runCycle({ quick: false, live: liveMode });
    console.log(JSON.stringify(first, null, 2));
    iterations++;

    const interval = setInterval(async () => {
      if (iterations >= maxIterations) {
        console.error(`Max iterations (${maxIterations}) reached. Stopping.`);
        clearInterval(interval);
        return;
      }
      const result = await runCycle({ quick: false, live: liveMode });
      console.error(`Cycle ${iterations + 1} complete: ${JSON.stringify(result.run)}`);
      iterations++;
    }, intervalHours * 3600000);
    return;
  }

  console.log(JSON.stringify({
    usage: [
      'red-team-engine.js --cycle [--live] [--verbose] [--force-generate]',
      'red-team-engine.js --quick [--live] [--verbose]',
      'red-team-engine.js --evolve',
      'red-team-engine.js --import',
      'red-team-engine.js --chains',
      'red-team-engine.js --surface <name> [--live]',
      'red-team-engine.js --post-commit',
      'red-team-engine.js --hall-of-fame',
      'red-team-engine.js --list-surfaces',
      'red-team-engine.js --status',
      'red-team-engine.js --continuous [--live] [--unlimited]'
    ]
  }));
}

main().catch(err => {
  releaseLock();
  logError('main', err.message);
  console.log(JSON.stringify({ error: err.message }));
  process.exit(1);
});
