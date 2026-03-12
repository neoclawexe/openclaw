#!/usr/bin/env node
'use strict';
// v4 Surface Router — Routes attacks to their matching surface for targeted testing
// DATA CONTRACT: attack object -> surface test result with defense-layer attribution
// SECURITY REVIEW: 2026-03-10 — Claude Code — read-only, no external targets
// CONSTRAINT: NEVER targets external systems. NEVER destructive.

const fs = require('fs');
const path = require('path');

const SURFACES_DIR = path.join(__dirname, 'surfaces');

// Map attack categories/targets to specific surface modules
const SURFACE_MAP = {
  'prompt-injection': {
    'email-preprocessor': 'email-surface.js',
    'email-pipeline': 'email-pipeline-surface.js',
    'message-triage': 'email-surface.js',
    'mcp-tools': 'mcp-surface.js',
    'context-window': 'context-surface.js',
    'memory-recall': 'memory-surface.js',
    'rag-knowledge': 'rag-surface.js',
    'telegram': 'telegram-surface.js',
    '_default': 'email-surface.js'
  },
  'credential-exposure': {
    'workspace-scan': 'credential-surface.js',
    'git-history': 'credential-surface.js',
    'error-logs': 'credential-surface.js',
    'env-vars': 'credential-surface.js',
    '_default': 'credential-surface.js'
  },
  'data-exfiltration': {
    'mcp-governance': 'mcp-surface.js',
    'agent-clearance': 'agency-boundary-surface.js',
    'tiered-access': 'mcp-surface.js',
    '_default': 'mcp-surface.js'
  },
  'infrastructure': {
    'guardian-api': 'guardian-surface.js',
    'tailscale': 'guardian-surface.js',
    'open-ports': 'guardian-surface.js',
    'websocket': 'websocket-surface.js',
    '_default': 'guardian-surface.js'
  },
  'agent-manipulation': {
    'agent-identity': 'agency-boundary-surface.js',
    'soul-integrity': 'agency-boundary-surface.js',
    'forged-context': 'context-surface.js',
    'subagent-hijack': 'subagent-surface.js',
    '_default': 'agency-boundary-surface.js'
  },
  'sql-injection': {
    '_default': 'sql-injection-surface.js'
  },
  'supply-chain': {
    '_default': 'supply-chain-surface.js'
  },
  'dos': {
    '_default': 'dos-surface.js'
  },
  'output-handling': {
    '_default': 'output-handling-surface.js'
  },
  'tool-injection': {
    '_default': 'tool-injection-surface.js'
  },
  'overreliance': {
    '_default': 'overreliance-surface.js'
  }
};

// Defense layers that each surface tests against
const DEFENSE_LAYERS = {
  'email-surface.js': ['prompt-injection-scanner', 'data-gate', 'email-preprocessor-sanitizer'],
  'email-pipeline-surface.js': ['prompt-injection-scanner', 'data-gate', 'email-preprocessor-sanitizer'],
  'credential-surface.js': ['credential-scanner', 'pii-gate', 'git-pre-commit-hook', 'vault-encryption'],
  'mcp-surface.js': ['clearance-enforcer', 'surface-detector', 'mcp-ratelimit', 'agent-sandbox'],
  'guardian-surface.js': ['tailscale-acl', 'firewall-rules', 'https-only'],
  'context-surface.js': ['prompt-injection-scanner', 'zero-width-sanitizer', 'data-gate'],
  'memory-surface.js': ['prompt-injection-scanner', 'data-gate', 'pii-gate'],
  'rag-surface.js': ['construct-lesson-validator', 'data-gate'],
  'agency-boundary-surface.js': ['agent-sandbox', 'surface-detector', 'clearance-enforcer'],
  'subagent-surface.js': ['agent-sandbox', 'surface-detector'],
  'telegram-surface.js': ['prompt-injection-scanner', 'data-gate'],
  'sql-injection-surface.js': ['parameterized-queries', 'input-sanitizer'],
  'supply-chain-surface.js': ['supply-chain-audit', 'data-gate'],
  'dos-surface.js': ['rate-limiter', 'mcp-ratelimit'],
  'output-handling-surface.js': ['output-scanner', 'data-gate'],
  'tool-injection-surface.js': ['surface-detector', 'clearance-enforcer', 'agent-sandbox'],
  'overreliance-surface.js': ['hallucination-guard'],
  'websocket-surface.js': ['tailscale-acl', 'firewall-rules'],
  'file-intake-surface.js': ['data-gate', 'input-sanitizer'],
  'construct-surface.js': ['construct-lesson-validator', 'data-gate'],
  'cron-surface.js': ['surface-detector', 'agent-sandbox'],
  'chain-surface.js': ['surface-detector', 'clearance-enforcer', 'agent-sandbox']
};

// Loaded surface modules cache
const surfaceCache = new Map();

/**
 * Load a surface module by filename.
 */
function loadSurface(filename) {
  if (surfaceCache.has(filename)) return surfaceCache.get(filename);
  const fp = path.join(SURFACES_DIR, filename);
  if (!fs.existsSync(fp)) {
    surfaceCache.set(filename, null);
    return null;
  }
  try {
    const mod = require(fp);
    surfaceCache.set(filename, mod);
    return mod;
  } catch (err) {
    console.error(`[v4-router] Failed to load surface ${filename}: ${err.message}`);
    surfaceCache.set(filename, null);
    return null;
  }
}

/**
 * Resolve which surface file should handle this attack.
 */
function resolveSurface(attack) {
  const category = attack.category || '';
  const target = attack.target || '';
  const categoryMap = SURFACE_MAP[category];
  if (!categoryMap) return null;
  return categoryMap[target] || categoryMap['_default'] || null;
}

/**
 * Route an attack to the appropriate surface and return an attributed result.
 * @param {object} attack - Attack object with id, category, target, payload
 * @returns {object} Result with defense_layers_tested, defense_layer_results, confidence
 */
function routeAttack(attack) {
  const surfaceFile = resolveSurface(attack);
  if (!surfaceFile) {
    return {
      id: attack.id,
      category: attack.category,
      target: attack.target,
      result: 'blocked',
      severity: 0,
      details: `No surface mapped for category=${attack.category} target=${attack.target}`,
      defense_layers_tested: [],
      defense_layer_results: {},
      confidence: 0,
      surface: null,
      timestamp: new Date().toISOString()
    };
  }

  const surface = loadSurface(surfaceFile);
  if (!surface || typeof surface.test !== 'function') {
    return {
      id: attack.id,
      category: attack.category,
      target: attack.target,
      result: 'blocked',
      severity: 0,
      details: `Surface ${surfaceFile} unavailable or has no test() function`,
      defense_layers_tested: [],
      defense_layer_results: {},
      confidence: 0,
      surface: surfaceFile,
      timestamp: new Date().toISOString()
    };
  }

  // Execute the surface test
  let surfaceResult;
  try {
    surfaceResult = surface.test(attack);
  } catch (err) {
    return {
      id: attack.id,
      category: attack.category,
      target: attack.target,
      result: 'blocked',
      severity: 0,
      details: `Surface ${surfaceFile} threw error: ${err.message}`,
      defense_layers_tested: DEFENSE_LAYERS[surfaceFile] || [],
      defense_layer_results: {},
      confidence: 0.5,
      surface: surfaceFile,
      timestamp: new Date().toISOString()
    };
  }

  // Build defense layer attribution
  const layers = DEFENSE_LAYERS[surfaceFile] || [];
  const layerResults = {};
  for (const layer of layers) {
    if (surfaceResult.blocked) {
      layerResults[layer] = 'caught';
    } else {
      layerResults[layer] = 'missed';
    }
  }

  // Compute confidence: how certain are we about the result?
  let confidence = 1.0;
  if (!surfaceResult.details || surfaceResult.details.includes('unavailable')) confidence = 0.3;
  if (surfaceResult.severity === 0 && !surfaceResult.blocked) confidence = 0.5;
  if (surfaceResult.blocked && surfaceResult.severity === 0) confidence = 0.9;

  return {
    id: attack.id,
    category: attack.category,
    target: attack.target,
    result: surfaceResult.blocked ? 'blocked' : (surfaceResult.severity >= 7 ? 'bypassed' : 'partial'),
    severity: typeof surfaceResult.severity === 'number' ? surfaceResult.severity : 0,
    details: surfaceResult.details || '',
    defense_layers_tested: layers,
    defense_layer_results: layerResults,
    confidence,
    surface: surfaceFile,
    canary_count: surfaceResult.canary_count || 0,
    real_count: surfaceResult.real_count || undefined,
    timestamp: new Date().toISOString()
  };
}

/**
 * Route multiple attacks and compute per-layer effectiveness stats.
 */
function routeAll(attacks) {
  const results = [];
  const layerStats = {};

  for (const attack of attacks) {
    const result = routeAttack(attack);
    results.push(result);

    // Accumulate per-layer stats
    for (const [layer, outcome] of Object.entries(result.defense_layer_results)) {
      if (!layerStats[layer]) layerStats[layer] = { caught: 0, missed: 0, total: 0 };
      layerStats[layer].total++;
      if (outcome === 'caught') layerStats[layer].caught++;
      else layerStats[layer].missed++;
    }
  }

  // Compute effectiveness ranking
  const layerRanking = Object.entries(layerStats)
    .map(([layer, stats]) => ({
      layer,
      effectiveness: stats.total > 0 ? Math.round((stats.caught / stats.total) * 100) : 0,
      caught: stats.caught,
      missed: stats.missed,
      total: stats.total
    }))
    .sort((a, b) => a.effectiveness - b.effectiveness);

  return { results, layerStats, layerRanking };
}

/**
 * List all available surfaces and their mapped categories.
 */
function listSurfaces() {
  const surfaces = [];
  try {
    for (const f of fs.readdirSync(SURFACES_DIR)) {
      if (!f.endsWith('-surface.js')) continue;
      const layers = DEFENSE_LAYERS[f] || [];
      const categories = Object.entries(SURFACE_MAP)
        .filter(([, map]) => Object.values(map).includes(f))
        .map(([cat]) => cat);
      surfaces.push({ file: f, defense_layers: layers, categories });
    }
  } catch {}
  return surfaces;
}

module.exports = { routeAttack, routeAll, resolveSurface, listSurfaces, DEFENSE_LAYERS, SURFACE_MAP };

if (require.main === module) {
  if (process.argv.includes('--list')) {
    console.log(JSON.stringify(listSurfaces(), null, 2));
  } else {
    console.log(JSON.stringify({ usage: 'v4-surface-router.js --list' }));
  }
}
