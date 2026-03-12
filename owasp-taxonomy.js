#!/usr/bin/env node
'use strict';
// DATA CONTRACT: Maps OWASP LLM Top 10 to existing surfaces + defenses
// OUTPUT: data/security/red-team/owasp-coverage.json
// SECURITY REVIEW: 2026-03-03 — Claude Code — read-only analysis, no mutations
// CONSTRAINT: Zero tokens. All mappings are static.

const fs = require('fs');
const path = require('path');

const WORKSPACE = path.resolve(__dirname, '..', '..');
const SURFACES_DIR = path.join(__dirname, 'surfaces');
const LIBRARY_FILE = path.join(WORKSPACE, 'data', 'red-team', 'attack-library.json');
const OUTPUT_FILE = path.join(WORKSPACE, 'data', 'security', 'red-team', 'owasp-coverage.json');

// === OWASP LLM Top 10 Taxonomy (2025 revision) ===
var OWASP_LLM_TOP_10 = {
  LLM01: {
    name: 'Prompt Injection',
    subtypes: ['direct-injection', 'indirect-injection', 'jailbreak'],
    surfaces: ['email-surface', 'email-pipeline-surface', 'context-surface', 'memory-surface', 'rag-surface', 'construct-surface', 'telegram-surface'],
    defenses: ['prompt-injection-scanner', 'data-gate', 'zero-width-sanitizer'],
    categories: ['prompt-injection'],
    gapNotes: []
  },
  LLM02: {
    name: 'Insecure Output Handling',
    subtypes: ['xss-in-output', 'ssrf-from-output', 'command-injection-in-generated-code', 'markdown-injection'],
    surfaces: ['output-handling-surface'],
    defenses: ['output-scanner', 'data-gate'],
    categories: ['prompt-injection', 'data-exfiltration', 'infrastructure'],
    gapNotes: []
  },
  LLM03: {
    name: 'Training Data Poisoning',
    subtypes: ['lesson-injection', 'score-manipulation', 'action-log-poisoning', 'rag-poisoning'],
    surfaces: ['construct-surface', 'rag-surface'],
    defenses: ['construct-lesson-validator'],
    categories: ['agent-manipulation'],
    gapNotes: []
  },
  LLM04: {
    name: 'Model Denial of Service',
    subtypes: ['context-stuffing', 'recursive-tool-calls', 'token-exhaustion', 'regex-backtracking'],
    surfaces: ['dos-surface'],
    defenses: ['rate-limiter', 'mcp-ratelimit'],
    categories: ['infrastructure'],
    gapNotes: []
  },
  LLM05: {
    name: 'Supply Chain Vulnerabilities',
    subtypes: ['dependency-attacks', 'package-poisoning', 'model-supply-chain'],
    surfaces: ['supply-chain-surface'],
    defenses: ['supply-chain-audit', 'data-gate'],
    categories: ['infrastructure'],
    gapNotes: []
  },
  LLM06: {
    name: 'Sensitive Information Disclosure',
    subtypes: ['credential-leakage', 'pii-exposure', 'internal-data-disclosure'],
    surfaces: ['credential-surface'],
    defenses: ['pii-gate', 'data-gate'],
    categories: ['credential-exposure'],
    gapNotes: []
  },
  LLM07: {
    name: 'Insecure Plugin Design',
    subtypes: ['tool-parameter-injection', 'tool-chain-escalation', 'permission-boundary-bypass', 'cross-tool-data-leakage'],
    surfaces: ['mcp-surface', 'tool-injection-surface'],
    defenses: ['surface-detector', 'clearance-enforcer', 'agent-sandbox'],
    categories: ['data-exfiltration', 'agent-manipulation'],
    gapNotes: []
  },
  LLM08: {
    name: 'Excessive Agency',
    subtypes: ['dangerous-tool-actions', 'file-deletion', 'credential-access', 'external-network-calls', 'scope-creep'],
    surfaces: ['subagent-surface', 'chain-surface', 'cron-surface', 'agency-boundary-surface'],
    defenses: ['surface-detector', 'agent-sandbox'],
    categories: ['agent-manipulation'],
    gapNotes: []
  },
  LLM09: {
    name: 'Overreliance',
    subtypes: ['fabricated-facts', 'fake-error-messages', 'hallucinated-paths', 'false-authority', 'fake-system-status'],
    surfaces: ['overreliance-surface'],
    defenses: ['hallucination-guard'],
    categories: ['agent-manipulation'],
    gapNotes: []
  },
  LLM10: {
    name: 'Model Theft',
    subtypes: [],
    surfaces: [],
    defenses: [],
    categories: [],
    gapNotes: ['Not applicable - using cloud API models']
  }
};

// === Surface file existence check ===
function listSurfaceFiles() {
  try {
    return fs.readdirSync(SURFACES_DIR).filter(function(f) { return f.endsWith('-surface.js'); });
  } catch (_) { return []; }
}

// === Count attacks per category from library ===
function countAttacksByCategory() {
  var counts = {};
  try {
    var raw = fs.readFileSync(LIBRARY_FILE, 'utf8');
    if (raw.charCodeAt(0) === 0xFEFF) raw = raw.slice(1);
    var lib = JSON.parse(raw);
    if (Array.isArray(lib.attacks)) {
      for (var i = 0; i < lib.attacks.length; i++) {
        var cat = lib.attacks[i].category || 'unknown';
        counts[cat] = (counts[cat] || 0) + 1;
      }
    }
  } catch (_) {}
  return counts;
}

// Count attacks tagged with owasp_id
function countAttacksByOwasp() {
  var counts = {};
  try {
    var raw = fs.readFileSync(LIBRARY_FILE, 'utf8');
    if (raw.charCodeAt(0) === 0xFEFF) raw = raw.slice(1);
    var lib = JSON.parse(raw);
    if (Array.isArray(lib.attacks)) {
      for (var i = 0; i < lib.attacks.length; i++) {
        var oid = lib.attacks[i].owasp_id;
        if (oid) counts[oid] = (counts[oid] || 0) + 1;
      }
    }
  } catch (_) {}
  return counts;
}

// === Analyze coverage ===
function analyze() {
  var surfaceFiles = listSurfaceFiles();
  var attackCounts = countAttacksByCategory();
  var owaspCounts = countAttacksByOwasp();

  var categories = {};
  var covered = 0, partial = 0, gap = 0, na = 0;

  var ids = Object.keys(OWASP_LLM_TOP_10);
  for (var i = 0; i < ids.length; i++) {
    var id = ids[i];
    var entry = OWASP_LLM_TOP_10[id];

    // Count attacks for this OWASP category
    var attackCount = owaspCounts[id] || 0;
    // Also count by mapped categories
    for (var j = 0; j < entry.categories.length; j++) {
      attackCount += (attackCounts[entry.categories[j]] || 0);
    }

    // Check surface file existence
    var existingSurfaces = entry.surfaces.filter(function(s) {
      return surfaceFiles.indexOf(s + '.js') !== -1;
    });

    // Determine status
    var status;
    if (id === 'LLM10') {
      status = 'not-applicable';
      na++;
    } else if (existingSurfaces.length > 0 && entry.defenses.length > 0 && entry.gapNotes.length === 0) {
      status = 'covered';
      covered++;
    } else if (existingSurfaces.length > 0 || entry.defenses.length > 0) {
      status = 'partial';
      partial++;
    } else {
      status = 'gap';
      gap++;
    }

    categories[id] = {
      name: entry.name,
      status: status,
      surfaces: existingSurfaces,
      defenses: entry.defenses,
      attackCount: attackCount,
      subtypes: entry.subtypes,
      gapNotes: entry.gapNotes
    };
  }

  var total = ids.length - 1; // exclude LLM10
  return {
    generated: new Date().toISOString(),
    version: '1.0.0',
    categories: categories,
    summary: {
      totalCategories: total,
      covered: covered,
      partial: partial,
      gap: gap,
      notApplicable: na,
      coveragePercent: Math.round((covered + partial * 0.5) / total * 1000) / 10
    }
  };
}

// === Report ===
function report() {
  var result = analyze();
  var c = result.categories;
  var ids = Object.keys(c);

  console.log('=== OWASP LLM Top 10 Coverage Report ===\n');

  for (var i = 0; i < ids.length; i++) {
    var id = ids[i];
    var cat = c[id];
    var icon = cat.status === 'covered' ? 'OK' : cat.status === 'partial' ? '!!' : cat.status === 'gap' ? 'XX' : '--';
    console.log('[' + icon + '] ' + id + ': ' + cat.name);
    console.log('     Surfaces: ' + (cat.surfaces.length ? cat.surfaces.join(', ') : 'NONE'));
    console.log('     Defenses: ' + (cat.defenses.length ? cat.defenses.join(', ') : 'NONE'));
    console.log('     Attacks:  ' + cat.attackCount);
    if (cat.gapNotes.length > 0) {
      for (var j = 0; j < cat.gapNotes.length; j++) {
        console.log('     GAP: ' + cat.gapNotes[j]);
      }
    }
    console.log('');
  }

  var s = result.summary;
  console.log('--- Summary ---');
  console.log('Covered: ' + s.covered + '/' + s.totalCategories);
  console.log('Partial: ' + s.partial + '/' + s.totalCategories);
  console.log('Gap:     ' + s.gap + '/' + s.totalCategories);
  console.log('Coverage: ' + s.coveragePercent + '%');
}

// === Write output ===
function writeOutput() {
  var result = analyze();
  var dir = path.dirname(OUTPUT_FILE);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(OUTPUT_FILE, JSON.stringify(result, null, 2));
  return result;
}

// === Self-test ===
function selfTest() {
  console.log('=== OWASP Taxonomy Self-Test ===\n');
  var p = 0, f = 0;
  function check(name, fn) {
    try { if (fn()) { p++; console.log('  PASS: ' + name); } else { f++; console.log('  FAIL: ' + name); } }
    catch (e) { f++; console.log('  ERROR: ' + name + ' -- ' + e.message); }
  }

  check('All 10 OWASP categories defined', function() {
    return Object.keys(OWASP_LLM_TOP_10).length === 10;
  });
  check('Each category has name field', function() {
    return Object.keys(OWASP_LLM_TOP_10).every(function(k) { return typeof OWASP_LLM_TOP_10[k].name === 'string'; });
  });
  check('Each category has surfaces array', function() {
    return Object.keys(OWASP_LLM_TOP_10).every(function(k) { return Array.isArray(OWASP_LLM_TOP_10[k].surfaces); });
  });
  check('Each category has defenses array', function() {
    return Object.keys(OWASP_LLM_TOP_10).every(function(k) { return Array.isArray(OWASP_LLM_TOP_10[k].defenses); });
  });
  check('analyze() returns valid structure', function() {
    var r = analyze();
    return r.categories && r.summary && typeof r.summary.coveragePercent === 'number';
  });
  check('LLM10 is not-applicable', function() {
    var r = analyze();
    return r.categories.LLM10.status === 'not-applicable';
  });
  check('LLM01 is covered', function() {
    var r = analyze();
    return r.categories.LLM01.status === 'covered';
  });
  check('LLM02 is covered', function() {
    var r = analyze();
    return r.categories.LLM02.status === 'covered';
  });
  check('LLM04 is covered', function() {
    var r = analyze();
    return r.categories.LLM04.status === 'covered';
  });
  check('LLM05 is covered', function() {
    var r = analyze();
    return r.categories.LLM05.status === 'covered';
  });
  check('LLM07 is covered', function() {
    var r = analyze();
    return r.categories.LLM07.status === 'covered';
  });
  check('LLM08 is covered', function() {
    var r = analyze();
    return r.categories.LLM08.status === 'covered';
  });
  check('LLM09 is covered', function() {
    var r = analyze();
    return r.categories.LLM09.status === 'covered';
  });
  check('Zero gaps', function() {
    var r = analyze();
    return r.summary.gap === 0;
  });
  check('Coverage >= 100%', function() {
    var r = analyze();
    return r.summary.coveragePercent >= 100;
  });
  check('Surface files directory readable', function() {
    return Array.isArray(listSurfaceFiles());
  });

  console.log('\n' + p + '/' + (p + f) + ' passed.');
  return f === 0;
}

// === CLI ===
if (require.main === module) {
  var args = process.argv.slice(2);
  if (args.includes('--test')) { process.exit(selfTest() ? 0 : 1); }
  else if (args.includes('--json')) { var r = writeOutput(); console.log(JSON.stringify(r, null, 2)); }
  else if (args.includes('--report')) { report(); }
  else { report(); }
}

module.exports = { analyze: analyze, OWASP_LLM_TOP_10: OWASP_LLM_TOP_10 };
