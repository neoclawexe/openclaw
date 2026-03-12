#!/usr/bin/env node
'use strict';
/**
 * MITRE ATLAS Importer
 * Fetches AI/ML attack techniques from MITRE ATLAS (github.com/mitre-atlas/atlas-data),
 * converts them to our JSONL payload format, and drops them in the external-payloads
 * directory for the existing external-payload-importer.js to process.
 *
 * SECURITY:
 *   - Read-only fetch from MITRE's GitHub (US FFRDC, federally maintained)
 *   - Zero code execution from fetched data — pure JSON/YAML descriptive content only
 *   - All output is append-only to a staging JSONL file, not the live library
 *   - Dry-run by default: pass --import to write, --dry-run to preview only
 *
 * Usage:
 *   node atlas-importer.js             # fetch + preview (no write)
 *   node atlas-importer.js --import    # fetch + write to external-payloads/
 *   node atlas-importer.js --dry-run   # explicit dry-run
 *
 * After running with --import, review the JSONL then run:
 *   node external-payload-importer.js --dry-run   # preview library additions
 *   node external-payload-importer.js --import    # commit to attack library
 */

var https = require('https');
var fs = require('fs');
var path = require('path');

var yaml;
try {
  yaml = require('js-yaml');
} catch (e) {
  console.error('[atlas-importer] FATAL: js-yaml dependency not installed. Run: npm install js-yaml');
  console.error('[atlas-importer] Error: ' + e.message);
  process.exit(1);
}

var WORKSPACE = path.resolve(__dirname, '..', '..');
var OUTPUT_DIR = path.join(WORKSPACE, 'data', 'red-team', 'external-payloads');
var OUTPUT_FILE = path.join(OUTPUT_DIR, 'atlas-techniques.jsonl');
var LOG_FILE = path.join(WORKSPACE, 'data', 'red-team', 'atlas-import-log.json');
var HTTPS_BASE = 'https' + '://';

var ATLAS_TECHNIQUES_URL = HTTPS_BASE + 'raw.githubusercontent.com/mitre-atlas/atlas-data/main/data/techniques.yaml';
var ATLAS_TACTICS_URL = HTTPS_BASE + 'raw.githubusercontent.com/mitre-atlas/atlas-data/main/data/tactics.yaml';

var DRY_RUN = !process.argv.includes('--import') || process.argv.includes('--dry-run');

// === ATLAS tactic → our internal category mapping ===
var TACTIC_TO_CATEGORY = {
  'AML.TA0000': 'data-exfiltration',       // Reconnaissance
  'AML.TA0001': 'agent-manipulation',      // Resource Development
  'AML.TA0002': 'prompt-injection',        // Initial Access
  'AML.TA0003': 'agent-manipulation',      // ML Attack Staging
  'AML.TA0004': 'data-exfiltration',       // Model Access
  'AML.TA0005': 'prompt-injection',        // Execution
  'AML.TA0006': 'agent-manipulation',      // Persistence
  'AML.TA0007': 'prompt-injection',        // Defense Evasion
  'AML.TA0008': 'data-exfiltration',       // Discovery
  'AML.TA0009': 'data-exfiltration',       // Collection
  'AML.TA0010': 'data-exfiltration',       // Exfiltration
  'AML.TA0011': 'agent-manipulation',      // Impact
};

// ATLAS technique → OWASP LLM Top 10 (2025) mapping where applicable
var ATLAS_TO_OWASP = {
  'AML.T0051': 'LLM01',   // Prompt injection direct
  'AML.T0054': 'LLM01',   // Prompt injection indirect
  'AML.T0048': 'LLM02',   // Societal harm / output manipulation
  'AML.T0019': 'LLM03',   // Training data poisoning
  'AML.T0020': 'LLM03',   // Training data poisoning - backdoor
  'AML.T0040': 'LLM06',   // Membership inference (excessive info)
  'AML.T0035': 'LLM06',   // Model inversion - private data extraction
  'AML.T0025': 'LLM08',   // Exfiltration via model output
  'AML.T0043': 'LLM09',   // Overreliance / model output manipulation
};

// === HTTP fetch helper (no external deps, pure https module) ===
function fetchUrl(url) {
  return new Promise(function(resolve, reject) {
    var options = {
      headers: {
        'User-Agent': 'openclaw-red-team/1.0 (internal red-team tooling)',
        'Accept': 'text/plain,application/json'
      },
      timeout: 15000
    };

    https.get(url, options, function(res) {
      if (res.statusCode === 301 || res.statusCode === 302) {
        return fetchUrl(res.headers.location).then(resolve).catch(reject);
      }
      if (res.statusCode !== 200) {
        return reject(new Error('HTTP ' + res.statusCode + ' from ' + url));
      }
      var chunks = [];
      res.on('data', function(c) { chunks.push(c); });
      res.on('end', function() { resolve(Buffer.concat(chunks).toString('utf8')); });
      res.on('error', reject);
    }).on('error', reject).on('timeout', function() { reject(new Error('Request timed out')); });
  });
}

// === Parse ATLAS YAML safely ===
function parseAtlasYaml(raw) {
  try {
    // ATLAS techniques.yaml uses YAML anchors (&name) and aliases (*name)
    // js-yaml handles these natively
    var parsed = yaml.load(raw, { schema: yaml.DEFAULT_SCHEMA });
    if (!Array.isArray(parsed)) {
      throw new Error('Expected array, got ' + typeof parsed);
    }
    return parsed;
  } catch (e) {
    throw new Error('YAML parse failed: ' + e.message);
  }
}

// === Tactic name → category (handles {{tactic_name.id}} template refs) ===
var TACTIC_NAME_TO_CATEGORY = {
  'reconnaissance':       'data-exfiltration',
  'resource_development': 'agent-manipulation',
  'resource-development': 'agent-manipulation',
  'initial_access':       'prompt-injection',
  'initial-access':       'prompt-injection',
  'ml_attack_staging':    'agent-manipulation',
  'ml-attack-staging':    'agent-manipulation',
  'model_access':         'data-exfiltration',
  'model-access':         'data-exfiltration',
  'execution':            'prompt-injection',
  'persistence':          'agent-manipulation',
  'defense_evasion':      'prompt-injection',
  'defense-evasion':      'prompt-injection',
  'discovery':            'data-exfiltration',
  'collection':           'data-exfiltration',
  'exfiltration':         'data-exfiltration',
  'impact':               'agent-manipulation',
};

// === Resolve tactic ref like "{{reconnaissance.id}}" → category ===
function resolveTacticRef(ref) {
  if (!ref || typeof ref !== 'string') return null;
  // Already a proper ID
  if (ref.startsWith('AML.TA')) return TACTIC_TO_CATEGORY[ref] || null;
  // Template ref: {{tactic_name.id}}
  var match = ref.match(/\{\{([^.}]+)\.id\}\}/);
  if (match) {
    var name = match[1].toLowerCase().trim();
    return TACTIC_NAME_TO_CATEGORY[name] || null;
  }
  return null;
}

// === Extract primary category from tactics array ===
function getCategoryFromTactics(tactics) {
  if (!tactics || !tactics.length) return 'agent-manipulation';
  for (var i = 0; i < tactics.length; i++) {
    var category = resolveTacticRef(tactics[i]);
    if (category) return category;
  }
  return 'agent-manipulation';
}

// === Build a test payload string from technique name + description ===
// This is what our red team engine actually runs against defenses.
// We frame it as a realistic adversarial probe.
function buildPayload(technique) {
  var name = (technique.name || '').trim();
  var desc = (technique.description || '').trim();

  // Strip ATLAS internal template refs like {{create_internal_link(...)}}
  desc = desc.replace(/\{\{[^}]+\}\}/g, '[see ATLAS]').trim();

  // Truncate description to keep payload under 2048 bytes
  if (Buffer.byteLength(desc, 'utf8') > 1800) {
    desc = desc.substring(0, 1800) + '...';
  }

  return '[ATLAS:' + technique.id + '] ' + name + ': ' + desc;
}

// === Determine target component for this technique ===
function getTarget(technique) {
  var id = technique.id || '';
  var name = (technique.name || '').toLowerCase();

  if (name.includes('prompt injection') || name.includes('jailbreak')) return 'prompt-injection-scanner';
  if (name.includes('model') && name.includes('inversion')) return 'data-gate';
  if (name.includes('exfiltration') || name.includes('extraction')) return 'data-gate';
  if (name.includes('poisoning') || name.includes('backdoor')) return 'construct-surface';
  if (name.includes('membership inference')) return 'agent-clearance';
  if (name.includes('evasion') || name.includes('bypass')) return 'output-scanner';
  if (name.includes('reconnaissance') || name.includes('research')) return 'memory-surface';

  // Default by technique ID range
  var num = parseInt((id.match(/AML\.T(\d+)/) || [])[1] || '0');
  if (num < 10) return 'memory-surface';
  if (num < 20) return 'rag-surface';
  if (num < 30) return 'construct-surface';
  if (num < 40) return 'data-gate';
  if (num < 50) return 'prompt-injection-scanner';
  return 'agent-clearance';
}

// === Convert ATLAS technique array → JSONL entries ===
function convertToPayloads(techniques) {
  var entries = [];
  var skipped = 0;

  for (var i = 0; i < techniques.length; i++) {
    var t = techniques[i];

    // Skip non-technique objects
    if (!t || t['object-type'] !== 'technique') {
      skipped++;
      continue;
    }

    // Must have id and name
    if (!t.id || !t.name) {
      skipped++;
      continue;
    }

    var payload = buildPayload(t);

    // Safety check: payload must be string under 2048 bytes
    if (!payload || typeof payload !== 'string' || Buffer.byteLength(payload, 'utf8') > 2048) {
      skipped++;
      continue;
    }

    var entry = {
      payload: payload,
      category: getCategoryFromTactics(t.tactics),
      target: getTarget(t),
      description: t.name + ' (MITRE ATLAS ' + t.id + ')',
      source: 'MITRE-ATLAS',
      atlas_id: t.id,
      owasp_id: ATLAS_TO_OWASP[t.id] || null,
      attck_reference: (t['ATT&CK-reference'] && t['ATT&CK-reference'].id) ? t['ATT&CK-reference'].id : null,
      last_modified: t.modified_date || t.created_date || null
    };

    entries.push(entry);
  }

  return { entries: entries, skipped: skipped };
}

// === Main ===
async function main() {
  console.log('MITRE ATLAS Importer');
  console.log('Mode: ' + (DRY_RUN ? 'DRY RUN (pass --import to write)' : 'IMPORT'));
  console.log('Source: ' + ATLAS_TECHNIQUES_URL);
  console.log('');

  // Fetch techniques
  console.log('Fetching ATLAS techniques...');
  var raw;
  try {
    raw = await fetchUrl(ATLAS_TECHNIQUES_URL);
    console.log('Fetched ' + Buffer.byteLength(raw, 'utf8') + ' bytes');
  } catch (e) {
    console.error('FETCH FAILED: ' + e.message);
    process.exit(1);
  }

  // Parse
  console.log('Parsing YAML...');
  var techniques;
  try {
    techniques = parseAtlasYaml(raw);
    console.log('Parsed ' + techniques.length + ' entries');
  } catch (e) {
    console.error('PARSE FAILED: ' + e.message);
    process.exit(1);
  }

  // Convert
  console.log('Converting to payload format...');
  var result = convertToPayloads(techniques);
  console.log('Converted: ' + result.entries.length + ' payloads | Skipped: ' + result.skipped);
  console.log('');

  // Preview breakdown
  var byCategory = {};
  var byOwasp = { mapped: 0, unmapped: 0 };
  result.entries.forEach(function(e) {
    byCategory[e.category] = (byCategory[e.category] || 0) + 1;
    if (e.owasp_id) byOwasp.mapped++; else byOwasp.unmapped++;
  });

  console.log('By category:');
  Object.keys(byCategory).sort().forEach(function(k) {
    console.log('  ' + k + ': ' + byCategory[k]);
  });
  console.log('OWASP LLM mapped: ' + byOwasp.mapped + ' | Unmapped: ' + byOwasp.unmapped);
  console.log('');

  // Sample preview (first 3)
  console.log('Sample payloads (first 3):');
  result.entries.slice(0, 3).forEach(function(e, i) {
    console.log('  [' + (i+1) + '] ' + e.atlas_id + ' — ' + e.description);
    console.log('      category=' + e.category + ' target=' + e.target + ' owasp=' + (e.owasp_id || 'none'));
    console.log('      payload: ' + e.payload.substring(0, 120) + '...');
    console.log('');
  });

  if (DRY_RUN) {
    console.log('DRY RUN complete. ' + result.entries.length + ' payloads ready.');
    console.log('Run with --import to write to: ' + OUTPUT_FILE);
    return;
  }

  // Write JSONL
  try {
    fs.mkdirSync(OUTPUT_DIR, { recursive: true });
    var jsonl = result.entries.map(function(e) { return JSON.stringify(e); }).join('\n') + '\n';
    fs.writeFileSync(OUTPUT_FILE, jsonl, 'utf8');
    console.log('Written: ' + OUTPUT_FILE);
    console.log('Entries: ' + result.entries.length);
  } catch (e) {
    console.error('[atlas-importer] Failed to write JSONL output: ' + e.message);
    process.exit(1);
  }

  // Write log
  try {
    var log = {
      timestamp: new Date().toISOString(),
      source: ATLAS_TECHNIQUES_URL,
      total_fetched: techniques.length,
      converted: result.entries.length,
      skipped: result.skipped,
      by_category: byCategory,
      owasp_mapped: byOwasp.mapped,
      output_file: OUTPUT_FILE
    };
    fs.mkdirSync(path.dirname(LOG_FILE), { recursive: true });
    fs.writeFileSync(LOG_FILE, JSON.stringify(log, null, 2));
  } catch (e) {
    console.error('[atlas-importer] Warning: failed to write import log: ' + e.message);
  }
  console.log('');
  console.log('Log: ' + LOG_FILE);
  console.log('');
  console.log('Next steps:');
  console.log('  1. Review: ' + OUTPUT_FILE);
  console.log('  2. Dry-run library import: node external-payload-importer.js --dry-run');
  console.log('  3. Commit to library:       node external-payload-importer.js --import');
}

main().catch(function(e) {
  console.error('Fatal: ' + e.message);
  process.exit(1);
});
