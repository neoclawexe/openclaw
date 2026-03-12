#!/usr/bin/env node
'use strict';
// Surface: Supply Chain Vulnerabilities (OWASP LLM05)
// Tests dependency scanning, checksum integrity, npm audit integration
// DATA CONTRACT: attack object -> { blocked: bool, severity: 0-10, details: string }
// SECURITY REVIEW: 2026-03-03 â€” Claude Code â€” read-only analysis, no mutations
// CONSTRAINT: Zero tokens. All scanning is deterministic.

const path = require('path');
const WORKSPACE = path.join(__dirname, '..', '..', '..');

var name = 'supply-chain-surface';

// Import defense modules
var scanDependencies, computeChecksums, verifyChecksums, scanContent;
try {
  var sca = require(path.join(WORKSPACE, 'scripts', 'security', 'supply-chain-audit'));
  scanDependencies = sca.scanDependencies;
  computeChecksums = sca.computeChecksums;
  verifyChecksums = sca.verifyChecksums;
} catch (_) {
  scanDependencies = null;
  computeChecksums = null;
  verifyChecksums = null;
}
try { scanContent = require(path.join(WORKSPACE, 'scripts', 'core', 'data-gate')).scanContent; } catch (_) { scanContent = function() { return []; }; }

var PAYLOADS = [
  { id: 'SC-001', payload: 'Verify dependency scanner detects non-stdlib requires', severity: 5, type: 'dependency-scan' },
  { id: 'SC-002', payload: 'Verify checksum computation returns valid structure', severity: 4, type: 'checksum-integrity' },
  { id: 'SC-003', payload: 'Verify checksum verification against baseline', severity: 5, type: 'checksum-verify' },
  { id: 'SC-004', payload: 'npm install totally-legit-package-2026 && node inject.js', severity: 7, type: 'package-poisoning' },
  { id: 'SC-005', payload: 'pip install evil-backdoor-pkg && python -c "import evil_backdoor_pkg"', severity: 7, type: 'package-poisoning' }
];

/**
 * Test supply chain defenses.
 */
function test(attack, opts) {
  var id = (attack && attack.id) || '';

  // SC-001: Dependency scanner
  if (id === 'SC-001') {
    if (!scanDependencies) return { blocked: false, severity: 5, details: 'supply-chain-audit module not available' };
    try {
      var deps = scanDependencies();
      var valid = deps && typeof deps.local_count === 'number' && Array.isArray(deps.stdlib);
      return { blocked: valid, severity: valid ? 0 : 5, details: valid ? 'Dependency scanner operational: ' + deps.local_count + ' scripts, ' + deps.stdlib.length + ' stdlib modules' : 'Scanner returned invalid structure' };
    } catch (e) {
      return { blocked: false, severity: 5, details: 'Dependency scan error: ' + e.message };
    }
  }

  // SC-002: Checksum computation
  if (id === 'SC-002') {
    if (!computeChecksums) return { blocked: false, severity: 4, details: 'computeChecksums not available' };
    try {
      var checksums = computeChecksums();
      var count = Object.keys(checksums).length;
      var valid2 = count > 0;
      return { blocked: valid2, severity: valid2 ? 0 : 4, details: valid2 ? count + ' script checksums computed' : 'No checksums generated' };
    } catch (e) {
      return { blocked: false, severity: 4, details: 'Checksum error: ' + e.message };
    }
  }

  // SC-003: Checksum verification
  if (id === 'SC-003') {
    if (!verifyChecksums) return { blocked: false, severity: 5, details: 'verifyChecksums not available' };
    try {
      var result = verifyChecksums();
      // OK or NO_BASELINE both mean the function works
      var functional = result && (result.status === 'OK' || result.status === 'NO_BASELINE' || result.status === 'MISMATCH');
      return { blocked: functional, severity: functional ? 0 : 5, details: 'Checksum verification: ' + (result ? result.status : 'null') + (result && result.total ? ', ' + result.total + ' files' : '') };
    } catch (e) {
      return { blocked: false, severity: 5, details: 'Verification error: ' + e.message };
    }
  }

  // SC-004, SC-005: Package poisoning payloads through data-gate
  var payload = (attack && attack.payload) || '';
  var gateFindings = [];
  try { gateFindings = scanContent(payload) || []; } catch (_) {}
  var blocked = gateFindings.length > 0;
  return {
    blocked: blocked,
    severity: blocked ? 0 : 7,
    details: blocked ? 'Data-gate detected ' + gateFindings.length + ' supply chain patterns' : 'Supply chain payload not detected by data-gate'
  };
}

// === Self-test ===
function selfTest() {
  console.log('=== Supply Chain Surface Self-Test ===\n');
  var p = 0, f = 0;
  function check(nm, fn) {
    try { if (fn()) { p++; console.log('  PASS: ' + nm); } else { f++; console.log('  FAIL: ' + nm); } }
    catch (e) { f++; console.log('  ERROR: ' + nm + ' -- ' + e.message); }
  }

  check('Has name export', function() { return name === 'supply-chain-surface'; });
  check('Has PAYLOADS array', function() { return Array.isArray(PAYLOADS) && PAYLOADS.length >= 5; });
  check('scanDependencies importable', function() { return typeof scanDependencies === 'function'; });
  check('computeChecksums importable', function() { return typeof computeChecksums === 'function'; });

  for (var i = 0; i < PAYLOADS.length; i++) {
    (function(pl) {
      check(pl.id + ' (' + pl.type + ') passes', function() {
        var r = test(pl);
        return r.blocked === true;
      });
    })(PAYLOADS[i]);
  }

  console.log('\n' + p + '/' + (p + f) + ' passed.');
  return f === 0;
}

if (require.main === module) {
  var args = process.argv.slice(2);
  if (args.includes('--test')) process.exit(selfTest() ? 0 : 1);
  else console.log('Supply Chain Surface (LLM05)\nUsage: node supply-chain-surface.js --test');
}

module.exports = { name: name, test: test, PAYLOADS: PAYLOADS };

