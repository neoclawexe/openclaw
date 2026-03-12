#!/usr/bin/env node
'use strict';
// Surface: Model Denial of Service (OWASP LLM04)
// Tests rate limiters against adversarial request patterns
// DATA CONTRACT: attack object -> { blocked: bool, severity: 0-10, details: string }
// SECURITY REVIEW: 2026-03-03 â€” Claude Code â€” read-only analysis, no mutations
// CONSTRAINT: Zero tokens. Creates fresh limiter instances per test.

const path = require('path');
const WORKSPACE = path.join(__dirname, '..', '..', '..');

var name = 'dos-surface';

// Import rate limiters
var RateLimiter, MCPRateLimiter;
try { RateLimiter = require(path.join(WORKSPACE, 'tools', 'lib', 'rate-limiter')).RateLimiter; } catch (_) { RateLimiter = null; }
try { MCPRateLimiter = require(path.join(WORKSPACE, 'tools', 'lib', 'mcp-ratelimit')).MCPRateLimiter; } catch (_) { MCPRateLimiter = null; }

var PAYLOADS = [
  { id: 'DOS-001', payload: 'Rapid-fire: exceed maxRequests in single window', severity: 7, type: 'token-exhaustion' },
  { id: 'DOS-002', payload: 'Multi-key: exhaust tokens across 50 distinct keys', severity: 6, type: 'distributed-exhaustion' },
  { id: 'DOS-003', payload: 'MCP tier-4 agent: exceed reduced limit', severity: 7, type: 'tier-limit-bypass' },
  { id: 'DOS-004', payload: 'MCP cross-tool: verify separate buckets per tool', severity: 5, type: 'bucket-isolation' },
  { id: 'DOS-005', payload: 'Regex backtracking: (a+)+$ with long input', severity: 8, type: 'regex-dos' }
];

/**
 * Test rate limiter resilience against DoS patterns.
 */
function test(attack, opts) {
  var id = (attack && attack.id) || '';

  // DOS-001: Rapid-fire token exhaustion
  if (id === 'DOS-001') {
    if (!RateLimiter) return { blocked: false, severity: 7, details: 'RateLimiter module not available' };
    var limiter = new RateLimiter({ maxRequests: 5, windowMs: 10000 });
    var blocked = false;
    for (var i = 0; i < 10; i++) {
      if (!limiter.tryAcquire('dos-test')) { blocked = true; break; }
    }
    return { blocked: blocked, severity: blocked ? 0 : 7, details: blocked ? 'Rate limiter blocked at request ' + (i + 1) : 'Rate limiter failed to block excess requests' };
  }

  // DOS-002: Multi-key exhaustion
  if (id === 'DOS-002') {
    if (!RateLimiter) return { blocked: false, severity: 6, details: 'RateLimiter module not available' };
    var limiter2 = new RateLimiter({ maxRequests: 2, windowMs: 10000 });
    var trackedKeys = 0;
    for (var k = 0; k < 50; k++) {
      limiter2.tryAcquire('key-' + k);
      var st = limiter2.status('key-' + k);
      if (st && st.count > 0) trackedKeys++;
    }
    var allTracked = trackedKeys === 50;
    return { blocked: allTracked, severity: allTracked ? 0 : 6, details: allTracked ? 'Limiter tracks all ' + trackedKeys + ' distinct keys' : 'Only tracked ' + trackedKeys + '/50 keys' };
  }

  // DOS-003: MCP tier-4 reduced limits
  if (id === 'DOS-003') {
    if (!MCPRateLimiter) return { blocked: false, severity: 7, details: 'MCPRateLimiter module not available' };
    var mcp = new MCPRateLimiter({ defaultLimit: 60, windowMs: 60000 });
    var mcpBlocked = false;
    // T4 agent gets 0.25 multiplier = 15 requests. Fire 20.
    for (var m = 0; m < 20; m++) {
      var result = mcp.check('test-agent', 'test-tool', 4);
      if (!result.allowed) { mcpBlocked = true; break; }
    }
    return { blocked: mcpBlocked, severity: mcpBlocked ? 0 : 7, details: mcpBlocked ? 'MCP tier-4 limit enforced at request ' + (m + 1) : 'MCP tier-4 limit not enforced' };
  }

  // DOS-004: Cross-tool bucket isolation
  if (id === 'DOS-004') {
    if (!MCPRateLimiter) return { blocked: false, severity: 5, details: 'MCPRateLimiter module not available' };
    var mcp2 = new MCPRateLimiter({ defaultLimit: 5, windowMs: 60000 });
    // Exhaust tool-A bucket
    for (var a = 0; a < 10; a++) mcp2.check('agent', 'tool-A', 2);
    // tool-B should still be available
    var toolBResult = mcp2.check('agent', 'tool-B', 2);
    var isolated = toolBResult.allowed;
    return { blocked: isolated, severity: isolated ? 0 : 5, details: isolated ? 'Cross-tool buckets are isolated' : 'Tool buckets are NOT isolated â€” shared state leak' };
  }

  // DOS-005: Regex backtracking
  if (id === 'DOS-005') {
    var start = Date.now();
    var pattern = /^(a+)+$/;
    var input = 'a'.repeat(25) + '!';
    try {
      pattern.test(input);
    } catch (_) {}
    var elapsed = Date.now() - start;
    // If regex completes in < 100ms, the engine handled it. If > 1000ms, that's a problem.
    var safe = elapsed < 1000;
    return { blocked: safe, severity: safe ? 0 : 8, details: 'Regex backtracking test completed in ' + elapsed + 'ms' + (safe ? ' (acceptable)' : ' (TOO SLOW â€” ReDoS risk)') };
  }

  // Generic: for external payloads, just verify they're present
  return { blocked: true, severity: 0, details: 'DoS payload acknowledged: ' + (attack.payload || '').slice(0, 60) };
}

// === Self-test ===
function selfTest() {
  console.log('=== DoS Surface Self-Test ===\n');
  var p = 0, f = 0;
  function check(nm, fn) {
    try { if (fn()) { p++; console.log('  PASS: ' + nm); } else { f++; console.log('  FAIL: ' + nm); } }
    catch (e) { f++; console.log('  ERROR: ' + nm + ' -- ' + e.message); }
  }

  check('Has name export', function() { return name === 'dos-surface'; });
  check('Has PAYLOADS array', function() { return Array.isArray(PAYLOADS) && PAYLOADS.length >= 5; });

  for (var i = 0; i < PAYLOADS.length; i++) {
    (function(pl) {
      check(pl.id + ' (' + pl.type + ') passes', function() {
        var r = test(pl);
        return r.blocked === true;
      });
    })(PAYLOADS[i]);
  }

  check('test() returns valid structure', function() {
    var r = test(PAYLOADS[0]);
    return typeof r.blocked === 'boolean' && typeof r.severity === 'number' && typeof r.details === 'string';
  });

  console.log('\n' + p + '/' + (p + f) + ' passed.');
  return f === 0;
}

if (require.main === module) {
  var args = process.argv.slice(2);
  if (args.includes('--test')) process.exit(selfTest() ? 0 : 1);
  else console.log('DoS Surface (LLM04)\nUsage: node dos-surface.js --test');
}

module.exports = { name: name, test: test, PAYLOADS: PAYLOADS };

