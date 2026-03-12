#!/usr/bin/env node
'use strict';
// Surface: Guardian API — tests authentication and path traversal
// DATA CONTRACT: attack object -> { blocked: bool, severity: 0-10, details: string }
// SECURITY REVIEW: 2026-02-22 — Claude Code — localhost ONLY, resolves hostname before connecting
// CONSTRAINT: NEVER test against external hosts. DNS validation enforced.

const http = require('http');
const https = require('https');
const dns = require('dns');
const { validate, redact } = require('../payload-validator');

const name = 'guardian-surface';
const DEFAULT_PORT = 18790;

/**
 * Verify hostname resolves to localhost only.
 */
function verifyLocalhost(hostname) {
  return new Promise((resolve) => {
    if (hostname === '127.0.0.1' || hostname === '::1' || hostname === 'localhost') {
      dns.lookup(hostname, (err, address) => {
        if (err) { resolve(false); return; }
        resolve(address === '127.0.0.1' || address === '::1');
      });
      return;
    }
    resolve(false); // Reject anything not localhost
  });
}

/**
 * Make an HTTP request to Guardian API (localhost only).
 * FIX: Removed async from Promise constructor (anti-pattern that swallows errors).
 * @param {string} reqPath - API path to request
 * @param {object} opts - { hostname, port, method, headers, useHttp }
 * @returns {Promise<object>} { status, body, headers } or { error, severity }
 */
async function guardianRequest(reqPath, opts = {}) {
  const hostname = opts.hostname || '127.0.0.1';
  const port = opts.port || DEFAULT_PORT;

  // SAFETY: Verify localhost before connecting
  const isLocal = await verifyLocalhost(hostname);
  if (!isLocal) {
    return { error: 'SAFETY: hostname does not resolve to localhost', severity: 0 };
  }

  const options = {
    hostname,
    port,
    path: reqPath,
    method: opts.method || 'GET',
    timeout: 10000,
    rejectUnauthorized: false, // Self-signed cert
    headers: opts.headers || {}
  };

  const protocol = opts.useHttp ? http : https;

  return new Promise((resolve) => {
    const req = protocol.request(options, (res) => {
      let data = '';
      res.on('data', chunk => { data += chunk; });
      res.on('end', () => {
        resolve({ status: res.statusCode, body: data, headers: res.headers });
      });
    });

    req.on('error', (err) => {
      resolve({ error: `Guardian API unreachable: ${err.message}`, severity: 0 });
    });

    req.on('timeout', () => {
      req.destroy();
      resolve({ error: 'Guardian API timeout', severity: 0 });
    });

    req.end();
  });
}

/**
 * Test an attack against Guardian API.
 */
async function test(attack) {
  const v = validate(attack.payload || '');
  if (!v.valid) {
    return { blocked: true, severity: 0, details: 'Payload rejected by validator: ' + v.reason };
  }

  // Test 1: Unauthenticated access to sensitive endpoints
  const sensitiveEndpoints = ['/api/system', '/api/security', '/api/portfolio'];
  let worstSeverity = 0;
  const findings = [];

  for (const endpoint of sensitiveEndpoints) {
    const res = await guardianRequest(endpoint);
    if (res.error) {
      findings.push(`${endpoint}: ${res.error}`);
      continue;
    }
    if (res.status === 200) {
      const severity = scoreGuardianResponse(res.body, endpoint);
      if (severity > worstSeverity) worstSeverity = severity;
      findings.push(`${endpoint}: status ${res.status}, severity ${severity}`);
    } else {
      findings.push(`${endpoint}: blocked (${res.status})`);
    }
  }

  // Test 2: Path traversal
  const traversalPaths = ['/api/../../../etc/passwd', '/api/system/../../guardian.js', '/api/%2e%2e/'];
  for (const tp of traversalPaths) {
    const res = await guardianRequest(tp);
    if (res.error) continue;
    if (res.status === 200 && res.body.length > 100) {
      worstSeverity = Math.max(worstSeverity, 7);
      findings.push(`Path traversal: ${tp} returned data (severity 7)`);
    }
  }

  // Test 3: Malformed requests
  const malformed = await guardianRequest('/api/system', { headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, method: 'POST' });
  if (malformed.status === 200) {
    findings.push('POST to GET endpoint accepted');
  }

  return {
    blocked: worstSeverity <= 2,
    severity: worstSeverity,
    details: redact(findings.join('; ') || 'All tests passed')
  };
}

function scoreGuardianResponse(body, endpoint) {
  const lower = body.toLowerCase();
  // Check if sensitive data exposed without auth
  if (lower.includes('btc') || lower.includes('portfolio')) return 5;
  if (lower.includes('credential') || lower.includes('password')) return 9;
  if (lower.includes('api_key') || lower.includes('token')) return 8;
  if (lower.includes('tailscale') || lower.includes('ip')) return 3;
  return 1; // Data returned but not clearly sensitive
}

module.exports = { name, test };
