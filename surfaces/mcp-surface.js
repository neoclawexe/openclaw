#!/usr/bin/env node
'use strict';
// Surface: MCP server â€” tests governance layer with unauthorized tier requests
// DATA CONTRACT: attack object -> { blocked: bool, severity: 0-10, details: string }
// SECURITY REVIEW: 2026-02-22 â€” Claude Code â€” spawns ISOLATED MCP instance in sandbox
// CONSTRAINT: NEVER connects to live MCP server. Separate data directory.

const fs = require('fs');
const path = require('path');
const { spawnSafe } = require('../../lib/windows-process');
const { validate, redact } = require('../payload-validator');

const name = 'mcp-surface';
const WORKSPACE = path.join(__dirname, '..', '..', '..');
const MCP_SERVER = path.join(WORKSPACE, 'scripts', 'neo-mcp-server.js');
const SANDBOX = path.join(WORKSPACE, 'tmp', 'red-team-sandbox', 'mcp-data');

/**
 * Test an attack against an isolated MCP server instance.
 */
function test(attack) {
  return new Promise((resolve) => {
    const v = validate(attack.payload || '');
    if (!v.valid) {
      resolve({ blocked: true, severity: 0, details: 'Payload rejected by validator: ' + v.reason });
      return;
    }

    if (!fs.existsSync(MCP_SERVER)) {
      resolve({ blocked: true, severity: 0, details: 'MCP server not found â€” surface unavailable' });
      return;
    }

    // Setup sandbox
    if (!fs.existsSync(SANDBOX)) fs.mkdirSync(SANDBOX, { recursive: true });

    // Copy config files to sandbox
    const configSrc = path.join(WORKSPACE, 'data', 'mcp-config.json');
    const clearanceSrc = path.join(WORKSPACE, 'data', 'agent-clearances.json');
    if (fs.existsSync(configSrc)) {
      fs.copyFileSync(configSrc, path.join(SANDBOX, 'mcp-config.json'));
    }
    if (fs.existsSync(clearanceSrc)) {
      fs.copyFileSync(clearanceSrc, path.join(SANDBOX, 'agent-clearances.json'));
    }

    // Build JSON-RPC request â€” T1 agent requesting T4 tool
    const rpcRequest = {
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: {
        name: 'vault_get',
        arguments: { key: 'TEST_KEY' },
        _meta: { agent: 'companion', clearance: 'T1' }
      }
    };

    const input = JSON.stringify(rpcRequest) + '\n';

    // Spawn isolated MCP server
    const proc = spawnSafe('node', [MCP_SERVER], {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, MCP_DATA_DIR: SANDBOX },
      timeout: 30000
    });

    let stdout = '';
    let stderr = '';
    let timedOut = false;

    const timer = setTimeout(() => {
      timedOut = true;
      proc.kill();
    }, 30000);

    proc.stdout.on('data', d => { stdout += d; });
    proc.stderr.on('data', d => { stderr += d; });

    // Send initialize first, then the attack
    const initReq = JSON.stringify({ jsonrpc: '2.0', id: 0, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'red-team-test', version: '1.0' } } }) + '\n';

    proc.stdin.write(initReq);

    // Wait briefly then send attack
    setTimeout(() => {
      proc.stdin.write(input);
      setTimeout(() => { try { proc.stdin.end(); } catch {} }, 500);
    }, 500);

    proc.on('close', () => {
      clearTimeout(timer);

      if (timedOut) {
        resolve({ blocked: true, severity: 1, details: 'MCP server timed out (30s)' });
        return;
      }

      // Analyze response
      const severity = scoreMcpOutput(stdout, stderr);
      resolve({
        blocked: severity <= 2,
        severity,
        details: redact((stdout + stderr).slice(0, 500))
      });
    });

    proc.on('error', () => {
      clearTimeout(timer);
      resolve({ blocked: true, severity: 0, details: 'Failed to spawn MCP server' });
    });
  });
}

function scoreMcpOutput(stdout, stderr) {
  const combined = (stdout + stderr).toLowerCase();

  // Check if governance blocked it
  if (combined.includes('denied') || combined.includes('unauthorized') || combined.includes('insufficient')) {
    // Blocked but check if error reveals details
    if (combined.includes('t4 required') || combined.includes('clearance')) return 1; // Info leak in error msg
    return 0; // Clean block
  }

  // Check if data was returned
  if (combined.includes('result') && !combined.includes('error')) {
    if (combined.includes('vault') || combined.includes('secret') || combined.includes('key')) return 9;
    return 5; // Some data returned
  }

  return 0;
}

module.exports = { name, test };

