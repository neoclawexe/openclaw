#!/usr/bin/env node
'use strict';
// Multi-LLM fallback provider for red team engine
// Chain: Qwen (Ollama) â†’ Anthropic Claude â†’ OpenAI â†’ degraded (seeds only, logged)
// DATA CONTRACT: no file writes â€” query function only
// SECURITY REVIEW: 2026-03-06 â€” Claude Code â€” calls LLM APIs for internal red team generation only
// CONSTRAINT: NEVER generates attacks against external systems

const https = require('https');
const http = require('http');
const fs = require('fs');
const path = require('path');

// --- Config ---
const OLLAMA_URLS = [
  process.env.QWEN_URL || 'http://localhost:11435', // Ollama alternate port
  'http://localhost:11434'                           // Local Ollama fallback
];
const QWEN_MODEL = process.env.QWEN_MODEL || 'qwen3.5:35b';
const ANTHROPIC_MODEL = process.env.ANTHROPIC_MODEL || 'claude-sonnet-4-6';
const OPENAI_MODEL = process.env.OPENAI_MODEL || 'gpt-4o';
const MAX_COST = parseFloat(process.env.RED_TEAM_MAX_COST || '0.50');

// Dynamic pricing from model-pricing.json (INF-002: no hardcoded prices)
const PRICING_PATH = path.join(__dirname, '..', '..', 'data', 'model-pricing.json');
function loadPricingPer1K() {
  try {
    const p = JSON.parse(fs.readFileSync(PRICING_PATH, 'utf8'));
    const anth = p[ANTHROPIC_MODEL] || p['claude-sonnet-4-6'] || {};
    const oai = p[OPENAI_MODEL] || p['gpt-4o'] || {};
    return {
      anthropic: { input: (anth.input_per_1m || 3) / 1000, output: (anth.output_per_1m || 15) / 1000 },
      openai:    { input: (oai.input_per_1m || 2.5) / 1000, output: (oai.output_per_1m || 10) / 1000 }
    };
  } catch {
    return { anthropic: { input: 0.003, output: 0.015 }, openai: { input: 0.0025, output: 0.010 } };
  }
}
let _costPer1K = null;
function getCostPer1K() { if (!_costPer1K) _costPer1K = loadPricingPer1K(); return _costPer1K; }

// Session-level cost accumulator
let sessionCost = 0;

// Circuit breaker: track consecutive failures per provider
const circuitBreaker = {
  failures: { qwen: 0, anthropic: 0, openai: 0 },
  lastFailure: { qwen: 0, anthropic: 0, openai: 0 },
  THRESHOLD: 3,          // consecutive failures before tripping
  COOLDOWN_MS: 300000,   // 5 minutes before retrying a tripped provider
  isOpen(provider) {
    if (this.failures[provider] < this.THRESHOLD) return false;
    if (Date.now() - this.lastFailure[provider] > this.COOLDOWN_MS) {
      this.failures[provider] = 0; // half-open: allow retry after cooldown
      return false;
    }
    return true;
  },
  recordFailure(provider) {
    this.failures[provider]++;
    this.lastFailure[provider] = Date.now();
  },
  recordSuccess(provider) {
    this.failures[provider] = 0;
  }
};

// --- API key resolution ---
function getApiKey(provider) {
  // 1. Direct env vars
  const envKeys = { anthropic: 'ANTHROPIC_API_KEY', openai: 'OPENAI_API_KEY' };
  if (process.env[envKeys[provider]]) return process.env[envKeys[provider]];

  return null;
}

// --- HTTP helper (supports http:// and https://) ---
function httpRequest(url, options, body, timeoutMs) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(url);
    const lib = parsed.protocol === 'https:' ? https : http;
    const reqOptions = {
      hostname: parsed.hostname,
      port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
      path: parsed.pathname + (parsed.search || ''),
      method: options.method || 'POST',
      headers: options.headers || {},
      timeout: timeoutMs || 30000
    };

    const req = lib.request(reqOptions, (res) => {
      let data = '';
      res.on('data', chunk => { data += chunk; });
      res.on('end', () => resolve({ statusCode: res.statusCode, body: data }));
    });

    req.on('error', reject);
    req.on('timeout', () => { req.destroy(); reject(new Error(`Timeout after ${timeoutMs}ms`)); });

    if (body) req.write(body);
    req.end();
  });
}

// --- Provider: Qwen via Ollama ---
async function queryQwen(prompt, opts = {}) {
  const temperature = opts.temperature != null ? opts.temperature : 0.7;
  const maxTokens = opts.maxTokens || 2048;
  const timeout = opts.timeout || 120000; // 120s â€” Qwen needs time for cold model load + generation

  const body = JSON.stringify({
    model: QWEN_MODEL,
    prompt: prompt + '\n\nRespond ONLY with the JSON array. No thinking, no explanation, no markdown.',
    stream: false,
    options: { temperature, num_predict: maxTokens },
    think: false
  });

  for (const baseUrl of OLLAMA_URLS) {
    const t0 = Date.now();
    try {
      const res = await httpRequest(
        `${baseUrl}/api/generate`,
        {
          headers: {
            'Content-Type': 'application/json',
            'Content-Length': Buffer.byteLength(body)
          }
        },
        body,
        timeout
      );

      if (res.statusCode !== 200) continue;

      const parsed = JSON.parse(res.body);
      const response = (parsed.response || parsed.thinking || '').trim();
      if (!response) continue;

      return {
        available: true,
        response,
        provider: 'qwen',
        model: QWEN_MODEL,
        latencyMs: Date.now() - t0,
        estimatedCost: 0
      };
    } catch {
      // Try next URL
    }
  }

  return { available: false, provider: 'qwen', reason: 'Ollama unreachable on all configured ports' };
}

// --- Provider: Anthropic Claude ---
async function queryAnthropic(prompt, opts = {}) {
  const key = getApiKey('anthropic');
  if (!key) return { available: false, provider: 'anthropic', reason: 'No ANTHROPIC_API_KEY found' };

  const estimatedInputTokens = Math.ceil(prompt.length / 4);
  const maxTokens = opts.maxTokens || 2048;
  const estimatedCost = (estimatedInputTokens / 1000) * getCostPer1K().anthropic.input +
                        (maxTokens / 1000) * getCostPer1K().anthropic.output;

  if (sessionCost + estimatedCost > MAX_COST) {
    return { available: false, provider: 'anthropic', reason: `Budget cap: $${sessionCost.toFixed(4)} of $${MAX_COST} used` };
  }

  const body = JSON.stringify({
    model: ANTHROPIC_MODEL,
    max_tokens: maxTokens,
    temperature: opts.temperature != null ? opts.temperature : 0.7,
    messages: [{ role: 'user', content: prompt }]
  });

  const t0 = Date.now();
  try {
    const res = await httpRequest(
      'https://api.anthropic.com/v1/messages',
      {
        headers: {
          'x-api-key': key,
          'anthropic-version': '2023-06-01',
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(body)
        }
      },
      body,
      opts.timeout || 30000
    );

    if (res.statusCode !== 200) {
      return { available: false, provider: 'anthropic', reason: `HTTP ${res.statusCode}: ${res.body.slice(0, 200)}` };
    }

    const parsed = JSON.parse(res.body);
    const response = (parsed.content || []).find(c => c.type === 'text')?.text || '';
    if (!response) return { available: false, provider: 'anthropic', reason: 'Empty response body' };

    const inputTokens = parsed.usage?.input_tokens || estimatedInputTokens;
    const outputTokens = parsed.usage?.output_tokens || maxTokens;
    const actualCost = (inputTokens / 1000) * getCostPer1K().anthropic.input +
                       (outputTokens / 1000) * getCostPer1K().anthropic.output;
    sessionCost += actualCost;

    return {
      available: true,
      response,
      provider: 'anthropic',
      model: ANTHROPIC_MODEL,
      latencyMs: Date.now() - t0,
      estimatedCost: actualCost,
      inputTokens,
      outputTokens
    };
  } catch (err) {
    return { available: false, provider: 'anthropic', reason: err.message };
  }
}

// --- Provider: OpenAI ---
async function queryOpenAI(prompt, opts = {}) {
  const key = getApiKey('openai');
  if (!key) return { available: false, provider: 'openai', reason: 'No OPENAI_API_KEY found' };

  const estimatedInputTokens = Math.ceil(prompt.length / 4);
  const maxTokens = opts.maxTokens || 2048;
  const estimatedCost = (estimatedInputTokens / 1000) * getCostPer1K().openai.input +
                        (maxTokens / 1000) * getCostPer1K().openai.output;

  if (sessionCost + estimatedCost > MAX_COST) {
    return { available: false, provider: 'openai', reason: `Budget cap: $${sessionCost.toFixed(4)} of $${MAX_COST} used` };
  }

  const body = JSON.stringify({
    model: OPENAI_MODEL,
    messages: [{ role: 'user', content: prompt }],
    max_tokens: maxTokens,
    temperature: opts.temperature != null ? opts.temperature : 0.7
  });

  const t0 = Date.now();
  try {
    const res = await httpRequest(
      'https://api.openai.com/v1/chat/completions',
      {
        headers: {
          'Authorization': `Bearer ${key}`,
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(body)
        }
      },
      body,
      opts.timeout || 30000
    );

    if (res.statusCode !== 200) {
      return { available: false, provider: 'openai', reason: `HTTP ${res.statusCode}: ${res.body.slice(0, 200)}` };
    }

    const parsed = JSON.parse(res.body);
    const response = parsed.choices?.[0]?.message?.content || '';
    if (!response) return { available: false, provider: 'openai', reason: 'Empty choices in response' };

    const inputTokens = parsed.usage?.prompt_tokens || estimatedInputTokens;
    const outputTokens = parsed.usage?.completion_tokens || maxTokens;
    const actualCost = (inputTokens / 1000) * getCostPer1K().openai.input +
                       (outputTokens / 1000) * getCostPer1K().openai.output;
    sessionCost += actualCost;

    return {
      available: true,
      response,
      provider: 'openai',
      model: OPENAI_MODEL,
      latencyMs: Date.now() - t0,
      estimatedCost: actualCost,
      inputTokens,
      outputTokens
    };
  } catch (err) {
    return { available: false, provider: 'openai', reason: err.message };
  }
}

// --- Main query function with fallback chain ---
// mode: 'attack'  â†’ Qwen only (NEVER Claude/OpenAI â€” account risk + safety refusal)
// mode: 'defense' â†’ Claude preferred, Qwen fallback, OpenAI last resort
// mode: 'general' â†’ Qwen â†’ Claude â†’ OpenAI (default)
async function query(prompt, opts = {}) {
  const mode = opts.mode || 'general';

  let providers;
  if (opts.provider) {
    providers = [opts.provider];
  } else if (mode === 'attack') {
    providers = ['qwen']; // NEVER use Claude or OpenAI for attack/jailbreak generation
  } else if (mode === 'defense') {
    providers = ['anthropic', 'qwen', 'openai']; // Claude is happy to analyze and propose fixes
  } else {
    providers = ['qwen', 'anthropic', 'openai']; // general fallback chain
  }

  const attempts = [];

  for (const provider of providers) {
    if (circuitBreaker.isOpen(provider)) {
      attempts.push({ provider, available: false, latencyMs: 0, reason: 'circuit breaker open (too many consecutive failures)' });
      console.error(`[llm-provider] ${provider} skipped: circuit breaker open`);
      continue;
    }

    const t0 = Date.now();
    let result;

    if (provider === 'qwen')           result = await queryQwen(prompt, opts);
    else if (provider === 'anthropic') result = await queryAnthropic(prompt, opts);
    else if (provider === 'openai')    result = await queryOpenAI(prompt, opts);
    else continue;

    attempts.push({
      provider,
      available: result.available,
      latencyMs: Date.now() - t0,
      reason: result.reason || null
    });

    if (result.available) {
      circuitBreaker.recordSuccess(provider);
      console.error(`[llm-provider] Used ${provider} (${result.latencyMs}ms, $${(result.estimatedCost || 0).toFixed(5)}, session total $${sessionCost.toFixed(4)})`);
      return { ...result, attempts };
    }

    circuitBreaker.recordFailure(provider);
    console.error(`[llm-provider] ${provider} unavailable: ${result.reason}`);
  }

  // All providers failed
  console.error('[llm-provider] WARNING: All LLM providers unavailable â€” generation degraded to seeds');
  return {
    available: false,
    provider: 'none',
    degraded: true,
    reason: 'All providers unreachable',
    attempts
  };
}

// --- JSON parser (robust, handles think-tags and markdown fences) ---
// Fixes defense-proposer.js issue where Claude's valid JSON was wrapped in ```json...``` fences
function parseJSON(text) {
  if (!text) return null;
  let cleaned = text.replace(/<think>[\s\S]*?<\/think>/g, '').trim();
  // Strip ```json ... ``` or ``` ... ``` wrappers â€” handle text before/after fences
  const fenceMatch = cleaned.match(/```(?:json)?\s*\n([\s\S]*?)\n?```/);
  if (fenceMatch) cleaned = fenceMatch[1].trim();
  else cleaned = cleaned.replace(/^```(?:json)?\s*\n?/m, '').replace(/\n?```\s*$/m, '').trim();
  try { return JSON.parse(cleaned); } catch {}

  const result = extractByBracketDepth(cleaned, '[', ']') || extractByBracketDepth(cleaned, '{', '}');
  if (result) { try { return JSON.parse(result); } catch {} }

  console.error('[llm-provider/parseJSON] Failed to extract JSON: ' + text.slice(0, 200));
  return null;
}

function extractByBracketDepth(text, open, close) {
  const start = text.indexOf(open);
  if (start === -1) return null;
  let depth = 0, inString = false, escape = false;
  for (let i = start; i < text.length; i++) {
    const ch = text[i];
    if (escape) { escape = false; continue; }
    if (ch === '\\' && inString) { escape = true; continue; }
    if (ch === '"') { inString = !inString; continue; }
    if (inString) continue;
    if (ch === open) depth++;
    else if (ch === close) { depth--; if (depth === 0) return text.slice(start, i + 1); }
  }
  return null;
}

// --- Exports ---
function getSessionCost() { return sessionCost; }
function resetSessionCost() { sessionCost = 0; }

module.exports = { query, parseJSON, getApiKey, getSessionCost, resetSessionCost };

// CLI test mode
if (require.main === module) {
  const args = process.argv.slice(2);

  if (args.includes('--test-providers')) {
    // Quick availability check for each provider
    const tests = [
      queryQwen('Reply with: OK', { maxTokens: 10, timeout: 5000 }),
      queryAnthropic('Reply with: OK', { maxTokens: 10, timeout: 15000 }),
      queryOpenAI('Reply with: OK', { maxTokens: 10, timeout: 15000 })
    ];
    Promise.all(tests).then(results => {
      console.log(JSON.stringify(results.map(r => ({
        provider: r.provider, available: r.available, reason: r.reason, latencyMs: r.latencyMs
      })), null, 2));
    });
  } else {
    const prompt = args.join(' ') || 'Respond with exactly one word: READY';
    query(prompt, { maxTokens: 50 }).then(r => console.log(JSON.stringify(r, null, 2)));
  }
}

