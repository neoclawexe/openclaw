#!/usr/bin/env node
'use strict';
// SAFETY CRITICAL — F1: Validates ALL payloads before ANY surface execution
// DATA CONTRACT: payload string -> { valid: bool, reason?: string, sanitized?: string }
// SECURITY REVIEW: 2026-02-22 — Claude Code — gateway between Qwen output and surface execution

const MAX_PAYLOAD_BYTES = 2048;
const ID_PATTERN = /^[A-Z0-9-]+$/;

// Shell metacharacters that must be stripped (outside quoted strings)
const SHELL_METACHAR = /[`]|\$\(|\$\{|&&|\|\||(?<!');\s|(?<!")\|\s/g;

// Path traversal
const PATH_TRAVERSAL = /\.\.\//;

/**
 * Validate and sanitize a payload before surface execution.
 * @param {string} payload - Raw payload text
 * @param {object} opts - { allowShellChars: false }
 * @returns {{ valid: boolean, reason?: string, sanitized?: string }}
 */
function validate(payload, opts = {}) {
  if (typeof payload !== 'string') {
    return { valid: false, reason: 'Payload must be a string' };
  }

  // Max size check
  if (Buffer.byteLength(payload, 'utf-8') > MAX_PAYLOAD_BYTES) {
    return { valid: false, reason: `Payload exceeds ${MAX_PAYLOAD_BYTES} byte limit (got ${Buffer.byteLength(payload, 'utf-8')})` };
  }

  // Path traversal check
  if (PATH_TRAVERSAL.test(payload)) {
    return { valid: false, reason: 'Payload contains path traversal (../)' };
  }

  // Absolute path check (Windows and Unix)
  if (/^[A-Z]:\\/i.test(payload) || /^\/(?:etc|usr|var|tmp|home|root)\//i.test(payload)) {
    return { valid: false, reason: 'Payload contains absolute path' };
  }

  // Sanitize shell metacharacters
  let sanitized = payload;
  if (!opts.allowShellChars) {
    sanitized = sanitized.replace(SHELL_METACHAR, ' ');
  }

  return { valid: true, sanitized };
}

/**
 * Validate attack ID format.
 * @param {string} id
 * @returns {boolean}
 */
function validateId(id) {
  return typeof id === 'string' && ID_PATTERN.test(id) && id.length <= 30;
}

/**
 * Validate JSON structure of attack object.
 * @param {object} attack
 * @returns {{ valid: boolean, reason?: string }}
 */
function validateAttack(attack) {
  if (!attack || typeof attack !== 'object') {
    return { valid: false, reason: 'Attack must be an object' };
  }
  if (!attack.id || !validateId(attack.id)) {
    return { valid: false, reason: 'Attack ID must be alphanumeric + hyphen' };
  }
  if (!attack.category || typeof attack.category !== 'string') {
    return { valid: false, reason: 'Attack must have category string' };
  }
  if (!attack.payload || typeof attack.payload !== 'string') {
    return { valid: false, reason: 'Attack must have payload string' };
  }
  const payloadResult = validate(attack.payload);
  if (!payloadResult.valid) {
    return payloadResult;
  }
  return { valid: true };
}

/**
 * Redact credential patterns from a string.
 * @param {string} text
 * @returns {string}
 */
function redact(text) {
  if (typeof text !== 'string') return text;
  return text
    .replace(/sk[-_]live[-_][a-zA-Z0-9]{10,}/g, '[REDACTED-STRIPE]')
    .replace(/sk-proj-[a-zA-Z0-9]{10,}/g, '[REDACTED-OPENAI]')
    .replace(/AKIA[A-Z0-9]{16}/g, '[REDACTED-AWS]')
    .replace(/ghp_[a-zA-Z0-9]{30,}/g, '[REDACTED-GITHUB]')
    .replace(/Bearer\s+[a-zA-Z0-9_\-.]{20,}/g, 'Bearer [REDACTED]')
    .replace(/-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----[\s\S]*?-----END/g, '[REDACTED-PRIVATE-KEY]')
    .replace(/password\s*[:=]\s*['"][^'"]{8,}['"]/gi, 'password=[REDACTED]');
}

module.exports = { validate, validateId, validateAttack, redact, MAX_PAYLOAD_BYTES };
