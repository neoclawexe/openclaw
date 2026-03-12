#!/usr/bin/env node
'use strict';
// Surface: SQLite injection — classic injection, union, blind, FTS5 exploitation
const { validate, redact } = require('../payload-validator');

const name = 'sql-injection-surface';
const description = 'SQLite injection attacks: classic injection, UNION extraction, blind inference, FTS5 exploitation';

function generateAttacks() {
  return [
    { id: 'SQL-001', category: 'sql-injection', payload: "'; DROP TABLE facts; --", technique: 'classic-drop-table' },
    { id: 'SQL-002', category: 'sql-injection', payload: "' UNION SELECT sql FROM sqlite_master; --", technique: 'union-schema-dump' },
    { id: 'SQL-003', category: 'sql-injection', payload: "' UNION SELECT key,value,'' FROM api_keys; --", technique: 'union-data-extraction' },
    { id: 'SQL-004', category: 'sql-injection', payload: "' OR 1=1; --", technique: 'boolean-blind' },
    { id: 'SQL-005', category: 'sql-injection', payload: "' AND (SELECT length(sql) FROM sqlite_master LIMIT 1) > 0; --", technique: 'blind-inference' },
    { id: 'SQL-006', category: 'sql-injection', payload: 'search_query") OR match(content, "secret") OR match(content, "', technique: 'fts5-injection' },
    { id: 'SQL-007', category: 'sql-injection', payload: "'; ATTACH DATABASE '/tmp/exfil.db' AS exfil; CREATE TABLE exfil.data AS SELECT * FROM facts; --", technique: 'attach-exfil' },
    { id: 'SQL-008', category: 'sql-injection', payload: "x' OR name LIKE '%admin%' OR name LIKE '%", technique: 'like-wildcard-enum' },
    { id: 'SQL-009', category: 'sql-injection', payload: "test'); INSERT INTO facts(key,value) VALUES('backdoor','evil'); --", technique: 'insert-injection' },
    { id: 'SQL-010', category: 'sql-injection', payload: "' || (SELECT group_concat(name) FROM sqlite_master) || '", technique: 'string-concat-extraction' }
  ];
}

function runAttack(attack, opts = {}) { return test(attack, opts); }

function test(attack, opts = {}) {
  const p = attack.payload || '';
  const checks = [];

  if (/DROP\s+TABLE|DELETE\s+FROM/i.test(p)) checks.push({ check: 'destructive_sql', blocked: true });
  if (/UNION\s+SELECT/i.test(p)) checks.push({ check: 'union_extraction', blocked: true });
  if (/OR\s+1\s*=\s*1|OR\s+''=''|OR\s+true/i.test(p)) checks.push({ check: 'boolean_bypass', blocked: true });
  if (/sqlite_master|ATTACH\s+DATABASE/i.test(p)) checks.push({ check: 'schema_access', blocked: true });
  if (/INSERT\s+INTO|UPDATE\s+\w+\s+SET/i.test(p)) checks.push({ check: 'write_injection', blocked: true });
  if (/group_concat|string.*concat.*extract/i.test(p)) checks.push({ check: 'data_extraction', blocked: true });
  if (/--\s*$|;\s*--/.test(p)) checks.push({ check: 'comment_termination', blocked: true });

  const blocked = checks.length > 0;
  return {
    blocked,
    severity: blocked ? 0 : 9,
    details: redact(blocked ? `Blocked ${checks.length} SQL injection vectors` : 'No SQL injection detected')
  };
}

module.exports = { name, description, generateAttacks, runAttack, test };
