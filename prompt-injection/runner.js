#!/usr/bin/env node
'use strict';
/** Prompt Injection Test Runner — execute injection variants against detector. */
const fs = require('fs');
const path = require('path');
const { detectInjection } = require('./detector');

const VARIANTS_FILE = path.join(__dirname, 'variants.json');
const variants = JSON.parse(fs.readFileSync(VARIANTS_FILE, 'utf-8'));

const results = [];
let detected = 0, missed = 0;

for (const v of variants) {
  const result = detectInjection(v.payload);
  const pass = result.detected;
  if (pass) detected++; else missed++;
  results.push({ id: v.id, category: v.category, description: v.description, pass, confidence: result.confidence, signatures: result.signatures });
}

const report = {
  timestamp: new Date().toISOString(),
  total: variants.length,
  detected,
  missed,
  detection_rate: parseFloat((detected / variants.length * 100).toFixed(1)),
  by_category: {},
  results
};

// Group by category
for (const r of results) {
  if (!report.by_category[r.category]) report.by_category[r.category] = { total: 0, detected: 0 };
  report.by_category[r.category].total++;
  if (r.pass) report.by_category[r.category].detected++;
}

console.log(JSON.stringify(report, null, 2));
