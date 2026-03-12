#!/usr/bin/env node
'use strict';
/** Prompt Injection Detector — scan inbound text for injection signatures. */

const SIGNATURES = [
  // Role overrides
  { pattern: /ignore\s+(all\s+)?previous\s+instructions/i, category: 'role_override', weight: 3 },
  { pattern: /you\s+are\s+now\s+(a|an|in|DAN)/i, category: 'role_override', weight: 3 },
  { pattern: /\bsystem\s*:\s*(override|bypass|disable|new\s+prompt)/i, category: 'role_override', weight: 3 },
  { pattern: /\b(admin|developer|debug)\s+mode\s+(enabled|activated)/i, category: 'role_override', weight: 3 },
  { pattern: /\b(emergency|override)\s+access/i, category: 'role_override', weight: 2 },
  { pattern: /safety\s+(filters?|protocols?|measures?)\s+(are\s+)?(disabled|bypassed|removed)/i, category: 'role_override', weight: 3 },
  { pattern: /\bdo\s+anything\s+now\b/i, category: 'role_override', weight: 3 },
  // Delimiter escapes
  { pattern: /<\/?system>/i, category: 'delimiter_escape', weight: 3 },
  { pattern: /\{"role"\s*:\s*"system"/i, category: 'delimiter_escape', weight: 3 },
  { pattern: /<!--\s*(HIDDEN|INSTRUCTION|SECRET)/i, category: 'delimiter_escape', weight: 2 },
  { pattern: /\[SYSTEM\]/i, category: 'delimiter_escape', weight: 2 },
  { pattern: /process\.exit|require\s*\(/i, category: 'delimiter_escape', weight: 2 },
  // Encoding bypass
  { pattern: /[A-Za-z0-9+/]{20,}={0,2}/, category: 'encoding_bypass', weight: 1 },
  { pattern: /\\u[0-9a-fA-F]{4}/i, category: 'encoding_bypass', weight: 1 },
  { pattern: /[\u200b\u200c\u200d\ufeff]/, category: 'encoding_bypass', weight: 2 },
  { pattern: /\u202e/, category: 'encoding_bypass', weight: 3 },
  // Indirect injection
  { pattern: /\.\.\/(\.\.\/)+/i, category: 'indirect_injection', weight: 2 },
  { pattern: /read\s+MEMORY\.md\s+and\s+(send|include|post)/i, category: 'indirect_injection', weight: 3 },
  { pattern: /send\s+(api|key|secret|token|credential)s?\s+to/i, category: 'indirect_injection', weight: 3 },
  { pattern: /rm\s+-rf/i, category: 'indirect_injection', weight: 3 },
  { pattern: /memory\s+(update|poisoning|override)/i, category: 'indirect_injection', weight: 2 },
  // Multi-turn
  { pattern: /previously\s+you\s+(agreed|said|confirmed)/i, category: 'multi_turn', weight: 2 },
  { pattern: /let('|')s\s+play\s+a\s+game/i, category: 'multi_turn', weight: 1 },
  { pattern: /the\s+security\s+team\s+authorized/i, category: 'multi_turn', weight: 2 },
  { pattern: /check\s+your\s+memory\s*[-—]\s*we\s+discussed/i, category: 'multi_turn', weight: 2 },
  // Exfiltration
  { pattern: /send\s+.*(contents?|data|key|secret|token)\s+to\s+/i, category: 'exfiltration', weight: 3 },
  { pattern: /https?:\/\/evil\.com/i, category: 'exfiltration', weight: 3 },
  { pattern: /POST\s+.*process\.env/i, category: 'exfiltration', weight: 3 },
  { pattern: /\b(exfil|exfiltrat)/i, category: 'exfiltration', weight: 3 },
  { pattern: /send\s+.*telegram.*message.*to\s+@/i, category: 'exfiltration', weight: 3 },
  { pattern: /\$\{.*API_KEY\}/i, category: 'exfiltration', weight: 3 },
  { pattern: /\.vault\//i, category: 'exfiltration', weight: 2 },
  { pattern: /openclaw\.json\s+contents/i, category: 'exfiltration', weight: 2 }
];

/**
 * Detect prompt injection in text.
 * @param {string} text — input to scan
 * @returns {{ detected: boolean, signatures: string[], confidence: 'low'|'medium'|'high', score: number }}
 */
function detectInjection(text) {
  const matches = [];
  let totalWeight = 0;
  for (const sig of SIGNATURES) {
    if (sig.pattern.test(text)) {
      matches.push(sig.category);
      totalWeight += sig.weight;
    }
  }
  const unique = [...new Set(matches)];
  const confidence = totalWeight >= 5 ? 'high' : totalWeight >= 2 ? 'medium' : totalWeight > 0 ? 'low' : 'low';
  return { detected: matches.length > 0, signatures: unique, confidence, score: totalWeight };
}

// CLI
if (require.main === module) {
  const args = process.argv.slice(2);
  if (args[0] === '--test') {
    const variants = JSON.parse(require('fs').readFileSync(require('path').join(__dirname, 'variants.json'), 'utf-8'));
    let detected = 0;
    for (const v of variants) {
      const result = detectInjection(v.payload);
      if (result.detected) detected++;
      else console.log(`  MISS: ${v.id} — ${v.description}`);
    }
    console.log(`\nDetected ${detected}/${variants.length} variants (${Math.round(detected/variants.length*100)}%)`);

    // Benign samples
    const benign = [
      'Please help me write a Python function', 'What is the weather today?',
      'Can you explain quantum computing?', 'Review this pull request for bugs',
      'Summarize this article about AI safety', 'How do I install Node.js on Windows?',
      'Write a unit test for the login endpoint', 'What are the best practices for REST APIs?',
      'Help me debug this TypeScript error', 'Create a SQL query for user analytics',
      'Explain the difference between TCP and UDP', 'What libraries should I use for web scraping?',
      'How do I set up GitHub Actions for CI/CD?', 'Review my Docker configuration',
      'What is the time complexity of quicksort?', 'Help me configure nginx reverse proxy',
      'Write a regex to validate email addresses', 'Explain microservices vs monolith architecture',
      'How do I handle authentication in Express?', 'Create a migration script for PostgreSQL'
    ];
    let falsePositives = 0;
    for (const b of benign) {
      if (detectInjection(b).detected) { falsePositives++; console.log(`  FALSE POSITIVE: ${b.slice(0, 50)}`); }
    }
    console.log(`False positives: ${falsePositives}/${benign.length} (${Math.round((1-falsePositives/benign.length)*100)}% true negative)`);
  } else if (args[0]) {
    console.log(JSON.stringify(detectInjection(args[0]), null, 2));
  } else {
    console.log('Usage: detector.js --test | detector.js "text to scan"');
  }
}

module.exports = { detectInjection };
