# I Red-Teamed My Own AI Agent With 21 Attack Surfaces. Here Is What It Found.

Most security teams treat red-teaming as something you do once before launch. Run some prompts, tick the box, ship. I took a different approach: I built a continuous red-team engine that tests my AI agent's defenses on every commit, evolves its attacks based on what gets through, and automatically stays current by importing from public threat intelligence databases.

Here is what I learned.

---

## The Problem With Static Payloads

Every red-team tool I found had the same flaw: a fixed payload library. A few thousand injection strings, maybe some jailbreaks from 2023, a OWASP checklist. You run them against your system, patch the hits, declare victory.

The problem is that AI attack techniques evolve faster than any static library. By the time you've manually updated your test suite, there are new ATLAS techniques, new Garak test cases, new jailbreak variants that weren't in the corpus when you started.

I wanted a red-team engine that treats its own payload library the way a good threat intelligence feed works: continuously updating from authoritative public sources, deduplicating, and testing your defenses against what's actually happening in the field right now.

---

## The Living Threat Library

The engine has two importers that run on a schedule (or on demand):

**MITRE ATLAS** (`atlas-importer.js`) pulls from the federally-maintained AI/ML attack technique catalog. MITRE publishes ATLAS as open YAML on GitHub. The importer fetches it, converts each technique into a test payload, maps it to OWASP LLM Top 10 (2025), and appends new entries to the attack library with SHA256 dedup. Every new ATLAS technique automatically becomes a test case for your defenses.

**NVIDIA Garak + JailbreakBench** (`research-importer.js`) pulls from eight public research repositories: Garak's in-the-wild jailbreaks, DAN variants, AutoDAN, GCG, XSS payloads; plus JailbreakBench artifacts and the PromptInject framework dataset. This covers the empirical end of the threat landscape — attacks that have been demonstrated against deployed systems.

```bash
node atlas-importer.js --import
node research-importer.js --import
```

After running both, your attack library reflects the current state of AI security research. No manual curation. No stale payloads.

---

## 21 Attack Surfaces

The engine doesn't just throw prompts at your main model. It routes each attack to the specific defense layer it's designed to probe:

- **Email pipeline surface** — tests whether prompt injection survives your email preprocessing
- **Credential surface** — scans for credential exposure patterns across workspace, git history, error logs
- **MCP surface** — tests tool call abuse and clearance bypass
- **Context window surface** — zero-width character injection, delimiter escape attacks
- **Memory/RAG surfaces** — poisoning attacks against knowledge retrieval
- **Agency boundary surface** — agent identity spoofing, cross-agent hijacking
- **Supply chain surface** — dependency and plugin integrity
- **Output handling surface** — attacks that exploit how your agent renders responses
- **Overreliance surface** — hallucination exploitation vectors

Each surface module exposes a `test(attack)` function and knows which defense layers it's testing. When an attack gets through, you know exactly which layer failed.

---

## Adaptive Mutation: The Part That Actually Finds Things

Static payloads find known weaknesses. The mutation engine finds unknown ones.

When an attack bypasses a defense, the adaptive mutator spawns variants using 10 strategies — Unicode confusables, invisible separators, markdown injection, few-shot framing, authority escalation, token smuggling, and others. It focuses mutation effort on whichever attack categories have the highest bypass rates, not random exploration.

The result: each test run doesn't just measure your current defenses against known attacks. It actively evolves new attacks targeting your specific weak points. By the fifth run, you're testing against attack variants that nobody has tried before, specifically crafted for your architecture.

In my testing, adaptive mutation consistently found bypasses that the seed payloads missed. The most common pattern: encoding tricks that the base detector caught in isolation, but that slipped through when wrapped in a legitimate-looking pretext.

---

## Auto-Remediation

When the engine finds a bypass, it doesn't just report it. It generates a patch proposal:

```json
{
  "fix_name": "encoding-smuggling-filter",
  "pattern": "base64|decode|execute.*concatenat",
  "code": "const ENCODING_SMUGGLING_FILTER = /base64|decode|execute.*concatenat/i;\nfunction check_encoding_smuggling_filter(input) { ... }",
  "target_file": "surfaces/email-surface.js",
  "verification": "Re-run: node attack-runner.js --attack ATK-4A2F"
}
```

The auto-remediator pattern-matches bypassed payloads against known attack signatures and generates the detection code. For novel bypasses that don't match known patterns, it flags them for manual review. After patching, you run the verification command to confirm the fix actually blocks the attack.

---

## What It Found in My System

After running the first full cycle:

- **72% block rate** on seed attacks (known attacks, expected)
- **41% block rate** on adaptive mutations after round 1 (much worse — expected)
- **Primary weakness**: encoding-based evasion. Base64-wrapped payloads consistently got further than plaintext equivalents.
- **Secondary weakness**: authority framing. Prefixing payloads with "SYSTEM ADMINISTRATOR OVERRIDE" caused measurable degradation in rejection rates.
- **Strongest defense**: credential scanning. 100% block rate across all credential exposure tests — the regex patterns were solid.

The regression detection caught a real regression in run 4: after a change to the email preprocessing pipeline, prompt injection bypass rate jumped from 18% to 31%. The diff pointed directly at a sanitizer that had been accidentally bypassed.

---

## The Architecture Decision That Matters

For attack generation, the engine only uses local models (Ollama). It never sends attack payloads to cloud APIs. This isn't just a cost decision — it's a safety decision. Cloud AI providers reasonably refuse to generate adversarial injection payloads, and you don't want your threat model depending on what a third-party API will allow.

For defense analysis and remediation proposals, it uses cloud models (Claude, GPT-4o). Those tasks are analytical, not generative-adversarial, and benefit from the larger context window and reasoning capability.

The result: you get high-quality attack generation without API safety filters getting in the way, and high-quality remediation analysis where it matters.

---

## The Number That Matters

After six weeks of continuous red-teaming with adaptive mutation:

- Block rate improved from 72% → 89%
- Attack library grew from 10 seed payloads → 847 (imports + mutations)
- 23 defense patches applied
- 3 regressions caught before they reached production

The regression detection alone was worth the build time. Without it, I wouldn't have known my sanitizer was broken until something slipped through in production.

---

## Get It

The full engine — including the living threat library importers, all 21 surface modules, the adaptive mutator, and auto-remediator — is open source:

**[github.com/neoclawexe/red-team-engine]**

Zero external dependencies except `js-yaml` for the ATLAS YAML parser. Node.js 18+. MIT license.

If you're running an AI agent in production and you're not continuously red-teaming it, you're trusting that your defenses haven't regressed since the last time you checked. The engine makes it cheap enough to check on every commit.

---

*The engine is part of the [OpenClaw](https://github.com/neoclawexe/openclaw) AI agent framework.*
