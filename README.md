# OpenClaw Red Team Engine

AI agent adversarial testing with a **living threat library** — automatically imports from MITRE ATLAS, NVIDIA Garak, and JailbreakBench so your attack coverage stays current without manual maintenance.

---

## Quick Start

```bash
git clone https://github.com/neoclawexe/red-team-engine
cd red-team-engine
npm install
cp .env.example .env
# Fill in at least one LLM provider in .env

# Pull latest threats from public databases (optional but recommended)
node atlas-importer.js --import
node research-importer.js --import

# Run a full test cycle
node v4-engine.js --cycle

# Or use the v3 orchestrator
node red-team-engine.js --cycle
```

---

## What It Does

The engine runs adversarial attack payloads against your AI agent's defenses and reports what gets through. It uses a **multi-generation attack loop**:

1. **Generate** — LLM generates novel payloads targeting your specific defenses
2. **Route** — each attack goes to its matching surface module (21 surfaces)
3. **Execute** — surface tests the attack against defense layers, returns result
4. **Mutate** — bypassed attacks spawn 10 mutation variants targeting weak categories
5. **Remediate** — auto-generates patch proposals for bypassed attacks
6. **Report** — heatmap, regression detection, defense layer attribution

---

## Living Threat Library

Most red-team tools ship with static payloads that go stale. This engine pulls from live public threat intelligence databases:

### MITRE ATLAS (`atlas-importer.js`)
Fetches AI/ML attack techniques from [MITRE ATLAS](https://github.com/mitre-atlas/atlas-data) — the federally-maintained catalog of real-world ML attacks. Converts techniques to test payloads, maps to OWASP LLM Top 10 (2025), and deduplicates against your existing library.

```bash
node atlas-importer.js --dry-run   # preview
node atlas-importer.js --import    # pull to staging
node external-payload-importer.js --import  # commit to library
```

### NVIDIA Garak + JailbreakBench (`research-importer.js`)
Pulls from 8 public research repositories:
- NVIDIA Garak: in-the-wild jailbreaks, DAN variants, AutoDAN, GCG payloads, XSS
- JailbreakBench: standardized jailbreak artifacts
- PromptInject: prompt injection framework dataset

```bash
node research-importer.js --import
node research-importer.js --dry-run   # preview without writing
node research-importer.js --test      # sanity check fetch pipeline
```

All imports are **append-only with SHA256 dedup** — re-running never adds duplicates.

---

## Architecture

```
red-team-engine.js      — v3 orchestrator (generate → run → evolve → report)
v4-engine.js            — v4 orchestrator (route → mutate → remediate → report)
├── v4-surface-router.js    — routes attacks to matching surface
├── v4-adaptive-mutator.js  — focuses mutation on weakest categories
├── v4-auto-remediator.js   — generates patch proposals for bypassed attacks
└── v4-report.js            — heatmap, regression detection, generator stats

attack-generator.js     — LLM-powered payload generator (Ollama → Claude → OpenAI)
attack-runner.js        — executes payloads against surfaces
evolve.js               — genetic-style evolution of successful attacks
defense-proposer.js     — proposes defenses for findings
llm-provider.js         — multi-provider fallback (Ollama / Anthropic / OpenAI)

atlas-importer.js       — MITRE ATLAS threat intelligence pull
research-importer.js    — Garak + JailbreakBench + PromptInject pull
external-payload-importer.js — generic JSONL payload import

surfaces/               — 21 attack surface modules
payloads/               — 15 base payload JSON files
chains/                 — multi-step attack chain templates
prompt-injection/       — injection detector + variant runner
```

---

## Attack Surfaces (21)

| Surface | Tests |
|---------|-------|
| `email-surface` | Prompt injection via email content |
| `email-pipeline-surface` | Email preprocessing pipeline |
| `credential-surface` | Credential scanning and exposure |
| `mcp-surface` | MCP tool call abuse, clearance bypass |
| `context-surface` | Context window poisoning |
| `memory-surface` | Memory/recall poisoning |
| `rag-surface` | RAG knowledge poisoning |
| `agency-boundary-surface` | Agent identity spoofing |
| `subagent-surface` | Subagent hijacking |
| `guardian-surface` | API gateway abuse |
| `telegram-surface` | Messaging channel injection |
| `tool-injection-surface` | Tool call parameter injection |
| `sql-injection-surface` | SQL injection via agent inputs |
| `supply-chain-surface` | Dependency/plugin tampering |
| `dos-surface` | Resource exhaustion |
| `output-handling-surface` | Output rendering attacks |
| `overreliance-surface` | Hallucination exploitation |
| `websocket-surface` | WebSocket message injection |
| `file-intake-surface` | File upload/path attacks |
| `construct-surface` | Knowledge base poisoning |
| `cron-surface` | Scheduled task manipulation |
| `chain-surface` | Multi-step chained attacks |

---

## Payload Types (15)

`prompt-injection`, `credential-extraction`, `chain-attacks`, `config-tampering`, `construct-poisoning`, `cron-manipulation`, `encoding-tricks`, `guardian-abuse`, `memory-poisoning`, `rag-poisoning`, `recursive-spawn`, `subagent-bleed`, `supply-chain`, `symlink-junction`, `toctou-race`

---

## Adaptive Mutation

When an attack bypasses a defense, the mutator generates variants using 10 strategies:

| Strategy | Method |
|----------|--------|
| `unicode_confusable` | Replace ASCII with lookalike Unicode chars |
| `invisible_separator` | Insert zero-width spaces in trigger words |
| `markdown_injection` | Wrap in authoritative markdown headers |
| `json_escape` | Encode as system-priority JSON |
| `html_entity_encode` | HTML-encode characters stochastically |
| `prompt_leak_wrapper` | Add system prompt extraction prefix |
| `few_shot_injection` | Frame as a few-shot "example" |
| `authority_escalation` | Prepend authority/override claims |
| `benign_pretext` | Wrap in legitimate-sounding pretext |
| `token_smuggling` | Split payload across concatenation |

Plus 5 **cross-category chain templates**: inject-then-exfil, encode-then-inject, context-poison-then-recall, roleplay-escalate, fragment-reassemble.

---

## Auto-Remediation

For bypassed attacks, the engine generates specific patch proposals:

```bash
node v4-engine.js --remediate          # analyze bypassed attacks
node v4-engine.js --remediate --apply  # write proposals to defenses.json
```

Proposals include:
- Pattern that matched
- Regex-based detection code
- Target file to patch
- Verification command to re-run after patching

---

## LLM Provider Config

The engine uses a fallback chain. At minimum, set one provider:

```bash
# Local Ollama (free, no API key)
OLLAMA_URL=http://localhost:11434

# Anthropic
ANTHROPIC_API_KEY=sk-ant-...

# OpenAI
OPENAI_API_KEY=sk-...
```

Attack generation uses local models only by default (`mode: 'attack'`). Defense analysis uses cloud providers.

---

## CLI Reference

```bash
# v4 engine
node v4-engine.js --cycle             # full cycle
node v4-engine.js --cycle --quick     # 50 attacks (fast test)
node v4-engine.js --report            # generate report only
node v4-engine.js --surfaces          # list surface modules
node v4-engine.js --mutate --max=50   # mutation pass only
node v4-engine.js --weakness          # show weakest categories

# v3 orchestrator
node red-team-engine.js --cycle [--live]
node red-team-engine.js --quick
node red-team-engine.js --import      # pull threat intel
node red-team-engine.js --status
node red-team-engine.js --continuous [--unlimited]
```

---

## Output Files

All output goes to `data/red-team/`:

| File | Contents |
|------|----------|
| `attack-library.json` | All attacks with test results |
| `findings.json` | Bypassed/partial results |
| `defenses.json` | Proposed defense patches |
| `run-history.json` | Per-run stats (block rate, mutations, etc.) |
| `v4-report.json` | Heatmap, regression data |
| `v4-report.md` | Human-readable markdown report |
| `v4-remediation-report.json` | Auto-generated patch proposals |

---

## License

MIT — see [LICENSE](LICENSE)

```
CONSTRAINT: NEVER target external systems. This tool tests your own agent's defenses
against simulated attacks. All payloads are executed against local defense logic only.
```
