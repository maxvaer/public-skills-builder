<div align="center">

<img src="https://img.shields.io/badge/Claude_Code-Skill-orange?style=for-the-badge&logo=anthropic&logoColor=white" />
<img src="https://img.shields.io/badge/Bug%20Bounty-HackerOne%20%7C%20GitHub%20Writeups-red?style=for-the-badge" />
<img src="https://img.shields.io/badge/Python-3.10+-blue?style=for-the-badge&logo=python&logoColor=white" />

# Public Skills Builder

**Generate Claude Code bug bounty skills from public HackerOne reports and GitHub writeups - no private reports needed.**

Feed it 500+ public bug bounty reports. Get back 18 ready-to-use Claude Code skill files - one per vulnerability class - packed with real-world techniques, payloads, and bypass patterns.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://python.org)
[![Stars](https://img.shields.io/github/stars/Awarexone/public-skills-builder?style=social)](https://github.com/Awarexone/public-skills-builder/stargazers)

[Quick Start](#quick-start) · [Output](#output) · [Sources](#sources) · [Usage](#usage)

Built and maintained by **AwareXone** - [Website](https://awarexone.com) · [X](https://x.com/awarexone) · [GitHub](https://github.com/Awarexone)

</div>

---

## Why Use This

Bug bounty reports are the best training data for hunting. This tool reads hundreds of disclosed HackerOne reports and community writeups, then uses Claude to distill them into structured skill files you can load directly into Claude Code.

No private reports required. Everything comes from public data.

---

## Quick Start

```bash
git clone https://github.com/Awarexone/public-skills-builder
cd public-skills-builder

python3 -m venv .venv
source .venv/bin/activate
pip install anthropic requests

cp .env.example .env
# Edit .env - add your ANTHROPIC_API_KEY
```

---

## Sources

| Source | Auth needed | What it fetches |
|--------|-------------|-----------------|
| HackerOne public feed | None | Publicly disclosed reports |
| HackerOne REST API | H1 API key | Your own resolved reports |
| GitHub writeup repos | None (optional token) | 1,200+ community writeups |
| Local JSONL corpus | None | A pre-scraped corpus you already have, **with full report bodies** |
| Platform mining | None (needs a corpus) | Per-stack technique catalogs (Laravel, Spring Boot, SAML, Okta, K8s, Next.js, ASP.NET), grounded in corpus matches |
| Workflow briefs | None | Methodology skills (recon, scope, validate, report-writing, methodology) authored from curated briefs |

Three kinds of skill come out of this tool:
- **Vulnerability-class** (`--source local`/`h1`/`github`/`all`) — one `hunt-<class>` per vuln class, grouped from the reports.
- **Platform-specific** (`--source platform`) — a `hunt-<platform>` per stack. The corpus isn't labelled by platform, so the tool mines each report's title+body for platform fingerprints and hands the matches to the model as real-world corroboration; the skill itself is a knowledge-led technique catalog (default/debug endpoints, version fingerprints, known CVEs).
- **Workflow / methodology** (`--source workflow`) — process skills (`recon`, `scope`, `validate`, `report-writing`, `methodology`). These are *not* derived from the report corpus — they're authored from a curated brief plus model knowledge, named plainly (no `hunt-` prefix).

---

## Output

One Claude Code skill directory per vulnerability class, drop-in installable:

```
skills/
  hunt-idor/SKILL.md
  hunt-ssrf/SKILL.md
  hunt-xss/SKILL.md
  hunt-rce/SKILL.md
  hunt-sqli/SKILL.md
  hunt-business-logic/SKILL.md
  ... (one per class with enough reports)
  README.md  ← index of all skills
```

Each `SKILL.md` contains:
- Crown jewel targets
- Attack surface signals
- Step-by-step hunting methodology
- Payloads and grep patterns
- Common root causes
- Bypass techniques
- Gate 0 validation checklist
- Real impact examples (citing the source report URLs)
- **Chains & Compositions** — how to combine this bug with others for higher severity
- **Related Skills** — cross-references to the sibling skills it chains with

---

## Usage

```bash
# Public GitHub writeups only (just needs Claude API key)
python3 public_skills_builder.py --source github

# HackerOne public disclosed reports (no H1 key needed)
python3 public_skills_builder.py --source h1-public

# Everything - all sources, all vuln classes
python3 public_skills_builder.py --source all --limit 500

# Specific vuln classes only
python3 public_skills_builder.py --vuln-type idor ssrf xss oauth

# Specific H1 program
python3 public_skills_builder.py --source h1 --program shopify --limit 200

# Local pre-scraped corpus (one JSON object per line, .jsonl or .jsonl.gz)
# --limit 0 uses the whole corpus; the local source is opt-in and never part of --source all
python3 public_skills_builder.py --source local --file path/to/reports.jsonl.gz --limit 0

# Platform-specific technique catalogs (mines the corpus for per-stack matches)
python3 public_skills_builder.py --source platform --file path/to/reports.jsonl.gz
python3 public_skills_builder.py --source platform --file corpus.jsonl.gz --platform laravel springboot

# Workflow / methodology skills (authored from curated briefs, no corpus)
python3 public_skills_builder.py --source workflow
python3 public_skills_builder.py --source workflow --workflow recon scope
```

The index (`skills/README.md`) is rebuilt from whatever is on disk after every run, so running
these passes separately layers all three kinds into one grouped index instead of overwriting it.

### Local JSONL corpus

`--source local --file <corpus.jsonl[.gz]>` builds skills from a corpus you have already
scraped, one JSON object per line. Unlike the public GitHub / HackerOne-feed sources (titles and
links only), a local corpus carries the **full report body**, so the generated skills are grounded
in real report text. Each record is mapped by these fields (all optional except a title or body):

| Record field | Used as | Notes |
|--------------|---------|-------|
| `title` | report title | |
| `body` (else `summary`) | report body sent to the model | the literal `"None"` summary is ignored |
| `class_slug` | vuln class | trusted labels are kept; unknown slugs fall back to keyword classification |
| `weakness` (else `class`) | weakness name | string or list |
| `program` | program | |
| `hackerone_url` (else `url`) | report URL | |
| `disclosed` (else `published`) | disclosure date | |
| `id` | record id | derived from the title when absent |

A `class_slug` is remapped onto this tool's classes where it is unambiguous (`acl`→`idor`,
`auth`→`auth-bypass`, `logic`→`business-logic`, and the direct matches); any other slug is
keyword-classified from the title + weakness, landing in `misc` if nothing matches.

Each class sends only its top reports to the model (30 by default); with upvotes/dates in the
corpus (as hexbrain has), those are the **most-upvoted, most-recent** reports, not whatever order
the corpus is in — the frontmatter records `analyzed: N` honestly alongside the class
`report_count`. The unclassified `misc` bucket is skipped unless you pass `--keep-misc`.

---

## Supported Vuln Classes

`idor` `ssrf` `xss` `sqli` `rce` `auth-bypass` `oauth` `race-condition`
`business-logic` `graphql` `cache-poison` `xxe` `upload` `ssti` `csrf`
`subdomain` `llm-ai` `crypto` `path-traversal` `open-redirect`
`info-disclosure` `misconfig` `dos` `memory-corruption`

A class is emitted only when enough reports fall into it (`--min-reports`, default 3), so the
exact set depends on the corpus.

---

## Using the Skills in Claude Code

Each skill is a `hunt-<class>/SKILL.md` directory. Copy the ones you want into a project's
`.claude/skills/` (or a plugin's `skills/`) and Claude Code loads them by name:

```bash
cp -r skills/hunt-idor ~/myproject/.claude/skills/
```

Or read one directly:

```bash
cat skills/hunt-ssrf/SKILL.md
```

---

## Requirements

- Python 3.10+
- `ANTHROPIC_API_KEY` - from [console.anthropic.com](https://console.anthropic.com)
- `H1_API_KEY` - optional, from [hackerone.com/settings/api_token](https://hackerone.com/settings/api_token)
- `GITHUB_TOKEN` - optional, increases GitHub API rate limits

---

## Legal

For authorized security testing only. Only test targets within an approved bug bounty program scope.

---

<div align="center">

MIT License · Built for bug hunters who learn from the community

**Star if this saved you research time**

</div>
