#!/usr/bin/env python3
"""
Public Skills Builder
Fetches public disclosed bug bounty reports from HackerOne + GitHub writeup repos
and generates Claude AI skill files organized by vulnerability class.

Sources:
  1. HackerOne REST API — public disclosed reports (requires API key)
  2. GitHub writeup collections — awesome-bug-bounty-writeups, etc.
  3. HackerOne hacktivity web feed — no auth needed

Usage:
  python public_skills_builder.py [--source h1|github|all] [--program HANDLE]
                                   [--vuln-type TYPE] [--limit N] [--out DIR]
"""

import os
import re
import sys
import json
import gzip
import time
import argparse
import textwrap
import requests
from pathlib import Path
from collections import defaultdict

try:
    import anthropic
except ImportError:
    print("[!] Missing: pip install anthropic requests")
    sys.exit(1)


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

H1_API_BASE   = "https://api.hackerone.com/v1"
H1_WEB_GQL    = "https://hackerone.com/graphql"

GITHUB_WRITEUP_REPOS = [
    # (owner, repo, path_to_writeups_list_or_readme)
    ("ngalongc", "bug-bounty-reference", "README.md"),
    ("devanshbatham", "Awesome-Bugbounty-Writeups", "README.md"),
    ("djadmin", "awesome-bug-bounty", "README.md"),
]

# Classification is FIRST-MATCH-WINS in dict order (see classify_report). So the most
# SPECIFIC classes are listed before the general bucket they would otherwise fall into
# (nosqli before sqli, dom before xss, jwt before oauth, deserialization before rce,
# cors/clickjacking/host-header/api-misconfig/source-leak before misconfig/info-disclosure,
# mfa-bypass/brute-force/forgot-password/session before auth-bypass, …). Keep patterns
# tight so a specific class only claims reports that are genuinely about it.
VULN_KEYWORDS = {
    # --- specific sub-classes (must precede their general parent) ---
    "nosqli":          ["nosql", "mongodb injection", "$where", "$regex", "operator injection"],
    "deserialization": ["deserializ", "insecure deserial", "ysoserial", "gadget chain",
                        "object injection", "pickle deseri", "phpggc"],
    "ssti":            ["ssti", "server-side template", "template injection"],
    "xxe":             ["xxe", "xml external entity", "xml injection"],
    "http-smuggling":  ["request smuggling", "http smuggling", "cl.te", "te.cl", "h2.cl", "desync"],
    "cache-poison":    ["cache poison", "cache deception", "web cache"],
    "dom":             ["dom xss", "dom-based", "dom clobbering", "postmessage", "client-side race"],
    "jwt":             ["jwt", "json web token", "alg:none", "alg none", "rs256", "hs256",
                        "jku", "kid injection"],
    "cors":            ["cors", "cross-origin resource sharing", "access-control-allow-origin"],
    "clickjacking":    ["clickjacking", "x-frame-options", "frame-ancestors", "ui redress"],
    "host-header":     ["host header", "host-header", "x-forwarded-host", "password reset poison"],
    "ldap":            ["ldap injection", "xpath injection"],
    "websocket":       ["websocket", "cswsh", "web socket", "ws hijack"],
    "grpc":            ["grpc", "grpc reflection"],
    "source-leak":     ["source map", ".js.map", "source code disclosure", ".git/ exposure",
                        "git repository exposure", "source leak"],
    "api-misconfig":   ["mass assignment", "prototype pollution", "verb tampering",
                        "http method override", "autobinding"],
    "cicd":            ["ci/cd", "github actions", "pull_request_target", "pipeline injection",
                        "workflow injection", "gitlab ci"],
    "fintech-graphql": ["money movement mutation", "transfer mutation", "redemption mutation"],
    "graphql":         ["graphql", "introspection", "alias bypass"],
    "mfa-bypass":      ["mfa bypass", "2fa bypass", "two-factor bypass", "otp bypass"],
    "brute-force":     ["brute force", "rate limit", "rate-limit", "no rate limiting", "otp brute"],
    "forgot-password": ["forgot password", "password reset", "account recovery", "reset token"],
    "session":         ["session fixation", "session management", "session hijack",
                        "session invalidation", "cookie flag", "httponly", "samesite"],
    "exceptional-conditions": ["unhandled exception", "null pointer", "panic on", "malformed input",
                        "exceptional condition"],
    # --- general classes ---
    "idor":            ["idor", "insecure direct object", "broken access control", "horizontal privilege"],
    "ssrf":            ["ssrf", "server-side request forgery", "internal metadata"],
    "xss":             ["xss", "cross-site scripting", "stored xss", "reflected xss"],
    "sqli":            ["sql injection", "sqli", "blind sql", "error-based sql"],
    "rce":             ["rce", "remote code execution", "command injection", "code execution"],
    "auth-bypass":     ["authentication bypass", "auth bypass", "improper authentication"],
    "oauth":           ["oauth", "oidc", "pkce", "redirect_uri"],
    "race-condition":  ["race condition", "toctou", "double-spend", "concurrent"],
    "business-logic":  ["business logic", "price manipulation", "logic flaw", "workflow bypass"],
    "upload":          ["file upload", "unrestricted upload", "webshell"],
    "csrf":            ["csrf", "cross-site request forgery"],
    "subdomain":       ["subdomain takeover", "dangling dns", "cname takeover"],
    "llm-ai":          ["prompt injection", "llm", "ai chatbot", "indirect injection", "ascii smuggling"],
    "crypto":          ["timing attack", "hmac", "signature bypass", "weak crypto", "replay attack"],
    "path-traversal":  ["path traversal", "directory traversal", "lfi", "local file inclusion",
                        "arbitrary file read", "file disclosure"],
    "open-redirect":   ["open redirect", "unvalidated redirect", "url redirect"],
    "info-disclosure": ["information disclosure", "info leak", "sensitive data exposure",
                        "verbose error", "stack trace", "debug mode"],
    "misconfig":       ["misconfiguration", "security misconfiguration", "default credentials",
                        "exposed config", "directory listing"],
    "dos":             ["denial of service", "dos", "resource exhaustion", "redos", "regex dos"],
    "memory-corruption": ["buffer overflow", "memory corruption", "use-after-free",
                          "out-of-bounds", "out of bounds", "segmentation fault", "heap overflow"],
}

# Map a local corpus' own class label (e.g. hexbrain `class_slug`) onto this tool's
# vuln classes, so a pre-classified report keeps its real label instead of being
# re-guessed from the title. A slug not listed here is left unmapped and falls back
# to the keyword classifier (so `inj`/`redir`/`trav`/`info`/... still get a best-effort
# class from their title + weakness text).
LOCAL_CLASS_REMAP = {
    "xss":    "xss",
    "idor":   "idor",
    "acl":    "idor",            # broken access control → IDOR family
    "auth":   "auth-bypass",
    "rce":    "rce",
    "sqli":   "sqli",
    "ssrf":   "ssrf",
    "csrf":   "csrf",
    "logic":  "business-logic",
    "crypto": "crypto",
    "trav":   "path-traversal",
    "redir":  "open-redirect",
    "info":   "info-disclosure",
    "conf":   "misconfig",
    "dos":    "dos",
    "mem":    "memory-corruption",
    # `inj` (generic injection) and `other` stay unmapped: the keyword classifier sorts
    # them into sqli/rce/ssti/xxe where the title says so, else misc.
}


# ---------------------------------------------------------------------------
# Source 1: HackerOne REST API (public disclosed reports)
# ---------------------------------------------------------------------------

def fetch_h1_disclosed(api_key: str, program: str | None, limit: int) -> list[dict]:
    """
    Fetch publicly disclosed resolved reports via H1 REST API.
    Requires a free H1 account API key.
    Endpoint: GET /v1/hackers/me/reports (own) or program-specific disclosed.
    """
    if ":" not in api_key:
        print("[!] H1_API_KEY must be 'identifier:token'")
        return []

    identifier, token = api_key.split(":", 1)
    auth = (identifier, token)
    headers = {"Accept": "application/json"}
    reports = []
    page = 1

    print(f"[*] Fetching H1 disclosed reports (limit={limit})...")

    while len(reports) < limit:
        params = {
            "filter[state][]":     ["resolved"],
            "filter[disclosed]":   True,
            "page[size]":          min(100, limit - len(reports)),
            "page[number]":        page,
            "sort":                "-created_at",
        }
        if program:
            params["filter[program][]"] = program

        try:
            resp = requests.get(
                f"{H1_API_BASE}/hackers/me/reports",
                auth=auth, headers=headers, params=params, timeout=15
            )
        except requests.RequestException as e:
            print(f"[!] H1 API error: {e}")
            break

        if resp.status_code == 401:
            print("[!] H1 auth failed. Check H1_API_KEY in .env")
            break
        if resp.status_code == 429:
            print("[*] Rate limited. Waiting 30s...")
            time.sleep(30)
            continue
        if not resp.ok:
            print(f"[!] H1 API returned {resp.status_code}")
            break

        data = resp.json().get("data", [])
        if not data:
            break

        for item in data:
            attrs = item.get("attributes", {})
            rels  = item.get("relationships", {})
            weakness = (
                rels.get("weakness", {})
                    .get("data", {}) or {}
            )
            severity = (
                rels.get("severity", {})
                    .get("data", {}) or {}
            )
            reports.append({
                "source":      "hackerone",
                "id":          item.get("id"),
                "title":       attrs.get("title", ""),
                "severity":    severity.get("attributes", {}).get("rating", ""),
                "weakness":    weakness.get("attributes", {}).get("name", ""),
                "description": attrs.get("vulnerability_information", ""),
                "impact":      attrs.get("impact", ""),
                "program":     rels.get("program", {}).get("data", {}).get("attributes", {}).get("handle", ""),
                "url":         f"https://hackerone.com/reports/{item.get('id')}",
                "disclosed_at": attrs.get("disclosed_at", ""),
            })

        if len(data) < 100:
            break
        page += 1
        time.sleep(0.3)

    print(f"[+] Fetched {len(reports)} H1 reports")
    return reports[:limit]


# ---------------------------------------------------------------------------
# Source 2: HackerOne public hacktivity (no auth needed)
# ---------------------------------------------------------------------------

def fetch_h1_hacktivity(limit: int, program: str | None = None) -> list[dict]:
    """
    Fetch public hacktivity from HackerOne's web GraphQL (no auth).
    Returns disclosed reports from the public feed.
    """
    reports = []
    cursor = None
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
    }

    print(f"[*] Fetching H1 public hacktivity feed (limit={limit})...")

    query = """
    query HacktivityFeed($after: String, $program: [String]) {
      hacktivity: reports(
        filter: {
          reporter: [],
          disclosed_at__lt: "2099-01-01"
          program: $program
        }
        first: 25
        after: $after
        order_by: {field: disclosed_at, direction: DESC}
      ) {
        pageInfo { hasNextPage endCursor }
        nodes {
          id
          title
          disclosed_at
          severity { rating }
          weakness { name }
          team { handle name }
        }
      }
    }
    """

    # Fallback: use the simpler public endpoint
    simple_query = """
    query {
      reports(filter: {reporter: [], disclosed_at__lt: "2099-01-01"}, first: 25) {
        nodes {
          id title disclosed_at
          severity { rating }
          weakness { name }
          team { handle }
        }
        pageInfo { hasNextPage endCursor }
      }
    }
    """

    while len(reports) < limit:
        variables = {"after": cursor}
        if program:
            variables["program"] = [program]

        try:
            resp = requests.post(
                H1_WEB_GQL,
                headers=headers,
                json={"query": simple_query},
                timeout=15,
            )
        except requests.RequestException as e:
            print(f"[!] Hacktivity fetch error: {e}")
            break

        if not resp.ok:
            print(f"[!] Hacktivity returned {resp.status_code}")
            break

        data = resp.json()
        if "errors" in data:
            print(f"[!] GraphQL errors: {data['errors']}")
            break

        nodes = data.get("data", {}).get("reports", {}).get("nodes", [])
        page_info = data.get("data", {}).get("reports", {}).get("pageInfo", {})

        for node in nodes:
            if node.get("disclosed_at"):
                reports.append({
                    "source":      "hackerone_public",
                    "id":          node.get("id"),
                    "title":       node.get("title", ""),
                    "severity":    node.get("severity", {}).get("rating", "") if node.get("severity") else "",
                    "weakness":    node.get("weakness", {}).get("name", "") if node.get("weakness") else "",
                    "description": "",  # public feed doesn't include body
                    "impact":      "",
                    "program":     node.get("team", {}).get("handle", "") if node.get("team") else "",
                    "url":         f"https://hackerone.com/reports/{node.get('id')}",
                    "disclosed_at": node.get("disclosed_at", ""),
                })

        if not page_info.get("hasNextPage") or not nodes:
            break

        cursor = page_info.get("endCursor")
        time.sleep(0.5)

    print(f"[+] Fetched {len(reports)} public hacktivity reports")
    return reports[:limit]


# ---------------------------------------------------------------------------
# Source 3: GitHub writeup collections
# ---------------------------------------------------------------------------

def fetch_github_writeups(limit: int) -> list[dict]:
    """
    Parse awesome writeup repos from GitHub and extract report links + titles.
    No auth needed for public repos.
    """
    github_token = os.getenv("GITHUB_TOKEN", "")
    headers = {"User-Agent": "public-skills-builder"}
    if github_token:
        headers["Authorization"] = f"token {github_token}"

    reports = []
    print("[*] Fetching GitHub writeup collections...")

    for owner, repo, path in GITHUB_WRITEUP_REPOS:
        url = f"https://raw.githubusercontent.com/{owner}/{repo}/master/{path}"
        try:
            resp = requests.get(url, headers=headers, timeout=15)
            if not resp.ok:
                # try main branch
                resp = requests.get(
                    url.replace("/master/", "/main/"),
                    headers=headers, timeout=15
                )
            if not resp.ok:
                print(f"[!] Could not fetch {owner}/{repo}")
                continue
        except requests.RequestException:
            continue

        content = resp.text
        # Extract markdown links: [title](url)
        links = re.findall(r'\[([^\]]+)\]\((https?://[^\)]+)\)', content)

        for title, link_url in links:
            if len(reports) >= limit:
                break
            # Only keep writeup URLs (not repo links or docs)
            if any(kw in link_url.lower() for kw in [
                "medium.com", "infosec", "writeup", "hackerone.com/reports",
                "blog", "notion.so", "github.io", "portswigger", "bugcrowd"
            ]):
                vuln_class = classify_report(title, "")
                reports.append({
                    "source":      f"github:{owner}/{repo}",
                    "id":          re.sub(r'[^a-z0-9]', '-', title.lower())[:40],
                    "title":       title,
                    "severity":    "",
                    "weakness":    vuln_class,
                    "description": f"Public writeup: {title}",
                    "impact":      "",
                    "program":     "",
                    "url":         link_url,
                    "disclosed_at": "",
                })

        print(f"[+] {owner}/{repo}: {len(links)} links found")
        time.sleep(0.3)

    print(f"[+] Total GitHub writeups: {len(reports)}")
    return reports[:limit]


# ---------------------------------------------------------------------------
# Source 4: local JSONL corpus (already-scraped reports, e.g. hexbrain)
# ---------------------------------------------------------------------------

def _open_maybe_gzip(path: Path):
    """Open a .jsonl or .jsonl.gz file as text, transparently."""
    if path.suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8")
    return open(path, "r", encoding="utf-8")


def fetch_local_jsonl(path_str: str, limit: int) -> list[dict]:
    """Load pre-scraped disclosed reports from a local JSONL(.gz) corpus — one JSON
    object per line — and map them onto the record shape the rest of the tool uses.

    Built for the hexbrain corpus (fields: id, title, weakness, program, class_slug,
    summary, body, hackerone_url, disclosed, published), but any corpus works as long
    as it provides a title and some body text. Unlike the GitHub / h1-public sources,
    these records carry the full report body AND a real vuln label, so the generated
    skills are grounded in actual report text rather than titles alone.

    limit <= 0 means read the whole corpus (recommended for a full build)."""
    path = Path(path_str)
    if not path.exists():
        print(f"[!] Local corpus not found: {path}")
        return []

    print(f"[*] Loading local corpus {path.name} (limit={'all' if limit <= 0 else limit})...")
    reports: list[dict] = []
    skipped = 0
    with _open_maybe_gzip(path) as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            if limit > 0 and len(reports) >= limit:
                break
            try:
                d = json.loads(line)
            except json.JSONDecodeError:
                skipped += 1
                continue

            title = (d.get("title") or "").strip()
            # Prefer the full body; fall back to a real summary (hexbrain stores the
            # literal string "None" when absent, so guard against it).
            body = (d.get("body") or "").strip()
            summary = (d.get("summary") or "").strip()
            if summary.lower() == "none":
                summary = ""
            description = body or summary
            if not title and not description:
                skipped += 1
                continue

            # `weakness` is usually a string but can be a list in some corpora; the
            # keyword classifier needs a str, so normalise it.
            weakness = d.get("weakness") or d.get("class") or ""
            if isinstance(weakness, (list, tuple)):
                weakness = ", ".join(str(w) for w in weakness)
            weakness = str(weakness)

            slug = (d.get("class_slug") or "").strip().lower()
            # Use the corpus' own label where we trust it; otherwise leave it unset so
            # group_by_vuln keyword-classifies this record.
            vuln_class = LOCAL_CLASS_REMAP.get(slug)

            rec = {
                "source":       "local",
                "id":           str(d.get("id") or re.sub(r"[^a-z0-9]", "-", title.lower())[:40]),
                "title":        title,
                "severity":     d.get("severity") or "",          # hexbrain has no severity
                "weakness":     weakness,
                "description":  description,
                "impact":       d.get("impact") or "",
                "program":      d.get("program") or "",
                "url":          d.get("hackerone_url") or d.get("url") or "",
                "disclosed_at": d.get("disclosed") or d.get("published") or "",
            }
            if vuln_class:
                rec["vuln_class"] = vuln_class                     # honoured by group_by_vuln
            # Ranking signals (private keys, ignored by the generator): prefer the
            # highest-signal reports — most upvoted, then most recent — over whatever
            # order the corpus happens to be in (hexbrain is oldest-id-first).
            try:
                rec["_upvotes"] = int(str(d.get("upvotes") or "0").strip() or "0")
            except ValueError:
                rec["_upvotes"] = 0
            rec["_ts"] = str(d.get("published") or "")             # ISO8601 sorts lexically
            reports.append(rec)

    print(f"[+] Loaded {len(reports)} local reports" + (f" ({skipped} skipped)" if skipped else ""))
    return reports


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------

def classify_report(title: str, weakness: str) -> str:
    """Map a report to a vuln class based on title + weakness name."""
    text = (title + " " + weakness).lower()
    for vuln_class, keywords in VULN_KEYWORDS.items():
        if any(kw in text for kw in keywords):
            return vuln_class
    return "misc"


MAX_REPORTS_PER_SKILL = 30   # how many reports from each class are sent to the model


def rank_reports(reports: list[dict]) -> list[dict]:
    """Order a class' reports best-first so the top MAX_REPORTS_PER_SKILL sent to the
    model are the highest-signal ones: most upvoted, then most recent. Records with no
    ranking signals (non-local sources) keep their original order (stable sort)."""
    return sorted(reports, key=lambda r: (r.get("_upvotes", 0), r.get("_ts", "")), reverse=True)


def group_by_vuln(reports: list[dict]) -> dict[str, list[dict]]:
    """Group reports by vuln class. A specific title/weakness keyword wins (so a report
    that literally says "SSTI" or "race condition" is classed that way); otherwise a
    record's own corpus label (`vuln_class`, e.g. a hexbrain slug) is the fallback. Records
    with neither — non-local sources whose title matches nothing — land in `misc`."""
    groups: dict[str, list[dict]] = defaultdict(list)
    for r in reports:
        preset = r.get("vuln_class")                       # trusted corpus label, if any
        cls = classify_report(r["title"], r.get("weakness", ""))
        if cls == "misc" and preset:
            cls = preset
        r["vuln_class"] = cls
        groups[cls].append(r)
    return dict(groups)


# ---------------------------------------------------------------------------
# AI Skill Generation
# ---------------------------------------------------------------------------

SKILL_PROMPT = """You are a senior bug bounty hunter building a reusable hunting skill.

You will receive {count} public bug bounty reports about: **{vuln_class}**

Your job is to extract GENERALIZABLE hunting knowledge — NOT to summarize individual reports.

Write a DEEP, senior-level skill (aim for ~350-500 lines). Be concrete and specific throughout:
real endpoint shapes, real header/param names, runnable commands. Thin and generic is a failure.

Generate a hunting skill with these exact sections:

## Crown Jewel Targets
What makes this vuln class high-value? Where does it pay most? What asset types?

## Attack Surface Signals
How do you recognize this attack surface in the wild? (URL patterns, response headers, JS patterns, tech stack signals)

## Step-by-Step Hunting Methodology
Numbered steps. Specific. Actionable. What do you test first, second, third?

## Payload & Detection Patterns
Rich, multi-block code: several payload variants (and their bypass mutations), copy-pasteable
curl/grep commands, and tool invocations where relevant (Burp/Turbo Intruder, sqlmap, ffuf,
nuclei, jwt_tool, etc.). Where it clarifies the root cause, show the INSECURE code pattern vs the
SECURE fix side by side (e.g. unscoped ORM query vs. owner-scoped query). Label each block.

## Common Root Causes
Why do developers introduce this bug? What shortcuts/mistakes cause it?

## Bypass Techniques
How do defenders try to block this, and how do hunters bypass those defenses?

## Gate 0 Validation
3-question test to confirm this is real before writing the report:
1. What can the attacker DO right now?
2. What does the victim LOSE?
3. Can it be reproduced in 10 minutes from scratch?

## Real Impact Examples
2-3 attack scenarios drawn from the reports below that show actual business impact. When a
scenario is based on a specific report, cite that report's URL/ID (see Citation rules).

## Chains & Compositions (Senior Hunting)
This is the most important section — the real payout is chaining this bug to another primitive to
escalate severity. Give 5-6 FULLY ELABORATED, named chains. Format each as:

### Chain N — <short title: PrimitiveA + PrimitiveB → Combined Impact>
- **A.** First step — the exact request/primitive, with a concrete example endpoint/payload.
- **B.** Second step — how it composes; the concrete follow-up request.
- **C.** Result — the combined impact and why neither half alone is as severe.
- **Pivot:** the sibling skill this chain crosses into (exact name from: {siblings}).

Prefer chains evidenced in the reports below; cite report URLs/IDs where a chain reflects one.
After the chains, add an **Operator-level pattern** paragraph: the meta-lesson — the question a
senior hunter asks to FIND such a chain next time (e.g. "when you confirm a read-primitive at A,
immediately ask what state-change accepts the same identifier").

## Related Skills
A short bullet list cross-referencing the sibling skills above that most often combine with this
class, and the one-line reason each pairs with it. Use only names from: {siblings}

## Citation rules
- When you reference a specific disclosed report, cite the exact URL or report ID as it appears in
  the Reports section below (e.g. `https://hackerone.com/reports/12345`).
- NEVER invent a report number, a bounty/dollar amount, or a program name. Only state a bounty
  figure if it literally appears in a report's text. Unsure → describe the pattern without a number.

Reports:
{reports}

Write the skill in clean markdown. No preamble. Start directly with ## Crown Jewel Targets. Produce
the sections in the order listed above.
"""


# ---------------------------------------------------------------------------
# Platform-specific skills
#
# The corpus is labelled by vuln class, not by platform/framework, so there is no
# "platform" field to group on. Instead we mine each report's title+body for known
# platform fingerprints. Platform skills are knowledge-led technique catalogs (a
# per-stack cheat sheet of default endpoints, version fingerprints, and known CVEs,
# the same shape as the reference pack's hunt-laravel/hunt-springboot) — the matched
# corpus reports are handed to the model as real-world corroboration where they exist,
# not as the sole source. Signatures are deliberately broad; the prompt tells the model
# to lean on platform knowledge and use matches only to ground concrete examples.
# ---------------------------------------------------------------------------
PLATFORM_SIGNATURES: dict[str, list[str]] = {
    "laravel":    [r"\blaravel\b", r"_ignition", r"\btelescope\b", r"\bartisan\b",
                   r"xsrf-token", r"app_key", r"\bblade\b"],
    "springboot": [r"spring ?boot", r"\bactuator\b", r"whitelabel", r"spring4shell",
                   r"\bjolokia\b", r"heapdump", r"x-application-context", r"\bspel\b"],
    "saml":       [r"\bsaml\b", r"signature wrapping", r"\bxsw\b", r"saml assertion",
                   r"/saml/", r"\bacs url\b", r"\bscim\b"],
    "okta":       [r"\bokta\b", r"okta\.com", r"oktapreview"],
    "k8s":        [r"kubernetes", r"\bkubelet\b", r"kube-system", r"\bk8s\b",
                   r"\betcd\b", r":10250", r"kubeconfig"],
    "nextjs":     [r"next\.js", r"\bnextjs\b", r"_next/", r"getserversideprops",
                   r"server action", r"next-auth", r"x-middleware-subrequest"],
    "aspnet":     [r"asp\.net", r"viewstate", r"__viewstate", r"machinekey",
                   r"\.aspx\b", r"\btelerik\b", r"\.ashx\b"],
    "nodejs":     [r"node\.js", r"\bnodejs\b", r"\bexpress\b", r"prototype pollution",
                   r"\bnpm\b", r"\blodash\b", r"\bejs\b", r"child_process"],
    "sharepoint": [r"sharepoint", r"\bspo\b", r"_vti_bin", r"/_layouts/", r"\bowa\b"],
    "vmware":     [r"vmware", r"vcenter", r"vsphere", r"\besxi\b", r"vrealize", r"workspace one"],
    "m365-entra": [r"azure ad", r"\bentra\b", r"office ?365", r"\bo365\b", r"\bm365\b",
                   r"azuread", r"microsoft 365", r"onedrive", r"sharepoint online"],
    "enterprise-vpn": [r"pulse secure", r"fortinet", r"fortigate", r"\bcitrix\b", r"globalprotect",
                   r"ssl vpn", r"anyconnect", r"\bivanti\b", r"netscaler", r"\badc\b"],
}

PLATFORM_HUMAN: dict[str, str] = {
    "laravel": "Laravel", "springboot": "Spring Boot", "saml": "SAML / SSO",
    "okta": "Okta", "k8s": "Kubernetes & Docker", "nextjs": "Next.js", "aspnet": "ASP.NET",
    "nodejs": "Node.js", "sharepoint": "Microsoft SharePoint", "vmware": "VMware vSphere / vCenter",
    "m365-entra": "Microsoft 365 / Entra ID", "enterprise-vpn": "Enterprise SSL VPN appliances",
}


def match_platform_reports(reports: list[dict], platform: str) -> list[dict]:
    """Return the corpus reports whose title+body match a platform's fingerprints,
    ranked best-first. Used to ground a platform skill in real disclosures."""
    pats = [re.compile(p, re.I) for p in PLATFORM_SIGNATURES[platform]]
    hits = []
    for r in reports:
        hay = f"{r.get('title','')} {r.get('description','')}"
        if any(p.search(hay) for p in pats):
            hits.append(r)
    return rank_reports(hits)


# ---------------------------------------------------------------------------
# Workflow / support skills
#
# These are methodology, not vulnerability reports — "how to recon", "how to scope",
# "how to validate a finding", "how to write the report". The report corpus contains
# none of that, so they are authored from a curated brief plus the model's own
# knowledge (exactly how the reference pack's recon/scope/validate/report skills were
# made). They cite tools and techniques, never invented report numbers or bounties.
# ---------------------------------------------------------------------------
WORKFLOW_SPECS: dict[str, dict] = {
    "recon": {
        "desc": "Recon and attack-surface mapping methodology — subdomain enumeration, live-host "
                "discovery, content discovery, JS/API surface extraction, and prioritisation. Use "
                "at the start of an engagement to build the target map.",
        "brief": "A repeatable recon pipeline: passive sources (CT logs, DNS, archives), active "
                 "enumeration (subfinder/amass/dnsx/httpx), content discovery (ffuf/dirsearch), "
                 "JS and API surface mining, tech fingerprinting, and how to rank hosts so effort "
                 "goes where impact is. Emphasise scope-gating every discovered asset and turning "
                 "raw output into a prioritised target list.",
    },
    "scope": {
        "desc": "Mandatory pre-flight scope verification — confirm an asset is authorised BEFORE "
                "any request. Use before touching any host on a bug bounty or pentest engagement.",
        "brief": "A deterministic scope check: read the program's in-scope and out-of-scope rules, "
                 "resolve wildcards, verify asset ownership, respect excluded paths/rate limits, and "
                 "stop if authorisation is unclear. Stress that no discovery source (a cert, a "
                 "subdomain, a redirect) ever widens authorisation.",
    },
    "validate": {
        "desc": "Finding validation before writing any report — a gate that kills weak or N/A "
                "submissions. Use after a candidate finding, before report-writing.",
        "brief": "A validation gate: reproduce from scratch, confirm real (not theoretical) impact, "
                 "rule out known-noise/duplicate/out-of-scope, capture clean evidence, and assign a "
                 "defensible severity. Include a short pre-submission checklist and the common "
                 "reasons triage rejects a report.",
    },
    "report-writing": {
        "desc": "Submission-ready bug bounty report writing — structure, tone, CVSS, reproduction "
                "steps, and platform conventions (H1/Bugcrowd/Intigriti). Use when writing up a "
                "validated finding.",
        "brief": "How to write a report that triages fast: a clear title, summary, impact tied to "
                 "business risk, numbered reproduction steps, redacted evidence, remediation, and "
                 "severity. Cover tone (factual, no hype), evidence hygiene (redact cookies/tokens), "
                 "and per-platform format notes. Templates as code blocks.",
    },
    "methodology": {
        "desc": "Overall bug bounty hunting methodology — how the stages fit together (scope → "
                "recon → surface ranking → hunting → validation → report) and how to decide what to "
                "test next. Use to orient at the start of or when lost in an engagement.",
        "brief": "The end-to-end operating loop: pick a target, scope it, recon, rank the surface, "
                 "choose vuln classes by stack and feature, hunt depth-first on high-value features, "
                 "validate, report, and iterate. Emphasise feature-driven (not just technique-driven) "
                 "hunting and time management across a large scope.",
    },
    "offensive-osint": {
        "desc": "OSINT and external attack-surface reconnaissance for authorised engagements — "
                "people/infra/credential intelligence that seeds the technical recon. Use to profile "
                "an organisation before and alongside active recon.",
        "brief": "Authorised external OSINT: enumerate the org's domains/ASNs/cloud footprint, employees "
                 "and tech stack; hunt leaked secrets in public code, paste sites, and breach corpora; "
                 "map third parties and acquisitions. Concrete sources/tools, and strict scope/ethics "
                 "boundaries — intelligence only, never unauthorised access.",
    },
    "regression-hunting": {
        "desc": "Re-testing a previously-hunted target on a retainer/continuous program — diff what "
                "changed and hunt the new surface. Use when returning to a target you've seen before.",
        "brief": "A regression loop: snapshot prior recon, re-run discovery, diff for new/changed hosts, "
                 "endpoints, JS, and parameters, and focus hunting on the delta (new features, refactors, "
                 "reopened bugs). Emphasise that fresh surface on a mature target is where the bugs are.",
    },
    "evidence-hygiene": {
        "desc": "Evidence-capture and PoC-redaction discipline for submissions — what to capture, what "
                "to redact, and how to prove impact safely. Use while building a report's proof.",
        "brief": "Capture reproducible evidence while protecting people and systems: redact your own "
                 "cookies/tokens/keys and third-party PII, prefer benign markers over destructive "
                 "payloads, keep raw-but-private originals, and never run damaging actions on live "
                 "accounts. A redaction checklist and safe-PoC patterns.",
    },
    "exploit-research": {
        "desc": "Turning a scanner hit or a CVE into a scoped, working proof — the bridge from "
                "'something looks vulnerable' to a reproducible PoC. Use when escalating a lead.",
        "brief": "Methodically convert a lead into proof: fingerprint the exact version/config, find or "
                 "adapt the technique (advisory, patch diff, public PoC), build the minimal safe proof, "
                 "and bound blast radius. Emphasise reading patches/advisories and non-destructive "
                 "confirmation over blindly firing exploits.",
    },
    "web3-audit": {
        "desc": "Smart-contract and web3 security review methodology — the common bug classes and a "
                "review checklist. Use when the target includes on-chain contracts or a dApp.",
        "brief": "A contract-review loop over the high-value web3 bug classes: access-control and "
                 "privileged functions, reentrancy, arithmetic/accounting desync, oracle/price "
                 "manipulation, signature/replay, and upgradeability/proxy flaws. Tooling (static "
                 "analysis, forking tests), and how to frame on-chain funds-at-risk impact.",
    },
}

PLATFORM_PROMPT = """You are a senior bug bounty hunter writing a reusable, platform-specific hunting skill.

Target platform/framework: **{human}**

Write a technique catalog for hunting this specific stack. Lean on established, well-known
knowledge of {human}'s security surface (default/debug endpoints, version fingerprints, known CVEs
by their real identifiers, misconfigurations). You are given {count} real disclosed reports that
mention this platform — use them to ground concrete examples and cite them, but your coverage
should reflect the platform's full known attack surface, not only these reports.

Produce these exact sections:

## Fingerprinting {human}
How to confirm a target runs this stack — headers, cookies, error pages, paths, response quirks.

## Attack Surface & Default Endpoints
The stack-specific endpoints, files, and features worth probing (with paths).

## Known CVEs & Techniques
The notable, real CVEs and attack techniques for this stack. Use real CVE IDs only; if unsure of an
exact identifier, describe the technique without inventing a number.

## Step-by-Step Hunting Methodology
Numbered, specific, ordered: what to check first on this stack, second, third.

## Payloads & Probes
Concrete curl/HTTP probes and payloads as code blocks.

## Real Impact Examples
2-3 scenarios. When one is based on a provided report, cite its URL/ID (see Citation rules).

## Chains & Compositions (Senior Hunting)
5-6 fully elaborated, named escalation chains specific to this stack. Format each as a `### Chain N
— <title>` with step **A./B./C.** (concrete endpoints/requests) and the combined impact, then a
**Pivot:** line naming the sibling skill to cross into (exact names from this list): {siblings}
End with an **Operator-level pattern** paragraph — the meta-lesson for finding such chains on this
stack next time.

## Related Skills
Cross-reference the sibling skills above that pair with this platform, one line each. Use only names
from: {siblings}

## Citation rules
- Cite a provided report only by the exact URL/ID shown in the Reports section.
- NEVER invent a report number, bounty/dollar amount, program name, or CVE identifier.

Reports mentioning {human}:
{reports}

Write clean markdown. No preamble. Start directly with ## Fingerprinting {human}.
"""

WORKFLOW_PROMPT = """You are a senior bug bounty hunter writing a reusable workflow/methodology skill
(not a vulnerability-class skill). This is hand-crafted process knowledge, not derived from any
report corpus.

Skill: **{name}**

What it must cover:
{brief}

Write a practical, actionable skill an operator can follow. Use concrete tool names, commands, and
checklists as code blocks where useful. Organise it with clear ## sections that fit THIS skill (you
choose the headings — it is a process guide, not a vuln template). Keep it general across targets.

## Citation rules
- You may name real, well-known tools and techniques.
- NEVER invent a disclosed-report number, a bounty/dollar amount, or a specific program name.

Where this process hands off to vulnerability-hunting skills, you may reference them by name from
this list (exact names): {siblings}

Write clean markdown. No preamble. Start directly with the first ## section.
"""


def _complete(client: anthropic.Anthropic, prompt: str) -> str | None:
    """Single Claude completion with retry/backoff. Returns the text, or None on failure."""
    for attempt in range(3):
        try:
            msg = client.messages.create(
                model="claude-sonnet-4-6",
                max_tokens=16000,
                messages=[{"role": "user", "content": prompt}],
            )
            return msg.content[0].text
        except anthropic.RateLimitError:
            wait = 30 * (attempt + 1)
            print(f"[*] Rate limited, waiting {wait}s...")
            time.sleep(wait)
        except anthropic.APIError as e:
            print(f"[!] Claude API error: {e}")
            break
    return None


def generate_platform_skill(client: anthropic.Anthropic, platform: str, reports: list[dict],
                            siblings: list[str] | None = None) -> str:
    """Generate a platform-specific technique-catalog skill, grounded in matched reports."""
    report_text = ""
    for i, r in enumerate(reports[:MAX_REPORTS_PER_SKILL], 1):
        report_text += f"\n### Report {i}: {r['title']}\n"
        for k, lbl in (("weakness", "Weakness"), ("program", "Program"), ("url", "URL")):
            if r.get(k):
                report_text += f"{lbl}: {r[k]}\n"
        if r.get("description") and len(r["description"]) > 50:
            report_text += f"Description:\n{r['description'][:1800]}\n"
    if not report_text:
        report_text = "(no corpus reports matched this platform — rely on platform knowledge)"
    sib = ", ".join(sorted(siblings)) if siblings else "(no sibling skills available)"
    prompt = PLATFORM_PROMPT.format(human=PLATFORM_HUMAN.get(platform, platform),
                                    count=len(reports), reports=report_text, siblings=sib)
    return _complete(client, prompt) or f"# {platform}\n\n*Generation failed. Try again.*\n"


def generate_workflow_skill(client: anthropic.Anthropic, name: str,
                            siblings: list[str] | None = None) -> str:
    """Generate a workflow/methodology skill from its curated brief (no corpus grounding)."""
    sib = ", ".join(sorted(siblings)) if siblings else "(no sibling skills available)"
    prompt = WORKFLOW_PROMPT.format(name=name, brief=WORKFLOW_SPECS[name]["brief"], siblings=sib)
    return _complete(client, prompt) or f"# {name}\n\n*Generation failed. Try again.*\n"


def generate_skill(client: anthropic.Anthropic, vuln_class: str, reports: list[dict],
                   siblings: list[str] | None = None) -> str:
    """Send grouped reports to Claude and get a skill file back. `siblings` are the other
    skills being generated (as `hunt-<class>`), offered to the model for cross-referencing
    chains — so the pack interlinks like a real skill library instead of standing alone."""

    # Build report summaries (no PII/URLs redacted for public reports)
    report_text = ""
    for i, r in enumerate(reports[:MAX_REPORTS_PER_SKILL], 1):  # cap per skill
        report_text += f"\n### Report {i}: {r['title']}\n"
        if r.get("severity"):
            report_text += f"Severity: {r['severity']}\n"
        if r.get("weakness"):
            report_text += f"Weakness: {r['weakness']}\n"
        if r.get("program"):
            report_text += f"Program: {r['program']}\n"
        if r.get("url"):
            report_text += f"URL: {r['url']}\n"
        if r.get("description") and len(r["description"]) > 50:
            desc = r["description"][:2000]
            report_text += f"Description:\n{desc}\n"
        if r.get("impact") and len(r["impact"]) > 20:
            report_text += f"Impact: {r['impact'][:500]}\n"
        report_text += "\n"

    sib = ", ".join(sorted(siblings)) if siblings else "(no sibling skills available)"
    prompt = SKILL_PROMPT.format(
        vuln_class=vuln_class.replace("-", " ").upper(),
        count=len(reports),
        reports=report_text,
        siblings=sib,
    )

    return _complete(client, prompt) or f"# {vuln_class}\n\n*Generation failed. Try again.*\n"


def write_skill_file(out_dir: Path, vuln_class: str, content: str, report_count: int,
                     sources: list[str], analyzed: int | None = None,
                     programs: list[str] | None = None, *, kind: str = "vuln",
                     prefix: str = "hunt-", description: str | None = None):
    """Write a skill as `<out_dir>/<prefix><name>/SKILL.md` (the Claude Code plugin layout, so
    the pack is drop-in installable). `kind` selects the frontmatter description style:
    "vuln" (default), "platform" (a per-stack technique catalog), or "workflow" (methodology,
    which passes its own `description`). `analyzed` is how many reports were sent to the model;
    `programs` are the top programs seen, folded into the description so it triggers on names."""
    name = vuln_class.lower().replace(" ", "-").replace("_", "-")
    analyzed = report_count if analyzed is None else min(analyzed, report_count)
    built_from = (f"the top {analyzed} of {report_count}" if analyzed < report_count
                  else f"{report_count}")
    human = vuln_class.replace('-', ' ')
    prog_bit = f" Seen on {', '.join(programs[:4])}." if programs else ""

    if description is None:
        if kind == "platform":
            phuman = PLATFORM_HUMAN.get(vuln_class, human)
            grounded = (f" Grounded in {built_from} real disclosed reports." if report_count
                        else "")
            description = (
                f"Hunting skill for {phuman} — platform-specific attack surface, default/debug "
                f"endpoints, version fingerprints, and known CVEs.{grounded}{prog_bit} "
                f"Use when the target runs {phuman}."
            )[:300]
        else:  # vuln
            description = (
                f"Hunting skill for {human} vulnerabilities, built from {built_from} public bug "
                f"bounty reports with real payloads, chains, and bypasses.{prog_bit} "
                f"Use when hunting {human} on any target."
            )[:300]

    fm_lines = [
        "---",
        f"name: {prefix}{name}",
        f"description: {description}",
        f"sources: {', '.join(sorted(set(sources)))}",
    ]
    # Report counts only make sense for corpus-grounded skills.
    if kind != "workflow":
        fm_lines += [f"report_count: {report_count}", f"analyzed: {analyzed}"]
    frontmatter = "\n".join(fm_lines) + "\n---\n\n"

    skill_dir = out_dir / f"{prefix}{name}"
    skill_dir.mkdir(parents=True, exist_ok=True)
    filepath = skill_dir / "SKILL.md"
    filepath.write_text(frontmatter + content, encoding="utf-8")
    rel = f"{skill_dir.name}/SKILL.md"
    extra = f" ({report_count} reports)" if kind != "workflow" else ""
    print(f"[+] Written: {rel}{extra}")
    return filepath


def _read_frontmatter(path: Path) -> dict:
    """Minimal YAML-ish frontmatter reader (name/description/sources/report_count)."""
    out: dict = {}
    text = path.read_text(encoding="utf-8")
    if not text.startswith("---"):
        return out
    block = text.split("---", 2)[1]
    for line in block.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def rebuild_index_from_disk(out_dir: Path):
    """Rebuild README.md by scanning every skill directory on disk, so an opt-in run (a
    single platform, a subset of workflow skills) never clobbers skills written by an
    earlier run. This replaces the previous behaviour where each run overwrote the index
    with only its own skills."""
    skills = []
    for sub in sorted(out_dir.iterdir()):
        md = sub / "SKILL.md"
        if not (sub.is_dir() and md.exists()):
            continue
        fm = _read_frontmatter(md)
        name = fm.get("name", sub.name)
        try:
            count = int(fm.get("report_count", "0"))
        except ValueError:
            count = 0
        kind = ("workflow" if "report_count" not in fm
                else "platform" if name.startswith("hunt-") and name[5:] in PLATFORM_SIGNATURES
                else "vuln")
        skills.append({"name": name, "file": f"{sub.name}/SKILL.md",
                       "count": count, "sources": fm.get("sources", ""), "kind": kind})

    order = {"vuln": 0, "platform": 1, "workflow": 2}
    lines = [
        "# Public Bug Bounty Skills",
        "",
        f"{len(skills)} skills: "
        f"{sum(k['kind']=='vuln' for k in skills)} vuln-class, "
        f"{sum(k['kind']=='platform' for k in skills)} platform-specific, "
        f"{sum(k['kind']=='workflow' for k in skills)} workflow.",
        "",
    ]
    for grp, head in (("vuln", "Vulnerability-class skills"),
                      ("platform", "Platform-specific skills"),
                      ("workflow", "Workflow / methodology skills")):
        rows = [s for s in skills if s["kind"] == grp]
        if not rows:
            continue
        lines += [f"## {head}", "", "| Skill | Reports | Sources |", "|-------|---------|---------|"]
        key = (lambda x: -x["count"]) if grp != "workflow" else (lambda x: x["name"])
        for s in sorted(rows, key=key):
            cnt = "—" if grp == "workflow" else s["count"]
            lines.append(f"| [{s['name']}]({s['file']}) | {cnt} | {s['sources']} |")
        lines.append("")

    lines += [
        "## Usage with Claude Code",
        "Each skill is a `<name>/SKILL.md` directory — copy the ones you want into your",
        "project's `.claude/skills/` (or a plugin's `skills/`) and Claude Code loads them by name.",
        "```bash",
        "cp -r skills/hunt-idor ~/myproject/.claude/skills/",
        "cat skills/recon/SKILL.md",
        "```",
    ]
    (out_dir / "README.md").write_text("\n".join(lines), encoding="utf-8")
    print(f"[+] Index rebuilt from disk: {out_dir}/README.md ({len(skills)} skills)")


def write_index(out_dir: Path, skills: list[dict]):
    """Write a README index of all generated skills."""
    lines = [
        "# Public Bug Bounty Skills",
        "",
        f"Generated from {sum(s['count'] for s in skills)} public reports across {len(skills)} vulnerability classes.",
        "",
        "| Skill | Reports | Sources |",
        "|-------|---------|---------|",
    ]
    for s in sorted(skills, key=lambda x: -x["count"]):
        lines.append(f"| [{s['name']}]({s['file']}) | {s['count']} | {s['sources']} |")

    lines += [
        "",
        "## Usage with Claude Code",
        "Each skill is a `hunt-<class>/SKILL.md` directory — copy the ones you want into your",
        "project's `.claude/skills/` (or a plugin's `skills/`) and Claude Code loads them by name.",
        "```bash",
        "# Install a skill into a project",
        "cp -r skills/hunt-idor ~/myproject/.claude/skills/",
        "",
        "# Or read one directly",
        "cat skills/hunt-ssrf/SKILL.md",
        "```",
    ]

    (out_dir / "README.md").write_text("\n".join(lines), encoding="utf-8")
    print(f"[+] Index written: {out_dir}/README.md")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def parse_args():
    p = argparse.ArgumentParser(
        description="Build Claude AI hunting skills from public bug bounty reports",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""
        Examples:
          # Fetch from all sources, generate all vuln class skills
          python public_skills_builder.py

          # Only HackerOne public feed, only IDOR + SSRF
          python public_skills_builder.py --source h1 --vuln-type idor ssrf

          # Specific program
          python public_skills_builder.py --source h1 --program shopify --limit 200

          # GitHub writeups only
          python public_skills_builder.py --source github --limit 100
        """),
    )
    p.add_argument("--source",
                   choices=["h1", "h1-public", "github", "local", "platform", "workflow", "all"],
                   default="all")
    p.add_argument("--file", help="Path to a local JSONL(.gz) corpus (required for --source local "
                                  "and --source platform), e.g. ../Ares/data/hexbrain/reports.jsonl.gz")
    p.add_argument("--program", help="H1 program handle (e.g. shopify, hackerone)")
    p.add_argument("--vuln-type", nargs="+", choices=list(VULN_KEYWORDS.keys()),
                   help="Only generate skills for these vuln classes")
    p.add_argument("--platform", nargs="+", choices=list(PLATFORM_SIGNATURES.keys()),
                   help="With --source platform: only these platforms (default: all)")
    p.add_argument("--workflow", nargs="+", choices=list(WORKFLOW_SPECS.keys()),
                   help="With --source workflow: only these workflow skills (default: all)")
    p.add_argument("--limit", type=int, default=500,
                   help="Max reports to fetch (default: 500; use 0 for the whole local corpus)")
    p.add_argument("--out", default="skills", help="Output directory (default: skills/)")
    p.add_argument("--min-reports", type=int, default=3,
                   help="Min reports per class to generate a skill (default: 3)")
    p.add_argument("--keep-misc", action="store_true",
                   help="Also generate a skill for the unclassified 'misc' bucket (off by default)")
    return p.parse_args()


def load_env():
    """Load .env file if present."""
    env_file = Path(".env")
    if env_file.exists():
        for line in env_file.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def main():
    load_env()
    args = parse_args()

    anthropic_key = os.getenv("ANTHROPIC_API_KEY")
    if not anthropic_key:
        print("[!] Set ANTHROPIC_API_KEY in .env or environment")
        sys.exit(1)

    if args.source in ("local", "platform") and not args.file:
        print(f"[!] --source {args.source} requires --file <path-to-corpus.jsonl[.gz]>")
        sys.exit(1)

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    client = anthropic.Anthropic(api_key=anthropic_key)

    # --- Platform-specific skills: mine the corpus for per-stack matches ---
    if args.source == "platform":
        corpus = fetch_local_jsonl(args.file, args.limit)
        wanted = args.platform or list(PLATFORM_SIGNATURES.keys())
        sibling_names = sorted(f"hunt-{c}" for c in VULN_KEYWORDS)
        for plat in wanted:
            matches = match_platform_reports(corpus, plat)
            print(f"\n[*] Generating platform skill: {plat} "
                  f"({len(matches)} matched reports)...")
            content = generate_platform_skill(client, plat, matches, sibling_names)
            prog_counts = defaultdict(int)
            for r in matches[:MAX_REPORTS_PER_SKILL]:
                if r.get("program"):
                    prog_counts[r["program"]] += 1
            top = [p for p, _ in sorted(prog_counts.items(), key=lambda x: -x[1])]
            write_skill_file(out_dir, plat, content, len(matches),
                             ["local"] if matches else ["knowledge"],
                             min(MAX_REPORTS_PER_SKILL, len(matches)) or None,
                             top, kind="platform")
            time.sleep(1)
        rebuild_index_from_disk(out_dir)
        return

    # --- Workflow / methodology skills: authored from curated briefs, no corpus ---
    if args.source == "workflow":
        wanted = args.workflow or list(WORKFLOW_SPECS.keys())
        sibling_names = sorted(f"hunt-{c}" for c in VULN_KEYWORDS)
        for name in wanted:
            print(f"\n[*] Generating workflow skill: {name}...")
            content = generate_workflow_skill(client, name, sibling_names)
            write_skill_file(out_dir, name, content, 0, ["knowledge"],
                             kind="workflow", prefix="",
                             description=WORKFLOW_SPECS[name]["desc"])
            time.sleep(1)
        rebuild_index_from_disk(out_dir)
        return

    # --- Fetch reports ---
    all_reports: list[dict] = []

    try:
        # Local corpus is opt-in only (never part of "all"): it needs an explicit --file.
        if args.source == "local":
            all_reports += fetch_local_jsonl(args.file, args.limit)

        if args.source in ("h1", "all"):
            h1_key = os.getenv("H1_API_KEY", "")
            if h1_key:
                all_reports += fetch_h1_disclosed(h1_key, args.program, args.limit)
            else:
                print("[!] H1_API_KEY not set — skipping private H1 reports")

        if args.source in ("h1-public", "all"):
            all_reports += fetch_h1_hacktivity(args.limit, args.program)

        if args.source in ("github", "all"):
            all_reports += fetch_github_writeups(args.limit // 2)

    except KeyboardInterrupt:
        print("\n[*] Interrupted during fetch. Proceeding with collected reports...")

    if not all_reports:
        print("[!] No reports collected. Check your API keys and source settings.")
        sys.exit(1)

    print(f"\n[*] Total reports collected: {len(all_reports)}")

    # --- Group by vuln class ---
    groups = group_by_vuln(all_reports)

    # `misc` is the catch-all for reports that match no class — an unfocused bucket, so
    # it is skipped by default (--keep-misc to generate it anyway).
    if "misc" in groups and not args.keep_misc:
        print(f"[~] Skipping misc ({len(groups['misc'])} unclassified reports; --keep-misc to include)")
        groups.pop("misc")

    if args.vuln_type:
        groups = {k: v for k, v in groups.items() if k in args.vuln_type}

    print(f"[*] Vuln classes found: {', '.join(f'{k}({len(v)})' for k, v in sorted(groups.items(), key=lambda x: -len(x[1])))}")

    # Classes that will actually produce a skill — offered to each generation as the set of
    # sibling skills it may cross-reference in its chains.
    eligible = [c for c, rs in groups.items() if len(rs) >= args.min_reports]
    sibling_names = sorted(f"hunt-{c}" for c in eligible)

    # --- Generate skills ---
    skills_written = []
    try:
        for vuln_class, reports in sorted(groups.items(), key=lambda x: -len(x[1])):
            if len(reports) < args.min_reports:
                print(f"[~] Skipping {vuln_class} ({len(reports)} reports < min {args.min_reports})")
                continue

            # Send the highest-signal reports (most upvoted, most recent), not whatever
            # order the corpus is in.
            reports = rank_reports(reports)
            analyzed = min(MAX_REPORTS_PER_SKILL, len(reports))
            siblings = [s for s in sibling_names if s != f"hunt-{vuln_class}"]
            # Top programs among the analyzed reports, for a concrete description.
            prog_counts = defaultdict(int)
            for r in reports[:analyzed]:
                if r.get("program"):
                    prog_counts[r["program"]] += 1
            top_programs = [p for p, _ in sorted(prog_counts.items(), key=lambda x: -x[1])]

            print(f"\n[*] Generating skill: {vuln_class} "
                  f"(top {analyzed} of {len(reports)} reports)...")
            content = generate_skill(client, vuln_class, reports, siblings)

            sources = list(set(r["source"].split(":")[0] for r in reports))
            filepath = write_skill_file(out_dir, vuln_class, content, len(reports), sources,
                                        analyzed, top_programs)

            skills_written.append({
                "name":    f"hunt-{vuln_class}",
                "file":    f"{filepath.parent.name}/{filepath.name}",
                "count":   len(reports),
                "sources": ", ".join(sorted(set(sources))),
            })
            time.sleep(1)  # be nice to the API

    except KeyboardInterrupt:
        print("\n[*] Interrupted. Saving index for skills generated so far...")

    if skills_written:
        rebuild_index_from_disk(out_dir)
        print(f"\n[+] Done. {len(skills_written)} skills written to {out_dir}/")
    else:
        print("[!] No skills generated.")


if __name__ == "__main__":
    main()
