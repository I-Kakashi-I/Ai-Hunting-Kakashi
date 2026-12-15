# Disclosed-Report Feed Sources

Sources worth polling for disclosed bug bounty reports and advisories to mine into
`writeups/raw/` → `writeups/processed/`. `scripts/fetch.py` (built separately) is the intended
consumer of this list — each entry below documents the intent/config a fetcher implementation
would need, even though the fetcher itself isn't built yet.

## 1. HackerOne Hacktivity
- URL: `https://hackerone.com/hacktivity`
- Public GraphQL-backed feed of disclosed reports across all participating programs.
- `fetch.py` intent: poll the Hacktivity GraphQL endpoint on a schedule, filter by
  `latest_disclosable_activity_at` since last run, paginate via cursor, and dump each disclosed
  report's full detail JSON to `writeups/raw/hackerone/<report_id>.json`.

## 2. Bugcrowd Disclosed Reports
- URL: `https://bugcrowd.com/disclosures`
- Public disclosure crowd-stream, searchable by program and vulnerability type.
- `fetch.py` intent: scrape/paginate the disclosures listing, follow each report's permalink, and
  save the rendered report body + metadata (program, VRT category, reward tier) to
  `writeups/raw/bugcrowd/<slug>.html` plus a sidecar `.meta.json`.

## 3. Intigriti Hall of Fame / Public Disclosures
- URL: `https://www.intigriti.com/researchers/hall-of-fame` and per-program disclosure pages
- Less centralized than H1/Bugcrowd — disclosures are often linked out to researcher blogs.
- `fetch.py` intent: treat this as a link-aggregator source — scrape the hall-of-fame listing for
  outbound writeup URLs, then fetch each individually and tag with `source: intigriti-linked`.

## 4. Google Bug Hunters Blog
- URL: `https://bughunters.google.com/blog`
- Official write-ups of notable VRP submissions, often with deep technical detail on novel classes.
- `fetch.py` intent: RSS/Atom-style poll of the blog index, diff against last-seen post list,
  fetch new posts to `writeups/raw/google-bughunters/<post-slug>.md`.

## 5. Synack Red Team Disclosures / Blog
- URL: `https://www.synack.com/blog/`
- Occasional deep-dive writeups from Synack researchers on red-team findings.
- `fetch.py` intent: same RSS/blog-diff pattern as Google's feed; lower volume, poll less
  frequently (weekly vs daily).

## 6. Zero Day Initiative (ZDI) Advisories
- URL: `https://www.zerodayinitiative.com/advisories/published/`
- Vendor-agnostic vulnerability advisories, heavy on enterprise software/appliance CVEs — useful
  for the `enterprise-vpn-attack`, `cloud-iam-deep`, and CVE-knowledge corners of this project.
- `fetch.py` intent: poll the published-advisories listing page, diff by ZDI-ID, store each
  advisory's full text + CVSS + affected-product metadata to `writeups/raw/zdi/<zdi-id>.json`.

## 7. PortSwigger Research Blog
- URL: `https://portswigger.net/research`
- Source of most novel web attack classes used across this project's skills (cache poisoning,
  HTTP smuggling, request desync research in particular).
- `fetch.py` intent: blog-diff poll; tag posts with inferred vuln-class id(s) from title/keyword
  match against the 20-class taxonomy for easier cross-referencing in `writeups/processed/`.

## 8. CVE/NVD + GitHub Security Advisories (GHSA)
- URLs: `https://nvd.nist.gov/vuln/data-feeds`, `https://github.com/advisories`
- Not narrative writeups, but structured vulnerability data worth correlating against — useful
  when a target's stack/dependency list is known (`cve-scanner`, `osv-ui` skills already cover the
  live-scanning side; this feed is for building the offline knowledge base).
- `fetch.py` intent: pull the JSON feeds on a schedule, store structured records under
  `writeups/raw/cve/<cve-id>.json` rather than prose, and let the indexer cross-link them to
  narrative writeups that reference the same CVE.

## 9. Curated Writeup Catalogs (GitHub "awesome" lists)

Community-maintained catalogs that each curate hundreds of outbound writeup URLs,
grouped by vuln class. Treat each catalog as a **meta-feed**: the consumer
(`scripts/ingest_curated_list.py`) pulls the raw README, parses `[title](url)`
links under H2/H3 section headings, and writes one atomic sidecar per link into
`writeups/raw/<source-slug>/<entry-slug>.md` with frontmatter
(`title, source, url, category, date`). `step_process` and `step_index` then
pick them up exactly like native entries.

### 9a. Awesome Bug Bounty Writeups
- URL: `https://github.com/devanshbatham/Awesome-Bugbounty-Writeups`
- Raw README: `https://raw.githubusercontent.com/devanshbatham/Awesome-Bugbounty-Writeups/main/README.md`
- Categories (section headings): Cross-Site Scripting (XSS), Cross-Site Request Forgery (CSRF),
  Clickjacking, Remote Code Execution (RCE), Server Side Request Forgery (SSRF),
  Insecure Direct Object Reference (IDOR), SQL Injection, Authentication-related,
  Open Redirects, Hall of Fame, Subdomain Takeover, Account Takeover, 2FA/OTP, Cache Poisoning,
  HTTP Request Smuggling, OAuth, WAF Bypass, business-logic, misc.
- ingest: `python scripts/ingest_curated_list.py devanshbatham/Awesome-Bugbounty-Writeups`
- Source-slug for raw dir: `awesome-bugbounty-writeups`.

### 9b. ngalongc/bug-bounty-reference
- URL: `https://github.com/ngalongc/bug-bounty-reference`
- Raw README: `https://raw.githubusercontent.com/ngalongc/bug-bounty-reference/master/Readme.md`
- One of the original curated lists; heavy on XSS / CSRF / SSRF / RCE classics with per-class ordering.
- ingest: `python scripts/ingest_curated_list.py ngalongc/bug-bounty-reference --readme Readme.md`
- Source-slug: `ngalongc-bug-bounty-reference`.

### 9c. pentester-land/list-of-bug-bounty-tips
- URL: `https://github.com/pentester-land/list-of-bug-bounty-tips`
- Raw README: `https://raw.githubusercontent.com/pentester-land/list-of-bug-bounty-tips/master/README.md`
- Not writeups per se — a catalog of tips/techniques, which `step_process` will tag as `category=technique`
  and distinguish from prose writeups. Still high-value for the methodology/pattern layer.
- Source-slug: `pentester-land-tips`.

### 9d. djadmin/awesome-bug-bounty
- URL: `https://github.com/djadmin/awesome-bug-bounty`
- Raw README: `https://raw.githubusercontent.com/djadmin/awesome-bug-bounty/master/README.md`
- Mixed: links to platform rules, reading, tools, AND writeups. The ingest script separates
  the writeup section only (heading match: "Write-ups", "Writeups", "Blogs").
- Source-slug: `djadmin-awesome-bug-bounty`.

### 9e. KathanP19/HowToHunt
- URL: `https://github.com/KathanP19/HowToHunt`
- Methodology corpus (per-vuln-class markdown files under `Methodology_and_Resources/`). Each
  file is itself a mini-writeup. The ingest script recurses one level: pulls `Methodology_and_Resources/*.md`
  via GitHub REST `/contents/` and saves each as an atomic entry.
- ingest (special mode): `python scripts/ingest_curated_list.py KathanP19/HowToHunt --mode github-dir --dir Methodology_and_Resources`
- Source-slug: `kathanp19-howtohunt`.

### 9f. nahamsec/Resources-for-Beginner-Bug-Bounty-Hunters
- URL: `https://github.com/nahamsec/Resources-for-Beginner-Bug-Bounty-Hunters`
- Raw README: `https://raw.githubusercontent.com/nahamsec/Resources-for-Beginner-Bug-Bounty-Hunters/master/README.md`
- Section "Writeups & Articles" is the useful slice; rest is tooling (filterable by the ingest script's
  `--sections` flag).
- Source-slug: `nahamsec-beginner-resources`.

### 9g. swisskyrepo/PayloadsAllTheThings
- URL: `https://github.com/swisskyrepo/PayloadsAllTheThings`
- NOT a writeup list — per-class payload corpora with embedded references. Ingested as
  `source-slug: payloadsallthethings` with `category=payloads`; feeds `memory/patterns.md` rather
  than `writeups/processed/` (the ingest script writes to `writeups/raw/payloadsallthethings/<class>.md`
  and `step_learn` hands it to the patterns extractor).
- ingest: `python scripts/ingest_curated_list.py swisskyrepo/PayloadsAllTheThings --mode github-dir --dir .`

### Rate-limit note
Unauthenticated GitHub API: 60 req/hour. The ingest script auto-respects this by:
1. Preferring `raw.githubusercontent.com` for README fetches (no API quota).
2. For `--mode github-dir`, using the `/contents/` API once per dir and then raw-fetching each file.
3. Batching + checkpointing per source so a 403 mid-run just resumes.
Set `GITHUB_TOKEN` env var for a 5000/hour rate limit if ingesting all catalogs at once.
