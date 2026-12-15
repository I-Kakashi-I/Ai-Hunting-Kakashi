# Symfony — tech-stack vuln knowledge base

> Distilled 2026-11-09 from skills2 corpus + writeups corpus. Reference material only —
> NOT a confirmed finding. Promote any specific instance through the normal Exploitability
> Gate (AGENTS.md §10) before reporting.

## Fingerprinting

**Strong indicators:**
- `/.env` contains `APP_ENV` + a Symfony-shaped `DATABASE_URL`
- `/_profiler` or `/_wdt` present (Symfony Web Debug Toolbar)
- Response header `X-Debug-Token` or `X-Debug-Token-Link`
- `/config/services.yaml` or `/app/config/parameters.yml` exposed

**Weak/noisy alone:** generic `/.env`, generic `/api` (also hit by Laravel, which shares `.env`/PHP conventions — Symfony powers Drupal/Magento extensions too, so confirm with profiler/debug-toolbar markers, not `.env` alone).

## Testing Checklist

1. Confirm Symfony vs Laravel/other PHP — both use `.env`; Symfony's additionally has `/_profiler`, `/_wdt`, `/app_dev.php`.
2. Probe profiler/debug paths listed below with `APP_ENV` both guessed as `dev` and `prod` — profiler should be dev-only; its presence in what looks like a prod deployment is the finding.
3. Determine version via `/composer.json` `symfony/symfony` constraint, if exposed.
4. Check `/_fragment`, `/_internal`, `/_proxy` — internal Symfony subrequest routes that should never be directly reachable from the internet.
5. Try the `secret_fragment` technique (see Technique Library) if `/_fragment` is reachable.

## Technique / Payload Library

**Sensitive-data disclosure paths (try all):**
```
/_profiler
/app_dev.php/_profiler
/app_dev.php
/_profiler/empty/search/results?limit=10
/app_dev.php/_profiler/
/app_dev.php/_profiler/phpinfo
/app_dev.php/_profiler/open?file=app/config/parameters.yml
/app/config/config_test.yml
/_fragment
/_internal
/_proxy
```

- **`_profiler/open?file=...`** — if the profiler is reachable, this endpoint can directly disclose config file contents (`parameters.yml` historically carried DB creds and the app secret).
- **Secret-fragment exploit chain**: if `APP_SECRET` is known/leaked (via `.env` or the profiler) and ESI/`_fragment` subrequests are reachable, `_fragment` signature forgery → RCE via Symfony's fragment-rendering mechanism. Tooling: `ambionics/symfony-exploits` (GitHub). Deep technical writeup: ambionics "Symfony secret fragment" blog post (archived — see Sources).
- **RCE research**: `bxrowski0x` "3 Symfony RCE — a peek behind the curtain" (Medium) walks three distinct Symfony RCE primitives; `Synacktiv/eos` is a companion exploitation tool for Symfony security issues.
- **Nuclei templates**: 4 Symfony-specific templates bundled in the source corpus (`Hacking Symfony/template_1.yaml` through `template_4.yaml`) — run these against any confirmed Symfony target.
- **Wordlist**: `OneListForAll/dict/symphony_long.txt` (note: filename typo "symphony" is intentional, not a mistake to fix elsewhere).

## Known CVEs (high-signal sample)

- No CVE with a direct technology-tag match in the local `cve-knowledge/` corpus for Symfony specifically — Symfony vulnerabilities in this corpus come from the RCE research links above (secret-fragment, the 3-RCE Medium writeup) rather than a tracked CVE ID. Check the Symfony Security Advisories feed directly (symfony.com/security/advisories) for the target's detected version when fingerprinted.

## Known False-Positive Patterns

- Profiler 404 in what looks like production does NOT disprove Symfony — profiler is gated by `APP_ENV`, absence is expected/correct behavior, not evidence of a different framework.
- `/.env` returning 200 with an empty body or template placeholders (`APP_ENV=###` unexpanded) is not a secret leak — confirm real `DATABASE_URL`/`APP_SECRET` values are present before treating as a finding.
- Generic `/api` alone proves nothing — Symfony's API Platform convention (`/api/platform`) is a stronger signal.
- `/.git/` existing doesn't confirm Symfony either way — treat as an independent source-leak finding (see `source-code-leak.md`).

## Evidence Requirements

- Raw response from the profiler path showing actual config/secret content (not a generic 404/403 page).
- For the secret-fragment RCE chain: full exploit chain — leaked `APP_SECRET` + working `_fragment` forged request + proof of code execution or clear side-effect.

## Related Writeups

- No dedicated Symfony writeup found in `writeups/processed/` as of 2026-11-09.

## Sources

- skills2: `Hacking Symfony/Symfony.md`, `Hacking Symfony/template_1.yaml`..`template_4.yaml`, `enriched-security-skills/symfony/SKILL.md`
- External tools referenced: `github.com/ambionics/symfony-exploits`, `github.com/Synacktiv/eos`
- `hackerone-knowledge/references/report-taxonomy.md`
