# Cloud / Infra Misconfiguration (S3, GCS, Blob, Serverless, Admin Panels) — vuln-class knowledge base

> Distilled 2026-11-09 from skills2 corpus + writeups corpus. Reference material only —
> NOT a confirmed finding. Promote any specific instance through the normal Exploitability
> Gate (AGENTS.md §10) before reporting.

## Attacker Model

Targets public-facing cloud-native storage/compute that was never meant to be reachable
anonymously: public S3/GCS/Azure Blob buckets, exposed serverless function URLs, public RDS
snapshots, Firebase with open rules, and exposed admin/management panels (Jenkins, Grafana,
Kibana, Elasticsearch, phpMyAdmin, Swagger UI, RabbitMQ management). Detection is cheap
(dorking, cert transparency, JS-bundle secret extraction, targeted port/path probing); the gate
to a reportable finding is proving an actual read/write/RCE, not just a reachable endpoint.

## Testing Checklist

1. Enumerate likely bucket names: `target`, `target-backup`, `target-assets`, `target-prod`,
   `target-staging` against `https://<name>.s3.amazonaws.com/`.
2. `aws s3 ls s3://<bucket> --no-sign-request` for anonymous listing; try an anonymous
   `PutObject` with a unique marker file only if listing/read already succeeded (never guess-write
   blind).
3. Firebase: `GET https://<app>.firebaseio.com/.json` (read); if read succeeds, a scoped test
   write (`PUT .../test.json -d '"marker"'`, then clean up) proves write — don't leave litter.
4. Admin-panel sweep: `/jenkins`, `/grafana`, `/kibana`, `/elasticsearch`, `/swagger-ui.html`,
   `/phpMyAdmin`, `/.env`, `/config.json`, `/api-docs`, `/server-status`.
5. Jenkins reached via personal OAuth with no org-domain restriction → log in → `/script`
   (Groovy console) = RCE; `/credentials` + `/scriptText` = stored tokens/source disclosure.
6. Message broker default creds: RabbitMQ `:15672/` management UI + `:15672/api/overview`, try
   `guest:guest` off-localhost (works when `loopback_users` is misconfigured).
7. SSRF → EC2 IMDS (`169.254.169.254/latest/meta-data/iam/security-credentials/`) — see
   cloud-iam.md for the privesc chain once a role name/creds surface.
8. AWS CloudWatch RUM / Cognito identity-pool chain — grep page JS for `identityPoolId`,
   `guestRoleArn`, `cwr('init', ...)`; see cloud-iam.md Technique Library for the full chain.
9. Pivot: a public-but-empty/deleted bucket pointed at by a stale CNAME is a subdomain-takeover
   candidate — cross-reference subdomain-takeover.md.
10. For local verification before touching real cloud: LocalStack 3.0 (`docker run -p 14566:4566
    localstack/localstack:3.0`) — pin to 3.0, LocalStack 4.x requires a Pro license; set
    `AWS_REQUEST_CHECKSUM_CALCULATION=when_required` and
    `AWS_RESPONSE_CHECKSUM_VALIDATION=when_required` or `aws s3 cp/sync` fails against it with
    awscli ≥ 2.30.

## Technique / Payload Library

```bash
# S3 anonymous listing / common-name sweep
for name in target target-backup target-assets target-prod target-staging; do
  curl -s -o /dev/null -w "$name: %{http_code}\n" "https://$name.s3.amazonaws.com/"
done

# Firebase open rules
curl -s "https://TARGET-APP.firebaseio.com/.json"                       # read
curl -s -X PUT "https://TARGET-APP.firebaseio.com/test.json" -d '"m"'   # write — clean up after

# EC2 metadata via SSRF (IMDSv1)
curl http://169.254.169.254/latest/meta-data/iam/security-credentials/
```

**CloudWatch RUM fingerprint (reveals Cognito pool + IAM role publicly, by design):**
```js
grep -REn "cwr\(['\"]init['\"]|from\s+['\"]aws-rum-web['\"]|new\s+AwsRum\(" .
grep -ErohE "identityPoolId['\"]?\s*[:=]\s*['\"]([a-z]{2}-[a-z]+-[0-9]+:[0-9a-f-]{36})['\"]" .
grep -ErohE "guestRoleArn['\"]?\s*[:=]\s*['\"]arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9._/-]+['\"]" .
```
Chain A (credential extraction) and Chain B (telemetry endpoint covert exfil via
`aws rum put-rum-events` with attacker-controlled `userDetails`/`customEvents`) are documented
in `skills2/hunt-cloud-misconfig`; both route into cloud-iam.md once creds are live.

## Known False-Positive Patterns

- A bucket returning `403 Forbidden` (not `404`) on an unauthenticated `GET` confirms existence
  only — it is NOT a misconfiguration by itself; you need `200`/listing or a scoped write.
- "Writable bucket" claims require an actual unique-marker write + clean read-back from a
  separate/clean session — a 200 on `PutObject` with no verification is not proof.
- RUM AppMonitor accepting arbitrary `PutRumEvents` from the internet (telemetry injection) is
  Low/Medium (dashboard poisoning, billing DoS) — do not over-claim Critical unless the
  `guestRoleArn` is also over-permissioned.
- Exposed admin panel requiring auth that you cannot obtain (no default creds, no SSO bypass) is
  Informational attack-surface, not a finding.

## Evidence Requirements

- Baseline (unauthenticated) request/response + the misconfiguration response, side by side.
- For writable-bucket claims: write request, the marker content, and a fresh-session read-back
  confirming persistence.
- For Jenkins/RabbitMQ/etc RCE or stored-token access: the specific authenticated request that
  proves code execution or credential exposure, redacted of the actual secret value in the report
  body.

## Related Writeups

- `server-side-request-forgery-ssrf-ssrf-to-local-file-read-and-abusing-aws-metadat`,
  `server-side-request-forgery-ssrf-aws-takeover-ssrf-javascript`,
  `server-side-request-forgery-ssrf-google-vrp-ssrf-in-google-cloud-platform-stackd` — SSRF→IMDS
  chains that land here before escalating via cloud-iam.md.
- `cross-site-scripting-xss-a-pair-of-plotly-bugs-stored-xss-abd-aws-metadata` — stored XSS used
  to trigger server-side SSRF into AWS metadata.

## Sources

- `skills2/hunt-cloud-misconfig/SKILL.md`
- `skills2/cloud-iam-deep/SKILL.md` (privesc continuation — see cloud-iam.md)
