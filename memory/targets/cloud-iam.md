# Cloud IAM Privilege Escalation (AWS / Azure / GCP / K8s) — vuln-class knowledge base

> Distilled 2026-11-09 from skills2 corpus + writeups corpus. Reference material only —
> NOT a confirmed finding. Promote any specific instance through the normal Exploitability
> Gate (AGENTS.md §10) before reporting.

## Attacker Model

Entry is almost always a *discovered credential*, not a direct IAM exploit: a leaked AWS key in
a JS bundle/APK/git repo, an SSRF reaching the IMDS endpoint, a GCP service-account JSON in a
public bucket, a K8s service-account token exfiltrated from a pod, or a public Cognito/Amplify
`IdentityPoolId` embedded in a web/mobile client. Once held, the question is "what does this
credential grant, and how far can it escalate" — read-only `sts get-caller-identity` first, then
walk documented privesc chains before touching anything destructive.

## Testing Checklist

1. Identify credential type by regex/prefix (`AKIA`/`ASIA`/`AROA` AWS, `AccountKey=` Azure,
   GCP `service_account` JSON, K8s JWT with `kid` claim) before doing anything.
2. AWS: `aws sts get-caller-identity` → `list-attached-user-policies` / `list-user-policies` /
   `list-groups-for-user` → service-by-service read probes (S3, Lambda, RDS, SecretsManager, SSM).
3. Azure: `az account show` → `az role assignment list --assignee <objectId> --all`.
4. GCP: `gcloud auth activate-service-account` → `gcloud projects get-iam-policy <proj>
   --filter="bindings.members:<sa-email>"`.
5. K8s: `kubectl auth can-i --list` with the recovered SA token against the cluster API.
6. If SSRF is present, hit IMDS: AWS `http://169.254.169.254/latest/meta-data/iam/security-credentials/`;
   Azure `http://169.254.169.254/metadata/identity/oauth2/token?api-version=...&resource=...`
   with `Metadata: true`; GCP `http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token`
   with `Metadata-Flavor: Google`. IMDSv2 (PUT-token) blocks most naive SSRF — note whether the
   SSRF primitive can issue a PUT.
7. Cognito Identity Pool unauth-role chain (public by design — grep JS/APK for `identityPoolId`):
   `aws cognito-identity get-id --identity-pool-id <id> --no-sign-request` →
   `get-credentials-for-identity --identity-id <id> --no-sign-request` → `sts get-caller-identity`
   → enumerate granted actions (Pacu `iam__enum_permissions`, or `enumerate-iam.py`).
8. Cross-account: enumerate `AssumeRolePolicyDocument` for missing `sts:ExternalId` (confused
   deputy) or `Principal.AWS: "*"`.
9. Map any discovered action against the privesc tables below — do not execute write/delete
   mutations without explicit sign-off; document the path instead.

## Technique / Payload Library

**AWS privesc (have → escalate via):**
`iam:CreateAccessKey`/`CreateLoginProfile`/`UpdateLoginProfile` → impersonate/login a user;
`iam:AttachUserPolicy`/`AttachGroupPolicy`/`PutUserPolicy`/`PutRolePolicy` → self-grant admin;
`iam:PassRole` + `ec2:RunInstances`/`lambda:CreateFunction`/`cloudformation:CreateStack` →
run code as a higher-priv role; `iam:CreatePolicyVersion`+`SetDefaultPolicyVersion` → swap in
an admin policy version; `lambda:UpdateFunctionCode` on an admin-role function → exfil creds.

**Azure:** `Microsoft.Authorization/roleAssignments/write` → self-assign Owner;
`Microsoft.Web/sites/publishxml/action` → RCE on app via publish profile;
`Microsoft.KeyVault/vaults/secrets/getSecret/action` → read all KV secrets.

**GCP:** `iam.serviceAccounts.getAccessToken`/`signBlob`/`signJwt` on a higher-priv SA → forge
auth as that SA; `iam.serviceAccountKeys.create` → mint a key for any SA; `compute.instances.setMetadata`
→ inject SSH key → root; `cloudfunctions.functions.update` on a high-priv-SA function → exfil.

**K8s:** `pods/create`+`serviceaccounts/use` → mount an admin SA token into a new pod;
`secrets/get` → read any SA token in-namespace; `clusterrolebindings/create`/`escalate` verb →
self-grant cluster-admin; `nodes/proxy` → exec via kubelet on any node.

**Cognito unauth-role discovery regexes (JS/APK):**
```
grep -ErohE "identityPoolId[\"'\`\s:=]+[\"']([a-z]{2}-[a-z]+-[0-9]:[0-9a-f-]{36})[\"']" .
grep -ErohE "guestRoleArn[\"']?\s*[:=]\s*[\"']arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9._/-]+[\"']" .
```
Also check `amplifyconfiguration.json`, `aws-exports.js`, AWS CloudWatch RUM snippets
(`cwr('init', appId, ver, region, url, {guestRoleArn, identityPoolId, ...})`) — RUM telemetry is
one of three common SDK contexts (with Amplify, Pinpoint) that leak the pool ID.

## Known False-Positive Patterns

- A permissive IAM policy alone is NOT a finding — demonstrate an actual privileged *action*
  (read a real secret, create a cross-account role, mint a token) before reporting.
- Cognito unauth role with only `rum:PutRumEvents` scoped to its own AppMonitor ARN is
  Informational — that is the documented minimum, not an over-grant.
- An unclaimed internal npm/PyPI name alone isn't dependency confusion — confirm the build
  system actually resolves from the public registry (see supply-chain.md).
- `GetId` returning `NotAuthorizedException` means unauth identities are disabled — stop, not
  exploitable; don't report "IdentityPoolId is public" as a finding by itself (it's public by
  AWS design).

## Evidence Requirements

- `sts get-caller-identity` (or equivalent) output proving the role ARN / account ID.
- Pacu `iam__enum_permissions` / `enumerate-iam.py` JSON output proving the granted actions set.
- One concrete, minimal-impact read PoC (one S3 object listing, one DynamoDB item with PII
  redacted, one Secrets Manager secret name) — read-only, never destructive.
- For privesc chains: the exact API-call sequence used, timestamped, with cleanup confirmation
  for any resource created (test users/roles/policies) per AGENTS.md §13 evidence hygiene.

## Related Writeups

- `server-side-request-forgery-ssrf-aws-takeover-ssrf-javascript` — SSRF → AWS takeover chain.
- `server-side-request-forgery-ssrf-ssrf-to-local-file-read-and-abusing-aws-metadat` — SSRF →
  IMDS metadata abuse, the canonical bridge primitive into this file's privesc tables.
- `server-side-request-forgery-ssrf-google-vrp-ssrf-in-google-cloud-platform-stackd` — GCP SSRF
  analogue.
- `cross-site-scripting-xss-a-pair-of-plotly-bugs-stored-xss-abd-aws-metadata` /
  `server-side-request-forgery-ssrf-plotly-aws-metadata-ssrf-and-a-stored-xss` — stored-XSS
  chained into SSRF→AWS metadata read, same underlying IMDS primitive as Step 6 above.
- No disclosed public bug-bounty writeup found specifically for the Cognito unauth-role chain in
  this corpus; the technique section above is sourced entirely from skills2 (Riancho / Rhino
  Security Labs / NotSoSecure / HackTricks Cloud / Datadog Security Labs citations preserved in
  source skill files).

## Trending additions -- 2026-11-09 -- web research

- **Cross-tenant impersonation-token validation gap**: the Entra ID actor-token flaw
  (CVE-2025-55241 — see `memory/targets/m365-entra.md`) generalizes beyond Azure: any IAM layer
  that issues impersonation/service/actor tokens should be tested for whether the CONSUMING
  service validates the token's origin tenant/account, or only its signature. Full cross-tenant
  (not just cross-user) testing methodology — cache-key tenant dimension, background-job/export
  tenant-filter gaps, RLS-bypass via elevated DB connections — now lives in its own file:
  `memory/targets/multi-tenant-isolation.md`.

## Sources

- `skills2/cloud-iam-deep/SKILL.md`
- `skills2/hunt-cloud-misconfig/SKILL.md` (Cognito/RUM weaponization section)
- `skills2/apk-redteam-pipeline/SKILL.md`, `skills2/ios-redteam-pipeline/SKILL.md` (credential
  extraction feeding this chain)
- `skills2/supply-chain-attack-recon/SKILL.md` (CI/CD credential overlap)
