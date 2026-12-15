# NTLM / Negotiate Information Disclosure — vuln-class knowledge base

> Distilled 2026-11-09 from skills2 corpus. Reference material only — NOT a confirmed
> finding. Promote any specific instance through the normal Exploitability Gate
> (AGENTS.md §10) before reporting. Low prevalence class (niche, enterprise-IIS-specific)
> — use `memory/methodology.md` for general triage if this file is thin on a given target.

## Attacker Model

NTLM info disclosure is Medium-severity WHEN CHAINED — the leak itself is RFC-compliant
NTLMSSP protocol behavior (not a bug on its own), but on internet-exposed enterprise
infrastructure it hands an attacker exact AD-topology reconnaissance: internal domain
name, parent-forest membership, default/lazy-provisioned hostnames, and a server
timestamp usable for NTLMv2 hash-cracking acceleration. Targets: internet-reachable IIS /
SharePoint / Exchange / OWA with dual auth (Forms + NTLM), Citrix NetScaler / VMware
Horizon gateways, Skype for Business/Teams on-prem edge, WSUS.

## Testing Checklist

1. Probe every anonymous endpoint for `WWW-Authenticate: NTLM` or `Negotiate` in the
   response headers on a vanilla GET.
2. Check common exposure paths: `/_api/web/CurrentUser`, `/_vti_bin/*.asmx`,
   `/EWS/Exchange.asmx`, `/Autodiscover/Autodiscover.xml`, `/owa/`,
   `/Microsoft-Server-ActiveSync`, `/PowerShell`, `/wsus/`.
3. Send a standard NTLMSSP Type-1 message anonymously over a KEEP-ALIVE connection (most
   HTTP libraries/one-shot curl close the connection before the Type-2 challenge arrives —
   use Burp Repeater with explicit `Connection: keep-alive`, or a raw socket).
4. Base64-decode the `WWW-Authenticate: NTLM <base64>` Type-2 response and parse the
   `AV_PAIRS` structure (NetBIOS domain/computer name, DNS domain/tree name, timestamp).
5. Flag a default Windows-installer hostname pattern (`WIN-XXXXXXXXXXX`) — signals rushed
   provisioning, correlates with other weak hygiene (default service-account passwords).
6. Cross-reference the DNS Tree Name against subdomain enumeration — it often reveals the
   target is a CHILD domain inside a larger corporate parent AD forest, not an isolated
   tenant.

## Technique / Payload Library

**Type-1 anonymous probe**
```
Authorization: NTLM TlRMTVNTUAABAAAAB4IIogAAAAAAAAAAAAAAAAAAAAAGAbEdAAAADw==
```

**AV_PAIR ids to decode from the Type-2 TargetInfo field**:
`1`=NetBIOS computer name, `2`=NetBIOS domain name, `3`=DNS computer name (FQDN),
`4`=DNS domain name (the AD domain), `5`=DNS Tree Name (the AD forest root),
`7`=Timestamp (FILETIME — NTLMv2 cracking-acceleration value), `9`=Target Name.

**Python raw-socket decoder** (full script in
`skills2/skills2/hunt-ntlm-info/SKILL.md`) — opens a TLS socket, sends the Type-1 request
with `Connection: keep-alive`, regex-extracts the `WWW-Authenticate: NTLM <b64>` value,
unpacks `TargetName`/`TargetInfo` security buffers per MS-NLMP, and prints each AV_PAIR.

## Severity Mapping

| Condition | Severity |
|---|---|
| Internet-exposed + default `WIN-XXXXXXXXXXX` hostname + corporate-forest disclosure | Medium |
| Internet-exposed + named hostname + corporate-forest disclosure | Low-Medium |
| Intranet-only (any disclosure) | Informational — not reportable |
| Chained with a `memory/targets/auth-bypass.md` legacy-protocol credential-spray finding on the same host | Upgrade the auth-bypass finding's severity |

## Known False-Positive Patterns

- Intranet-only / VPN-gated hosts leaking NTLM info to already-authenticated internal
  users is intended behavior (same data available via `nltest /dsgetdc:`), not reportable.
- Many programs (Shopify, GitHub-style) reject pure information-disclosure findings with
  no chained impact — read program scope before submitting standalone.
- The leak is NOT an authentication bypass by itself — don't conflate with an actual
  NTLM-relay or hash-crack success; this skill covers disclosure only.

## Evidence Requirements

- The Type-1 request sent and the full Type-2 response headers, plus the decoded
  AV_PAIRS values (domain, tree name, hostname, timestamp).
- If claiming Medium severity via the lazy-provisioning signal, show the exact hostname
  string matching the `WIN-XXXXXXXXXXX` pattern.
- If chaining to a credential-spray finding, include both artifacts together — the UPN
  format derived from the NTLM leak plus the unauthenticated submission endpoint it feeds.

## Chains

- **SharePoint**: farms routinely emit anonymous Type-2 challenges on `/_vti_bin/` by
  default — one of the most reliable ways to get internal AD topology from a public asset.
- **m365-entra**: leaked NetBIOS domain + UPN suffix is the missing piece for a credible
  password-spray — cross-reference the resolved DNS tree against
  `https://login.microsoftonline.com/<domain>/.well-known/openid-configuration` to confirm
  an Entra tenant exists for that forest.
- **ASP.NET / IIS**: NTLM exposure on `/owa/`, `/ecp/`, `/rpc/`, `/aspnet_client/` confirms
  IIS + ASP.NET — follow with ViewState / `.axd` handler enumeration.
- **OSINT**: a default-installer hostname predicts a generally low-maturity environment —
  worth a deeper cert-transparency / GitHub-leak / breach-corpus pass on the same org.

## Sources

- `skills2/skills2/hunt-ntlm-info/SKILL.md`
