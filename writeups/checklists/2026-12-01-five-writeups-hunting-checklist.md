# Hunting checklist — 2026-12-01 five writeups

Derived from the 2026-12-01 daily update (index 844). Checklist only — not a writeup, so the index stays 844.
Rules as always: in-scope targets only, safe proof only, skill gate before any test.

## 1. Error-based SQLi via orderNo (Essity — Critical, CVSS 9.4)
Source: https://hackerone.com/reports/4216475
Technique: `POST /doSearch`, `orderNo` flows unsanitized into MySQL; a single quote breaks out, `EXTRACTVALUE(1,CONCAT(0x7e,(SELECT version()),0x7e))` turns error messages into an exfiltration channel. Proved by error responses returning DB version 8.4.11, DB user, hostname, datadir and `information_schema` table names.
- [ ] Find order/search params that flow into LIKE/WHERE (`orderNo`, order id, tracking no, invoice no). Try a single quote first and read the error — a bare error is not proof.
- [ ] Try error-based extraction (`EXTRACTVALUE` / `UPDATEXML`) and confirm it returns real data (version, user, table names), not just an error string.
- [ ] Chain: extraction → users table (PII) → credential material → further access.
- [ ] FP check: error alone = not exploitation. Only a channel that demonstrably returns data counts.

## 2. Azure AD SSO bypass via forged JWT alg:none (Critical, duplicate of a 9.1)
Source: https://medium.com/@BaselHossam/azure-ad-sso-bypass-from-forged-jwt-token-to-full-administrative-access-08787b9e22a1
Technique: harvest nonce/state/`authVerify` cookie from unauthenticated `GET /sso`, forge an `id_token` with header `{"alg":"none"}` and no signature; the backend honours the attacker-declared alg, skips verification, checks only the nonce, and mints a real session. Proved by a valid session cookie + `GET /events` returning 115 events and 6,200+ buyer records (names, emails, barcodes, seats).
- [ ] On any SSO `/callback` (implicit flow), try a forged `id_token` with `alg:none` and no signature segment.
- [ ] Harvest the nonce/state/verify cookie from an unauthenticated `GET /sso` first — the bypass needs it.
- [ ] Proof = a minted session cookie + a PII-bearing response, not a token that merely decodes client-side.
- [ ] Chain: alg:none → unauthenticated admin session → full PII, CRUD on events/orders, mass email to real users.
- [ ] Rubrik angle: test the Maverics OIDC password-grant observation the same way — can a forged/unsigned token actually mint a session, and does it bypass MFA?

## 3. Two HIGH broken-access-control flaws in one CRM (role tampering + owner deletion via IDOR)
Source: https://medium.com/@Da_Website_Molesta/two-high-vulnerabilities-based-on-broken-access-control-in-one-crm-privilege-escalation-via-b332e45be811
Technique: (1) intercept the create-user request as a Supervisor and set the role field to `OWNER`; (2) send `DELETE` on the user endpoint with the Owner's ID (546327) — the server honours it for any user. UI restrictions meant nothing; both actions changed server state.
- [ ] On any user-create/invite request, tamper the role field to the top role (value observable from an Owner profile) and check the created account's real role server-side.
- [ ] On any user endpoint, try `DELETE` with another user's ID — especially the Owner's — from a low-privilege session.
- [ ] Try HTTP verb tampering on the same endpoint (GET/POST/PUT/DELETE) — the verb, not just the ID, may be the missing check.
- [ ] Maverics angle: same playbook as CONFIRMED-002 — re-test every owner-only action (org settings, user deletion, invitations, SSO config) with each role and each verb, not just DELETE.

## 4. Two Firestore broken-access-control bugs, $400 (P3 + P4)
Source: https://medium.com/@AhmatSembiring/two-vulnerabilities-one-target-and-400-in-bug-bounty-rewards-a-firestore-security-research-b610f748382d
Technique: Firestore Security Rules validated `create` but not `update` for sensitive fields. Direct Firestore updates changed `instanceId` on session docs (session relocated into another Jira site's namespace — victim `instanceId` obtainable from a shared link) and `senderId` on chat message docs (sender attribution rewritten). Rewarded $300 + $100 after initial rejection.
- [ ] On any Firebase/Firestore app, compare the `create` rule vs the `update` rule field by field — a field validated on create but not on update is the gap.
- [ ] Test the proposed new value, not just the existing document: update permission ≠ field permission.
- [ ] Chain: `instanceId` rewrite → cross-tenant session confusion; `senderId` rewrite → chat impersonation / history manipulation.
- [ ] Note: both were initially rejected, then paid — keep the proof (before/after doc state) and re-argue with it.

## 5. Privilege escalation via dotted key (roles.0) in profile update
Source: https://medium.com/@dhaliaeid/how-a-dotted-key-led-to-privilege-escalation-18d26d5a2ab6
Technique: `PUT /myprofile` refused a direct role change, but sending `roles.0` = <privileged role ID> made the backend expand the dotted key into the nested array and assign the role. Proof was a 403 → 200 change on a protected endpoint after the update (researcher notes it was a duplicate).
- [ ] On any profile update, try dotted-key addressing for nested fields: `roles.0`, `permissions.0`, `groups.0`, `isAdmin`, `role` — with a privileged value observable in the app.
- [ ] Proof = a protected endpoint flipping 403 → 200 after the update. A role merely showing in the profile response is not proof.
- [ ] Dotted-key parsing varies by framework — test the exact parser (dot vs bracket `roles[0]` vs nested JSON object).
- [ ] Maverics angle: try it on the deployment/org profile update paths — a nested field the direct update refuses may still be reachable by dotted key.
