# Azure AD SSO Bypass: From Forged JWT Token to Full Administrative Access

- source: `medium`
- date: 2026-11-30

**source:** medium
**date:** 2026-11-30
**url:** https://medium.com/@BaselHossam/azure-ad-sso-bypass-from-forged-jwt-token-to-full-administrative-access-08787b9e22a1
**entry point:** Azure AD SSO /callback endpoint receiving the id_token (implicit flow)
**precondition:** no credentials; attacker harvests nonce/state/authVerify cookie from an unauthenticated GET /sso
**trust boundary:** Microsoft-signed identity vs application session issuance
**bypass:** forge an id_token with header {"alg":"none"} and no signature segment; backend honors the attacker-declared algorithm and skips signature verification entirely, then only checks the nonce against the attacker-held authVerify cookie
**proof method:** POST /callback with the forged token returned a valid session cookie; GET /events returned 115 events and GET /event/{id}/get_assignment returned 6,200+ buyer records (names, emails, barcodes, seats); duplicate of an existing Critical (9.1)
**fp trap:** alg:none only matters if the backend actually trusts the token — here the minted session cookie and the PII-bearing responses prove it does; a token that merely decodes client-side proves nothing
**chain opportunity:** alg:none JWT -> unauthenticated admin session -> full buyer PII, CRUD on events/orders, mass-email to real buyers; same flaw anywhere an SSO callback trusts the token's own alg header
**tags:** jwt, auth-bypass, medium
