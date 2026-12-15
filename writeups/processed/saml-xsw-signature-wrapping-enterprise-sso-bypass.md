# How a SAML Signature Wrapping (XSW) Flaw Enabled a $7,000 Enterprise SSO Bypass

- source: `medium`
- date: 2026-11-28

**source:** medium
**date:** 2026-11-28
**url:** https://medium.com/@t4nv1/how-a-saml-signature-wrapping-xsw-flaw-enabled-a-7-000-enterprise-sso-bypass-06a74cebe625
**entry point:** enterprise SaaS platform SAML 2.0 SSO consumer endpoint (platform name not disclosed)
**precondition:** attacker holds one legitimate SAML assertion
**trust boundary:** IdP-signed assertion vs SP session issuance
**bypass:** the signature verifier validates the signed XML element anywhere in the document tree, while business logic reads identity from a different, unsigned node — wrap the signed assertion and inject a forged assertion carrying attacker-chosen identity (classic XML Signature Wrapping)
**proof method:** forged arbitrary administrative sessions from a single legitimate assertion; $7,000 bounty awarded
**fp trap:** a valid signature does not mean the consumed identity is trustworthy — verify the exact node the app consumes is the signed one; decoupled validation/parsing layers are the classic XSW setup
**chain opportunity:** XSW -> admin SSO session -> full tenant control; same pattern anywhere XML signature validation and identity extraction are decoupled
**tags:** saml, auth-bypass, medium

---
