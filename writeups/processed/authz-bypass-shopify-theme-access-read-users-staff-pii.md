# Theme Access passwords could read staff-member PII through the Admin API

- source: `hackerone`
- date: 2026-12-05

**source:** hackerone
**date:** 2026-12-05
**url:** https://hackerone.com/reports/3576972
**entry point:** Theme Access app proxy `https://theme-kit-access.shopifyapps.com/cli/admin/api/unstable/graphql.json`, authenticated with a Theme Access password as `X-Shopify-Access-Token`
**precondition:** attacker is a theme developer invited through Theme Access and holds a generated Theme Access password for the store
**trust boundary:** theme-only developer access vs store staff-member data
**bypass:** the issued token carried `read_themes` and `read_users` scopes in addition to the documented `write_themes` scope; the `read_users` scope allowed GraphQL queries against the Admin API returning staff names, emails, and phone numbers
**proof method:** disclosed HackerOne report; reproduced by installing the Theme Access app, creating a password, and querying the Admin API with it; triaged in 7 days, fixed in 8 months, disclosed after 9 months
**fp trap:** this is not unauthenticated — the attacker must already be an invited theme developer; verify the token's actual scopes (introspect / attempt a scoped query) rather than trusting the documented scope, and confirm the PII returned belongs to staff outside the developer's own identity
**chain opportunity:** invited theme developer -> staff PII (names, emails, phones) -> phishing / social engineering against staff, or account-takeover pretext; hunt pattern: whenever docs promise a single narrow scope for a generated token, test the token against adjacent scopes — over-scoped delegated tokens are a recurring class
**tags:** broken-access-control, shopify, hackerone-hacktivity
