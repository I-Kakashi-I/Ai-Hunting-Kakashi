# user_saml: WebDAV entry point primes env-var SSO session without the group user filter

- source: `hackerone`
- date: 2026-12-06

**source:** hackerone
**date:** 2026-12-06
**url:** https://hackerone.com/reports/4084896
**entry point:** `/remote.php/dav/*` and `/remote.php/webdav` on a Nextcloud instance using user_saml v8.4.0 in environment-variable SSO mode
**precondition:** provider type is `environment-variable` and at least one `saml-user-filter-reject_groups` / `saml-user-filter-require_groups` list is set on provider 1; target account already exists; actor satisfies the front web server's SSO layer
**trust boundary:** the administrator's group user filter (login restriction) vs the WebDAV entry point that primes the session
**bypass:** `lib/DavPlugin.php::beforeMethod` calls `SessionService::prepareEnvironmentBasedSession()` without ever calling `assertGroupMemberships()`; the login path (`SAMLController.php:83`) does. The plugin runs at priority 9, before Sabre's auth plugin at 10, and its constructor receives no `IGroupManager`/`UserBackend`, so it cannot consult the filter at all
**proof method:** disclosed HackerOne report; read-only code census of user_saml and nextcloud/server checkouts tracing the two sequential requests (prime session, then answered as the account with minted session + remember-me token); no instance touched
**fp trap:** this is not unauthenticated — the actor must pass the front web server's SSO layer (PR:L) and the victim account must exist; without a reject/require group list configured there is no filter to have missed, so verify the filter is actually configured before calling it a bypass
**chain opportunity:** rejected SSO principal -> full WebDAV read/write on files, calendars, address books -> minted ordinary session token extends to web UI and OCS; hunt pattern: every SSO/session-priming entry point must enforce the same filter as the login path — audit all call sites of session-priming functions, not just the login controller
**tags:** auth-bypass, nextcloud, user-saml, hackerone-hacktivity
