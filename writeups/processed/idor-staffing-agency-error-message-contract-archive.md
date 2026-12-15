# How One Error Message Exposed Hundreds of Thousands of Private Employment Contracts

- source: `medium`
- date: 2026-12-02

**source:** medium
**date:** 2026-12-02
**url:** https://medium.com/@0ldRASHED/how-one-error-message-exposed-hundreds-of-thousands-of-private-employment-contracts-2050e283872e
**entry point:** /firmaDigitale/dip/creaDossierSingoloDoc (undocumented digital-signature workflow) and /documenti/downloadDocLavoratore on the candidate REST API
**precondition:** free self-service registration; any authenticated session carries codCandidato + tokenUpdate
**trust boundary:** a contract readable only by the worker it belongs to vs the candidate API serving any document by ID
**bypass:** creaDossierSingoloDoc with an arbitrary idDocumento leaks a foreign record's 48-hex cod_uid plus the absolute storage path in a Java FileNotFoundException, and distinguishes existing from non-existent IDs (enumeration oracle); downloadDocLavoratore treats codCandidato=0 as a "myself" sentinel that skips the codCandidato↔tokenUpdate binding check, so oid=<leaked cod_uid> returns a 200 with someone else's contract — verified byte-identical from two independent accounts
**proof method:** 137 verification downloads, all serving real bytes; stride sampling at <2 req/s sized the archive at hundreds of thousands of documents across worker contracts, client contracts and candidate documents; program rated it 9.3 Critical; no bulk exfiltration, all files deleted after verification
**fp trap:** a verbose error alone is only information disclosure — the finding is the download endpoint accepting the leaked key as the authorization; also note the second gateway returned clean generic errors, so the leak was an oversight on one path, not a design choice
**chain opportunity:** error-message key leak -> enumeration oracle -> unauthenticated-identity sentinel -> full archive read; test every "sentinel" ID value (0, -1, empty) against ownership bindings, and brute-force undocumented method names on REST route families — reachable code no client ever calls is where the checks are missing
**tags:** idor, broken-access-control, error-disclosure, medium
