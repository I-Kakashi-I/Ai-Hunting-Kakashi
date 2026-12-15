# Error-based SQL injection in Essity order search via orderNo parameter

- source: `hackerone-hacktivity`
- date: 2026-11-25

**source:** hackerone-hacktivity
**date:** 2026-11-25
**url:** https://hackerone.com/reports/4216475
**entry point:** POST /doSearch order search, `orderNo` parameter (low-privilege authenticated session)
**precondition:** low-privilege account on the Essity brand site; `orderNo` flows unsanitized into a MySQL query
**trust boundary:** authenticated low-privilege user vs database layer
**bypass:** a single quote breaks out of the query context; EXTRACTVALUE(1,CONCAT(0x7e,(SELECT version()),0x7e)) turns MySQL error messages into a data exfiltration channel
**proof method:** error responses returned DB version 8.4.11-0ubuntu0.26.04.1, DB user, hostname, datadir and table names from information_schema; triaged Critical, CVSS 9.4
**fp trap:** a bare SQL error alone is not exploitation — here the error channel demonstrably returned version, user, hostname and table names, which is the proof
**chain opportunity:** error-based extraction -> dump users table (PII) -> credential material -> further access; same pattern anywhere user input is concatenated into LIKE/WHERE clauses
**tags:** sqli, hackerone-hacktivity
