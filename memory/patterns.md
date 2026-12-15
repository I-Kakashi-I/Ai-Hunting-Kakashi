# Patterns

Recurring technical patterns observed across targets. Updated via learning engine
distill + human review. Each entry: pattern, where it appears, why it works, countercheck.

## How to use

- Before testing a class, check `memory/targets/<vuln>.md` for the checklist.
- If a pattern here matches your current target's stack, prioritize the related skill.

## Patterns

- **xss** (n=99, fp_rate=0%): top signals `cat_cross_site_scripting_xss, src_devanshbatham-awesome-bugbounty-writeups, src_ngalongc-bug-bounty-reference`.
- **rce** (n=47, fp_rate=0%): top signals `src_ngalongc-bug-bounty-reference, src_devanshbatham-awesome-bugbounty-writeups, cat_remote_code_execution_rce`.
- **csrf** (n=32, fp_rate=0%): top signals `src_devanshbatham-awesome-bugbounty-writeups, cat_cross_site_request_forgery_csrf, cat_clickjacking_ui_redressing_attack`.
- **sqli** (n=20, fp_rate=0%): top signals `cat_sql_injection_sqli, src_devanshbatham-awesome-bugbounty-writeups, tech_union-select`.
- **auth-bypass** (n=16, fp_rate=0%): top signals `cat_authentication_bypass, src_devanshbatham-awesome-bugbounty-writeups, src_ngalongc-bug-bounty-reference`.
- **ssrf** (n=14, fp_rate=0%): top signals `cat_server_side_request_forgery_ssrf, src_ngalongc-bug-bounty-reference, src_devanshbatham-awesome-bugbounty-writeups`.
- **idor** (n=12, fp_rate=0%): top signals `cat_direct_object_reference_idor, src_ngalongc-bug-bounty-reference, cat_idor`.
- **subdomain-takeover** (n=12, fp_rate=0%): top signals `cat_subdomain_takeover, src_devanshbatham-awesome-bugbounty-writeups, tech_open-redirect-chain`.
- **broken-access-control** (n=8, fp_rate=0%): top signals `cat_broken-access-control, src_hackerone-hacktivity, bfla`.
- **race-condition** (n=7, fp_rate=0%): top signals `cat_race_condition, src_devanshbatham-awesome-bugbounty-writeups, rce`.
- **lfi** (n=6, fp_rate=0%): top signals `cat_local_file_inclusion_lfi, src_devanshbatham-awesome-bugbounty-writeups, body_hash_3c2ea7ab545b`.
- **business-logic** (n=4, fp_rate=0%): top signals `cat_denial_of_service_dos, src_devanshbatham-awesome-bugbounty-writeups, cat_business_logic_flaw`.
- **cors** (n=4, fp_rate=0%): top signals `cat_cors_related_issues, src_devanshbatham-awesome-bugbounty-writeups, body_hash_e50775dac5fc`.
- **xxe** (n=4, fp_rate=0%): top signals `cat_xxe, src_ngalongc-bug-bounty-reference, tech_xxe-oob`.
- **info-disclosure** (n=2, fp_rate=0%): top signals `wordpress, cat_info-disclosure, gatherpress`.
- **jwt** (n=2, fp_rate=0%): top signals `auth_bypass, privilege_escalation, jwt_alg_none`.
- **misc** (n=2, fp_rate=0%): top signals `cat_email_related, src_ngalongc-bug-bounty-reference, body_hash_3dfb1d6046a3`.

## Signal co-occurrence notes

- High-FP signals (see `FALSE_POSITIVE_DB.md`) are listed there, not here.
- A signal is a pattern only after it appeared on 2+ distinct targets with
  confirmed outcomes.
