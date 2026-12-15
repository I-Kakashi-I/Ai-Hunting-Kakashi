# Tokenless GET request releases held private messages and applies mailbox rules

- source: `hackerone`
- date: 2026-12-04

**source:** hackerone
**date:** 2026-12-04
**url:** https://hackerone.com/reports/3894647
**entry point:** GET /ucp.php?i=pm&mode=view&release=1 (includes/ucp/ucp_pm.php, place_pm_into_folder in includes/functions_privmsgs.php)
**precondition:** victim is a logged-in registered user with private-message access and at least one held PM (folder_id = -4, happens when the recipient's full-folder action is "hold new messages")
**trust boundary:** the victim's mailbox state vs any third-party page the victim visits
**bypass:** the UCP private-message view reads the release parameter from GET or POST with no check_form_key(), check_link_hash(), confirm_box(), POST-only condition, or user-intent check; release=1 moves every held PM out of the hold box into normal processing, where the victim's own mailbox rules then move, mark read, mark important, or delete them — and if the inbox is full with delete-on-full configured, existing inbox messages can be deleted; SameSite=Lax still sends cookies on top-level GET navigation and phpBB's session cookie sets no SameSite attribute
**proof method:** disclosed HackerOne report to phpBB, severity Medium, reporter dogeshark; manually tested; fixed in phpBB 3.3.18, disclosed after the embargo period
**fp trap:** phpBB triage noted limited practical impact — releasing held messages is an action users want to perform anyway — so the value here is the missing-token pattern, not the damage; when testing similar flows, confirm the state change actually happens (held -> inbox) and check whether the session cookie sets SameSite before claiming the CSRF is reachable
**chain opportunity:** attacker sends the victim PMs to fill the hold box, then CSRF-releases them so mailbox rules delete or refile messages; generalize: audit every state-changing GET in UCP and similar panels for missing form keys — tokenless GET mutations hide in "view" handlers that also write
**tags:** csrf, phpbb, hackerone-hacktivity
