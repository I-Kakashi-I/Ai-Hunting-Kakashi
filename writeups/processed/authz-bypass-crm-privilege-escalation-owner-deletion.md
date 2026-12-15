# Two HIGH vulnerabilities based on broken access control in one CRM: Privilege Escalation via parameter tampering + Owner deletion via HTTP Request Manipulation with IDOR

- source: `medium`
- date: 2026-12-01

**source:** medium
**date:** 2026-12-01
**url:** https://medium.com/@Da_Website_Molesta/two-high-vulnerabilities-based-on-broken-access-control-in-one-crm-privilege-escalation-via-b332e45be811
**entry point:** CRM user-creation request (role parameter) and user endpoint (ID parameter + HTTP method)
**precondition:** authenticated Supervisor account; Owner role value observable from an Owner profile
**trust boundary:** Supervisor vs Owner roles; UI-enforced restrictions vs server-side authorization
**bypass:** (1) parameter tampering: set the role field to "OWNER" in the intercepted create-user request; (2) HTTP verb tampering + IDOR: use the DELETE method on the user endpoint with the Owner's ID, which the server honors for any user
**proof method:** created an Owner account from a Supervisor session; deleted the Owner (ID 546327) via a DELETE request; both rated HIGH by the researcher
**fp trap:** UI restrictions prove nothing — only the server response matters; here both actions demonstrably changed server state (new Owner exists, Owner deleted)
**chain opportunity:** role tampering -> Owner account -> full CRUD over Supervisors/Agents; Owner deletion -> remove the top of the hierarchy; same pattern anywhere role checks live only in the UI
**tags:** broken-access-control, authz-bypass, medium
