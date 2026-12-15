# GHSA-rw5f incomplete fix: solidus_admin address save lets user managers set an admin's password

- source: `hackerone`
- date: 2026-12-04

**source:** hackerone
**date:** 2026-12-04
**url:** https://hackerone.com/reports/4180053
**entry point:** PUT /admin/users/:id/update_addresses (solidus_admin UsersController#update_addresses)
**precondition:** authenticated back-office staffer with a role that holds :update_addresses on users (e.g. UserManagement plus a one-line `can :update_addresses` grant so staff can save the address forms solidus_admin already renders); default installs are not affected — shipped UserManagement alone returns 403
**trust boundary:** a user manager who may edit addresses (and may set passwords only for role-less users) vs the store administrator's credentials
**bypass:** update_addresses permits Spree::PermittedAttributes.user_attributes — password, password_confirmation, timezone, customer_metadata — alongside the address attributes and calls @user.update with no can?(:update_password, @user) check; authorization is only class-level authorize! :update_addresses, which answers "may this staffer save addresses", not "may this staffer change this user's password"; adding user[password] + user[password_confirmation] to the address form sets the admin's password, locks the real admin out, and lets the staffer log in as admin
**proof method:** disclosed HackerOne report to Solidus, severity Medium, reporter fiskekutteren; reproduced locally on solidus main and v4.8.1 with request specs (7 examples, 2 seeds) and a raw HTTP transcript; controls: legacy admin addresses action drops the password, shipped-UserManagement-only save returns 403, email/role fields are not permitted through this action
**fp trap:** this is an incomplete-fix regression, not a missing-auth bug — the legacy admin and the users API both enforce the :update_password guard, so test all three paths; a default install is not affected, so the precondition (a custom :update_addresses grant) must be established first or the test 403s and looks like a non-issue
**chain opportunity:** user manager -> set admin password -> log in as store administrator -> full store control; the pattern generalizes: whenever a fix adds a field-level guard to one controller, enumerate every other action that permits the same attributes — address/profile/settings saves are the classic missed third path
**tags:** broken-access-control, authz-bypass, privilege-escalation, mass-assignment, incomplete-fix, solidus, hackerone-hacktivity
