# Two Vulnerabilities, One Target, and $400 in Bug Bounty Rewards: A Firestore Security Research Story

- source: `medium`
- date: 2026-12-01

**source:** medium
**date:** 2026-12-01
**url:** https://medium.com/@AhmatSembiring/two-vulnerabilities-one-target-and-400-in-bug-bounty-rewards-a-firestore-security-research-b610f748382d
**entry point:** Firestore document updates via the app's Firebase ID token (session docs, chat message docs)
**precondition:** authenticated session participant; Firestore Security Rules validate create but not update for sensitive fields
**trust boundary:** per-tenant session isolation; per-message sender attribution
**bypass:** direct Firestore update calls that change fields the create rule validates but the update rule does not: `instanceId` on session docs, `senderId` on chat message docs
**proof method:** session relocated into another Jira site's namespace (victim instanceId obtainable from a shared link); message sender attribution rewritten; both confirmed and rewarded ($300 + $100) after initial rejection
**fp trap:** update permission is not field permission — a user allowed to update a document is not automatically allowed to change every field; test the proposed new value, not just the existing document
**chain opportunity:** instanceId rewrite -> cross-tenant session confusion; senderId rewrite -> chat history manipulation and impersonation inside a session; same create-vs-update gap in any Firestore ruleset
**tags:** broken-access-control, idor, medium
