# Unauthenticated disclosure of trashed/draft post content via o2 read API suppress_filters bypass on make.wordpress.org

- source: `hackerone`
- date: 2026-12-03

**source:** hackerone
**date:** 2026-12-03
**url:** https://hackerone.com/reports/4145445
**entry point:** unauthenticated o2 `o2_read` AJAX endpoint on make.wordpress.org, which merges attacker-controlled `queryVars` into `WP_Query`
**precondition:** none — no account; target runs the vulnerable o2 build 7.2-beta1-64690
**trust boundary:** trashed/draft (never-published) post content vs an anonymous caller
**bypass:** `queryVars[suppress_filters]=1` disables the `posts_where` recency filter that normally limits the poll to the last 24 hours; combined with `queryVars[meta_query]` and `queryVars[posts_per_page]` it enumerates every trashed post, and the deployed build returns the full fragment (`contentRaw`, `contentFiltered`) for trashed posts to unauthenticated users
**proof method:** disclosed HackerOne report to WordPress, severity High (7-8.9), reporter mrpsycho04, resolved; confirmed on make.wordpress.org/core, and the same build is served on other Make sites (design, community); upstream o2 fixed both issues in commit 0942102 (2026-08-05, PR #248) but the production build lacks the fix
**fp trap:** trashed posts are not the same as drafts — the sampled post was a draft before it was trashed, so this is unpublished content that was never publicly viewable; also note the fix existed upstream but was not deployed, so check the deployed build, not the repo
**chain opportunity:** attacker-controlled query vars merged into WP_Query -> test every AJAX/REST read endpoint that forwards client params into a query builder for filter-suppression flags (`suppress_filters`, `post_status`, `post__in`, `meta_query`) and for full-content fields returned on non-public statuses
**tags:** info-disclosure, wordpress, broken-access-control, hackerone-hacktivity
