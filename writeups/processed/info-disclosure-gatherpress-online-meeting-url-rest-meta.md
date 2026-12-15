# Unauthenticated exposure of GatherPress online meeting URL via registered REST post meta

- source: `hackerone`
- date: 2026-12-06

**source:** hackerone
**date:** 2026-12-06
**url:** https://hackerone.com/reports/4032763
**entry point:** WordPress REST API read of a published GatherPress event (plugin 0.35.3), raw post meta key `gatherpress_online_event_link`
**precondition:** none — unauthenticated; target event is published
**trust boundary:** event attendees (who should see the meeting link) vs the anonymous public
**bypass:** the raw meta key is registered for REST API access without an authorization gate, so the full meeting URL is returned to any anonymous reader of the event, while the gated field for the same information correctly stays empty
**proof method:** disclosed HackerOne report, high severity
**fp trap:** the gated field returning empty is expected behavior — the leak is the raw meta key; confirm the meeting URL in the raw meta is the real (non-gated) value and that the event is published (drafts are not publicly readable), and check whether the meeting itself requires separate auth before rating impact
**chain opportunity:** unauthenticated read of any published event -> full meeting URL -> join private meetings / harvest meeting links at scale; hunt pattern: for any WordPress plugin CPT, enumerate registered post meta via the REST API and diff raw meta against gated fields — a raw key exposed alongside a gated one is a classic broken-access-control tell
**tags:** info-disclosure, wordpress, gatherpress, broken-access-control, hackerone-hacktivity
