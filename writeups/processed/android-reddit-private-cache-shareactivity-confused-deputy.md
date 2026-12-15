# Breaking an Android Trust Boundary: Reading Reddit's Private Cache

- source: `blog`
- date: 2026-12-01

**source:** blog
**date:** 2026-12-01
**url:** http://vavkamil.cz/blog/2026-12-01-android-reddit-cache/
**entry point:** Reddit's exported com.reddit.sharing.ShareActivity (ACTION_SEND), "Copy image" branch
**precondition:** a zero-permission app installed on the same device; no permissions declared
**trust boundary:** Android app sandbox vs another app's private files, mediated by FileProvider URI grants
**bypass:** Reddit's non-exported FileProvider maps the "downloads" path alias to the cache root (/data/user/0/com.reddit.frontpage/cache/); the malicious app builds content://com.reddit.frontpage.mx-sdk.fileprovider/downloads/<relative-path> and passes it as ClipData to the exported ShareActivity, which copies caller-supplied ClipData to the clipboard without validation — Android then attaches a temporary read grant to the republished URI, which the caller reads back from the clipboard once in focus
**proof method:** predictable AndroidX lock files (apollo_cache_<user>.lck) under the cache root enumerate account names; requesting each apollo_cache_<user> database the same way yields the SQLite files — 851 cached GraphQL records including username, private email, city/country, subscribed/moderated communities; a deleted account's stale cache persisted
**fp trap:** an exported activity is not a vulnerability by itself — the flaw is the unvalidated ClipData republish plus the cache-root FileProvider mapping; note this cache copy held no access tokens or session cookies, so the impact is private-data exposure, not session theft
**chain opportunity:** exported component + FileProvider URI grant + clipboard laundering -> private file read in any app that republishes caller-supplied URIs; audit exported activities that touch ClipData/content URIs, and keep private databases outside FileProvider-exposed directories
**tags:** android, broken-access-control, blog
