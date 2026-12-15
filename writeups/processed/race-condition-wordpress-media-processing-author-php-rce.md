# WordPress 7.1 Media Processing Race Enables Persistent PHP File Write and Author-to-RCE

- source: `hackerone`
- date: 2026-12-03

**source:** hackerone
**date:** 2026-12-03
**url:** https://hackerone.com/reports/3923967
**entry point:** WordPress media REST routes — POST /wp-json/wp/v2/media, /{id}/finalize, /{id}/post-process?action=create-image-subsizes
**precondition:** authenticated Author role; /tmp not writable by the PHP user so WordPress falls back to a temporary directory under a PHP-served path (e.g. wp-content); Imagick installed; WordPress 7.1 development builds Beta 2–RC2
**trust boundary:** Author (media upload only) vs arbitrary PHP execution as the web-server user
**bypass:** download_url() honors the remote Content-Disposition filename, so an attacker-controlled JPEG briefly exists with a .php extension in the temp dir; racing post-process against that temporary file makes Imagick generate persistent .php image derivatives from XMP-embedded PHP; finalize poisons attachment metadata (original_image) with the attacker-chosen path, and the derivative filename generator reuses the source extension, so .php propagates into the generated files
**proof method:** disclosed HackerOne report to WordPress, Docker reproduction confirmed PHP execution (phpinfo in image XMP metadata); reported pre-release so 7.1 could ship fixed
**fp trap:** the temp-dir fallback precondition is decisive — on a default install with writable /tmp the race target lands outside the web root and the chain fails; verify the temp dir location first; the race window is tight, so a single failed attempt proves nothing — repeat the race many times before concluding
**chain opportunity:** Author -> persistent .php shell invocable over HTTP without authentication -> DB credentials/salts, admin creation, content compromise, persistence; the same download_url() Content-Disposition trust shows up in other upload/sideload flows — test filename handling wherever the server fetches a remote file
**tags:** race-condition, wordpress, rce, hackerone-hacktivity
