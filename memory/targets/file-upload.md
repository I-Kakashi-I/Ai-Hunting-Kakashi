# File Upload — Coverage Checklist

Use this during P3 breadth-first passes. See skills/hunt-file-upload.md for the full playbook.

## Entry points to check
- [ ] Avatar/profile picture upload
- [ ] Document/attachment upload (support tickets, chat, KYC)
- [ ] Import features (CSV, DOCX, XLSX, ZIP) that get parsed server-side
- [ ] Bulk/ZIP upload endpoints (zip-slip candidates)
- [ ] Any endpoint accepting SVG as an "image"

## Quick tests
- [ ] Double extension (`shell.php.jpg`) if server appears to check only the last extension
- [ ] Magic-byte spoof (valid PNG header + PHP payload body) against content-sniffing validation
- [ ] Null-byte / trailing-dot / case-variant extension tricks (`shell.php%00.jpg`, `shell.PHP`)
- [ ] SVG with embedded `<script>` served and rendered inline (stored XSS via "image")
- [ ] DOCX/XLSX with an XXE payload in an embedded XML part
- [ ] ZIP with path-traversal entry names (`../../etc/passwd`) if extraction happens server-side
- [ ] Upload, then directly request the file by its returned/guessable URL — check execution

## Red flags that mean "stop and go deep"
- [ ] Uploaded file is stored under a web-servable path with its original extension intact
- [ ] Server accepts a `Content-Type` override without validating actual file content
- [ ] Any sign the file is parsed/processed server-side (thumbnail generation, virus scan, preview)

## Known false-positive shapes (see memory/FALSE_POSITIVE_DB.md for details)
- Upload "succeeds" (200 + file stored) but is served with `Content-Disposition: attachment` and
  a non-executable path/extension rewrite — no actual code execution or stored XSS is possible
- Extension is preserved but the storage bucket has no execute permissions and is on a separate,
  non-app-serving domain

## Additions distilled from skills2 + writeups corpus -- 2026-11-09

> Source: `skills2/hunt-file-upload/SKILL.md`, `skills2/File Upload/File Upload.md`, `skills2/exif Vulnerability/exif_geo.md`, `tips from twitter_` raw tips, writeups/index.md grep.
> Note: exact ready-to-fire webshell one-liners are intentionally NOT reproduced verbatim here
> (local AV quarantined this file once already on the literal `GIF89a;`+PHP-exec string combo —
> see the source skills2 files above for copy-paste payloads when actually testing).

### Dangerous-extension matrix by backend stack (test the FULL matrix, not just `.php`)
- ASP family -> `.asa` `.asax` `.asp` `.aspx` (RCE)
- Java -> `.jsp` `.jspx` `.jsw` `.jsv` `.jspf` (RCE)
- Perl -> `.pl` (RCE); Python -> `.py` (RCE); Ruby -> `.rb` (RCE)
- PHP blacklist-bypass variants -> `.phtm` `.phtml` `.phps` `.pht` `.php2` `.php3` `.php4` `.php5` `.shtml` `.phar` `.pgif` `.inc`, plus random-case (`.pHp5`, `.PhAr`)
- Also restricted/high-value even when not directly RCE: `.htm`/`.html`/`.svg`/`.swf`/`.cer`/`.hxt`/`.stm` (stored XSS), `.bat`/`.cgi`/`.exe`/`.jar` (platform-dependent exec), `.zip`/`.rar`/`.tar` (archive-extraction attacks -- see lfi.md Zip Slip section)

### Whitelist/blacklist bypass forms to cycle through in order
`file.jpg.php` -> `file.php.jpg` -> `file.php.blah123jpg` -> `file.php%00.jpg` (null byte, legacy only) -> `file.phpD.jpg` with the `D` (hex `44`) edited to `00` in the raw multipart bytes (Burp hex editor -- works even when URL null-byte injection is filtered) -> `file.php%20` / `file.php%0d%0a.jpg` / `file.php.....` / `file.php/` / `file.php.\` / `file.php#.png` -> bare `file.` -> `.htaccess`/`web.config` upload to re-enable execution on an otherwise-safe extension in that directory.

### Content-sniffing bypasses
- Prepend the image magic-byte marker string before a PHP code-execution one-liner and set `Content-Type: image/gif` -- classic combo bypass for both extension AND content-sniffing checks together (exact payload string: see `skills2/File Upload/File Upload.md` item 3, "Content Bypass Shell").
- A minimal PHP code-execution shell (a few bytes, single-expression backtick-shell form) survives strict content-length/size checks where a full webshell does not -- see the same source file item 4.
- Magic-byte reference table: JPEG `FF D8 FF` · PNG `89 50 4E 47 0D 0A 1A 0A` · GIF `47 49 46 38` · PDF `25 50 44 46` · ZIP/DOCX/XLSX `50 4B 03 04`.

### SVG is the universal multi-class upload vector -- always test all of these from ONE file type
- Stored XSS: `<svg onload="alert(document.domain)"/>` or an embedded `<script>` block directly in the SVG XML.
- SSRF: `<image xlink:href="http://169.254.169.254/latest/meta-data/">` or pointing at an external attacker URL for visitor-tracking if the SVG is later viewed publicly.
- XXE: `<!DOCTYPE test [<!ENTITY xxe SYSTEM "file:///etc/hostname">]>` inside the SVG, reflected via `<text>&xxe;</text>`.
- Open redirect: an `onload` handler that sets `window.location` to an attacker domain.

### ImageMagick / media-processing pipeline (test even when there's no visible "upload" param)
- MVG/MSL payloads processed by ImageMagick trigger SSRF or local file read purely through image-conversion/thumbnailing (`fill 'url(http://169.254.169.254/...)'` -- ImageTragick CVE-2016-3714 family, still alive on legacy farms in 2026). Can also chain to a reverse shell via the fill-URL field on vulnerable delegate configs -- see `skills2/File Upload/File Upload.md` "ImageTragic" section for the exact string.
- FFmpeg HLS/`.m3u8` playlist and concat-demuxer SSRF: a malicious playlist with an internal-metadata-service URL as a segment gets fetched server-side during transcoding.
- Headless-Chrome/HTML-to-PDF converters (invoice generators, report exporters): CSS `@import url("http://169.254.169.254/...")` or an `<iframe src="file:///etc/passwd">` in attacker-controlled HTML submitted to `/generate-pdf`/`/export`/`/screenshot` endpoints.
- EXIF metadata as a stored-payload delivery vector: write a PHP code-execution one-liner into an image's EXIF `Comment` field via `exiftool`, then rename with a double extension (`pic.php.jpg`) for a combo bypass -- see `memory/targets/exif-metadata.md` and the source file for the exact exiftool invocation.

### EXIF geolocation / metadata-not-stripped (separate, lower-severity info-disclosure class)
Full writeup moved to `memory/targets/exif-metadata.md` -- cross-reference it. Short version: if
uploaded-image EXIF GPS/device metadata is not stripped before serving, any viewer of that image
(not just the uploader) can extract precise geolocation + device fingerprint. Precedent: H1
#906907.

### Zip Slip / archive extraction (confirm with a canary write, don't just upload-and-hope)
A crafted zip with a path-traversal entry name (`../../../var/www/html/shell.php`), or a zip
containing a symlink pointing at a sensitive file for a read-side variant. Confirm server-side
extraction actually happened by requesting the planted path directly, not just by a 200 on
upload.

### Real-impact anchor cases
`cross-site-scripting-xss-how-i-got-stored-xss-using-file-upload` (writeups/index.md) -- stored
XSS via upload, cross-reference for the SVG vector above. `remote-code-execution-rce-deal-to-tricky-file-upload`
-- RCE escalation from a file-upload bypass. `local-file-inclusion-lfi-chain-the-bugs-to-pwn-an-organisation-lfi-unrestricted`
-- LFI chained with an unrestricted upload for RCE, confirms the "check for a nearby LFI sink"
habit pays off.

## Discovery methodology distilled from writeups corpus -- 2026-11-10

> Source: blog.nayeemislam.tech "Unveiling RCE on a Dutch Government website" (clean
> fetch via redirect).

- **A "converted/sanitized" display copy does not mean the original upload was
  discarded.** The app re-encoded uploads to JPG for display under a `conversions`
  subdirectory, but the raw original (here, an uploaded `.txt` file) was still sitting
  untouched in a separate, predictable numbered storage directory and directly
  fetchable by URL. Always hunt for where the unmodified original might still live,
  separate from whatever the app shows back to the user.
- **An unexplained URL path/subdirectory is a signal to investigate, not skip past.**
  The `conversions` segment in the response URL was initially glossed over; revisiting
  it (after stepping away from a stalled target and returning with fresh eyes) is what
  surfaced the raw-file storage pattern.
- **Escalation research after a confirmed primitive pays off.** Having already proven
  arbitrary file upload (no content-type/extension enforcement on the original storage
  path), reading a general file-upload-to-RCE technique writeup and applying it (a
  one-line PHP shell reading a `cmd` query param) turned a medium finding into full RCE
  — don't stop at the first confirmed primitive when a known escalation path exists.
- **No scanners or fuzzers were used** — the whole chain was manual, curiosity-driven
  probing of a single upload feature (profile picture) plus basic `crt.sh` subdomain
  recon. High-value bugs don't require heavy tooling.
