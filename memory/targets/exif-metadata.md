# EXIF / File-Metadata Disclosure — vuln-class knowledge base

> Distilled 2026-11-09 from skills2 corpus (`exif Vulnerability/exif_geo.md`) + writeups corpus.
> Reference material only — NOT a confirmed finding. Promote any specific instance through the
> normal Exploitability Gate (AGENTS.md §10) before reporting. Low-to-medium severity class on
> its own; gains severity when combined with cross-user access (IDOR) to someone else's upload.

## Attacker Model

Images carry EXIF metadata (GPS geolocation, device make/model, OS/software version, sometimes
internal file paths or thumbnails of other images via the "orientation cache"). If the
application does not strip this metadata before storing/serving an uploaded image, anyone who
can view that image — a public profile picture, a shared post, a support-ticket attachment —
can extract the uploader's precise location and device fingerprint. This is reportable
primarily when combined with a cross-user access path (the image is visible to users other
than the uploader, or reachable without the expected authorization).

## Testing Checklist

1. Identify every image-upload surface: avatar/profile picture, post/listing photos, chat
   attachments, support-ticket/KYC document uploads.
2. Upload a sample image with **known, verifiable** EXIF data — pull one from
   `github.com/ianare/exif-samples` (varying resolutions/sizes) rather than your own device,
   so the exact expected tags are known in advance.
3. Retrieve the served URL for the uploaded image (right-click → copy image address, or inspect
   element to get the raw `src`).
4. Run the served file through an EXIF reader (`exif.regex.info/exif.cgi` or `exiftool
   <file>`) and diff the tags against what you uploaded.
5. If GPS coordinates, device make/model, or software version tags **survive** the upload →
   serve round-trip, document which tags leaked and confirm whether the image is reachable:
   - by the uploader only (not reportable as a standalone finding — self-only)
   - by any other authenticated user (reportable — cross-user information disclosure)
   - publicly / unauthenticated (reportable, higher severity — mass PII exposure across all
     users who ever uploaded a photo with location services on)
6. Check whether the same image is served through multiple surfaces (full-size vs. thumbnail
   vs. CDN-cached copy) — a thumbnail pipeline that resizes (and incidentally strips EXIF) can
   mask a full-size original endpoint that still leaks raw metadata.

## Technique / Payload Library

- Known-EXIF test corpus: `https://github.com/ianare/exif-samples/tree/master/jpg` — multiple
  resolutions and file sizes, pre-populated GPS/device tags for a clean before/after diff.
- Online verification: `http://exif.regex.info/exif.cgi` — paste the served image URL directly.
- CLI verification / crafting: `exiftool -Comment='<payload>' pic.jpg` — note this same tool
  can also be used offensively to **inject** a payload into the EXIF `Comment` field as a
  secondary vector (see file-upload.md's "Image Shell" technique: write a PHP payload into
  EXIF metadata, then rename to a double extension to pair with an execution bug — that is a
  distinct, higher-severity RCE chain, not this disclosure class).

## Known False-Positive Patterns

- Many platforms intentionally strip EXIF on any resize/thumbnail step (most CDNs and image
  pipelines do this by default) — always test the **original/full-resolution** serving path,
  not just the thumbnail, before concluding metadata survives.
- GPS tags absent because the test device/image never had location services enabled is not a
  "fixed" finding — always use a sample image with confirmed GPS tags embedded, never rely on
  your own camera's possibly-GPS-disabled capture.
- If the image is only ever visible to the uploader (no cross-user or public reachability),
  this is self-disclosure, not a vulnerability — do not report.

## Evidence Requirements

- The uploaded sample image's known EXIF tags (GPS lat/long, device model) side-by-side with
  the EXIF dump of the retrieved served URL, showing the match.
- The exact served URL and the access context that reached it (anonymous / cross-user
  authenticated / uploader-only) — severity hinges entirely on this.
- Redact the actual GPS coordinates/PII from any shared evidence per AGENTS.md §8 hygiene;
  note the exposure class, don't publish real location data.

## Related Writeups

- H1 #906907 — "IDOR with Geolocation data not stripped from images": the canonical shape of
  this finding — an IDOR-reachable image endpoint combined with un-stripped EXIF GPS data.

## Sources

- `skills2/exif Vulnerability/exif_geo.md`
- Cross-reference: `memory/targets/file-upload.md` ("EXIF geolocation / metadata-not-stripped"
  section and the "Image Shell" EXIF-injection RCE chain)
