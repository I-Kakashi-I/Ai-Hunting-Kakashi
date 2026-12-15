# The QR code that lied to everyone

- source: `medium`
- date: 2026-12-03

**source:** medium
**date:** 2026-12-03
**url:** https://medium.com/@collegegamerff/the-qr-code-that-lied-to-everyone-54d7a93cf9a3
**entry point:** POST /api/v1/<document>.upload-url with an anonymous bearer token copied from any page's HTML source, plus the public viewer GET /view/<Code>
**precondition:** none — no account, no session; the victim's QR Code is public by design (printed, photographed, forwarded)
**trust boundary:** endpoint allow-list on the anonymous token vs ownership of the document the caller names
**bypass:** the signed token (sub "assistant", aud ["public"], UserID "") is handed to every visitor in page HTML and its ~19-endpoint allow-list is enforced, but no code path compares the caller-supplied document Code against an owner; POST upload-url with the victim's Code returns 200 with a cloud-signed upload URL for the live object, and PUT replaces the bytes; the attacker also controls the signed content type, and the public viewer's 302 redirects to the same object path, so the QR code now serves attacker content
**proof method:** end-to-end on the researcher's own document, then cross-account: a second throwaway account's document overwritten via the anonymous token while its owner watched; read of another user's documents and private notes, unpublished draft flipped 404 -> 302, document removed from both owner lists while still publicly reachable; accepted report, hall of fame
**fp trap:** a token in page source is not automatically a finding — the finding is the missing ownership check behind it; stored XSS, SQLi, token-secret cracking and filename-traversal variants were all tested and failed, and are documented as negatives
**chain opportunity:** anonymous token -> BOLA write -> content-type control -> QR-code trust anchor serves phishing; test every anonymous/public token the same way: what does it let you open, and is any ID you supply checked against the caller? Compare signed write paths against public read/redirect paths — identical paths prove a true overwrite, not a poisoned copy
**tags:** bola, broken-access-control, idor, medium
