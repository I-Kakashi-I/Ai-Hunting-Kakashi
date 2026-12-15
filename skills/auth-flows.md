---
id: auth-flows
name: Auth Flows (login / register / OTP / magic-link / password-reset / 2FA)
phase: exploit
severity: info
aliases: [auth-flows, login-flow, registration-flow, register-flow, signup-flow, otp, otp-retrieval, email-otp, sms-otp, magic-link, magic-link-login, email-verification, verify-email, account-verify, password-reset, forgot-password, reset-link, totp, 2fa, two-factor, mfa-code, security-question, code-retrieval, mail-reader, gmail-imap, gmail-reader, imap-reader]
tags: [auth, identity, workflow, infra]
---

# Auth Flows — code retrieval + submission playbook

Operational companion to `skills/disposable-identity.md`. That skill answers **where the mailbox/number comes from**; this skill answers **how to get the code or link out of it and submit it back into the target**, across every real login/register/OTP/reset shape.

Trigger on: `login`, `register`, `signup`, `otp`, `magic-link`, `password-reset`, `forgot-password`, `email-verification`, `2fa`, `totp`, `security-question`, or any step where the target hands the agent a one-time code/link out-of-band.

## 0. Decision tree — which identity source for this flow?

Read the current target's `login.md` + `accounts.md` first, then pick the FIRST matching row:

| If … | Source | Code-retrieval mode |
|---|---|---|
| Master provided the target's **shared/provisioned account** (program gave it) | that account | none — just log in |
| Flow is **primary-user context** for a reportable finding | `accounts.md` → `Primary mail inbox` (owned Gmail / Proton / custom) | §2 IMAP (preferred) or §3 Chrome MCP |
| Flow needs a **second / third / cross-tenant / invite-abuse** account | `skills/disposable-identity.md` (mail.tm / smailpro) | §4 disposable-mail retrieval |
| Flow is **SMS-OTP** on a reportable finding | `accounts.md` → `Primary mobile number` | §5 owned SIM (human-in-loop) |
| Flow is **SMS-OTP** for a secondary/throwaway account | `skills/disposable-identity.md` SMS tier (sms-activate / receive-smss) | §5 disposable-SMS retrieval |
| Flow needs **TOTP** (authenticator app) | `accounts.md` → `2FA` row carries the seed | §6 TOTP computation |
| Flow asks a **security question** | `login.md` / `accounts.md` per-target | §7 lookup |
| Target is a **self-hosted lab with no SMTP** (juice-shop, DVWA) | — | flow is N/A — do not invent an inbox |

If no row matches, STOP and ask Master. Never invent an identity mid-session.

**Default rule** (from memory `feedback_never_use_master_personal_email_for_test_accounts.md`): on BBP targets, prefer disposable-identity over Master's personal email even if Master initially says "use my email"; ask once, then default yes.

## 1. Flow shapes — what to do with the retrieved code/link

The retrieval mechanism (§§2-7) is independent of the flow shape. Pick the shape first, then the source.

### 1.1 Registration + email verification (link, not code)

1. Submit the registration form (target tab).
2. Poll the configured mail source for a message from the target's `noreply@` / `verify@` sender, max 60 s.
3. Extract the **verification URL** — regex `https?://[^\s"'<>]+(verify|activate|confirm|token)[^\s"'<>]*`. Pick the FIRST that contains the target's host or a well-known redirector controlled by the target.
4. Open the URL in the **same browser session** (Chrome MCP `new_page` or navigate current tab). Some flows bind the token to the session cookie or request IP — opening cookieless from curl fails silently.
5. Confirm the target UI shows "email verified" OR the next-step form is reachable.

### 1.2 Login + email OTP (2FA step)

1. Submit username + password; target redirects to `/verify`, `/2fa`, `/challenge`, etc.
2. Poll mail source for a message carrying a **numeric code**. Regex `\b\d{4,8}\b` on the body; typical lengths 4/6/8.
3. Type the code into the target's OTP input, submit, confirm session established (check for post-auth cookie / dashboard load).
4. If the code expires mid-flow (common 60-120 s TTL), re-request from the target UI, then re-poll for the newer mail (sort by timestamp, newest wins).

### 1.3 Magic-link login

1. Submit email on the login page.
2. Poll mail source for a message from the target; extract the magic-link URL.
3. Open the link in the **same tab or session** the request came from. Many flows bind the token to UA + IP + session cookie; opening from a clean curl works but strips the browser state you probably want for later testing.
4. Confirm the redirect to the authenticated UI. **Pitfall:** magic links are usually single-use — if the agent clicks it from Chrome and again from a script, the second click fails.

### 1.4 Password reset (forgot-password)

1. On `/forgot-password`, submit the mailbox.
2. Poll mail source for the reset-link message.
3. Open the link in the same browser session (same binding caveats as magic-link).
4. On the reset-form page, set a new password (write it to `accounts.md` under that target's row, or to a session note if it's throwaway).
5. Return to the login page, verify the new password works.
6. **Cross-user reset tests:** for IDOR / auth-bypass experiments where the reset is for a **victim** account (not Master's), use the disposable mailbox you provisioned for that persona, never Master's inbox.

### 1.5 TOTP 2FA (authenticator app)

1. Read the base32 seed from `accounts.md` → `2FA | TOTP seed` for this account.
2. Compute the current code:
   ```bash
   oathtool --totp -b "<seed>"
   ```
   or:
   ```python
   import pyotp; print(pyotp.TOTP("<seed>").now())
   ```
3. Submit within the 30 s window. If the step boundary is close (`now() % 30 > 27`), wait for the next tick and recompute — a code that expires in-transit yields a false auth-fail.

### 1.6 Security question

Look up the answer in `login.md` (current target) or `accounts.md` (per-target row). No retrieval; just submit.

### 1.7 Device-trust / "trust this device" step

Most flows let the user skip this. Don't tick the box — every test session should re-hit the OTP path. If the target forces trust, note it in the ledger; a forced-trust cookie survives across hunts and can hide a 2FA bypass.

## 2. Gmail IMAP — preferred when `accounts.md` has an app password

Gmail (and any IMAP mailbox: Proton Bridge, Outlook/Office 365, custom-domain) is the fastest path because no browser tab is involved — the agent reads codes directly over IMAP, types them into the target.

**Pre-req:** `accounts.md` → `Primary mail inbox` row must carry `IMAP host / port` and `App password`. If Master gave a raw Gmail password but no app password, see §3 (browser mode) first and tell Master how to enable an app password.

### Minimum IMAP flow (helper: `scripts/mail_reader.py` — write on first use)

```python
import imaplib, email, re, time
from email.header import decode_header

def fetch_code(user, app_password, sender_contains, timeout=60,
               host="imap.gmail.com", port=993, folder="INBOX",
               code_regex=r"\b\d{4,8}\b"):
    deadline = time.time() + timeout
    while time.time() < deadline:
        m = imaplib.IMAP4_SSL(host, port); m.login(user, app_password)
        m.select(folder)
        typ, data = m.search(None, 'UNSEEN')
        for mid in reversed(data[0].split()):              # newest-first
            _, msg_data = m.fetch(mid, "(RFC822)")
            msg = email.message_from_bytes(msg_data[0][1])
            frm = str(email.utils.parseaddr(msg["From"])[1])
            if sender_contains and sender_contains not in frm:
                continue
            body = _body_text(msg)
            match = re.search(code_regex, body)
            if match:
                m.store(mid, "+FLAGS", "\\Seen")           # mark read
                m.logout()
                return match.group(0), body
        m.logout(); time.sleep(3)
    return None, None

def fetch_link(user, app_password, sender_contains, timeout=60,
               link_regex=r"https?://[^\s\"'<>]+"):
    # same as fetch_code but regex returns URL; pick first matching the target host
    ...
```

- Mark the message `\\Seen` after use so polling doesn't re-fire.
- Gmail-specific: use `X-GM-RAW` for advanced search (`from:verify@target newer_than:5m`) via `m.search(None, "X-GM-RAW", '"from:x newer_than:5m"')`.
- Delete / archive after a reportable test: `m.store(mid, "+FLAGS", "\\Deleted"); m.expunge()` — keeps the mailbox hygienic and avoids triager seeing a cluttered inbox if screenshots leak.

### Google app password (one-time setup, if Master hasn't done it)

1. Google Account → Security → 2-Step Verification (enable if off).
2. 2-Step Verification → App passwords → generate "Hunting Agent / IMAP".
3. Store the 16-char password in `accounts.md` → `Primary mail inbox` → `App password`. Never write the real account password there.

If Master's Google account has Workspace admin controls disabling app passwords, fall back to §3.

## 3. Owned-mail via Chrome MCP (browser mode)

Use when:
- IMAP is unavailable (admin-disabled app passwords, provider without IMAP).
- Flow needs rendered HTML the IMAP body text doesn't preserve (image-only OTP, button-only magic links).
- Master explicitly asks for the browser path (visual confirmation).

### Flow

1. `firefox-browser-control` (hunt browser) or `chrome-devtools-mcp` — new tab, navigate to the inbox URL (`https://mail.google.com/mail/u/0/#inbox` for the primary Gmail; adjust `u/<n>` if Master has multiple Google accounts — the right one is listed in `accounts.md`).
2. If not logged in: fill email → Next → password → Next. If 2FA prompts, compute TOTP per §1.5 and submit. **Never prompt Master interactively for a Google password mid-hunt — if the account isn't already logged in and credentials aren't in `accounts.md`, stop and ask.**
3. Poll the inbox for a new message: `wait_for` an element matching the target's sender/subject, or re-fetch the DOM every 3 s via `evaluate_script`.
4. Click the top message; extract the body text (`evaluate_script` returning `document.querySelector('.ii.gt').innerText`) or follow the magic-link button directly.
5. **Return to the target tab** to type the code. Chrome MCP: switch to the stored target `tab_id`. Firefox MCP: `browser_tabs select`.

### Window discipline (MUST)

- Target tab stays open the entire flow — some targets detect navigation-away as session abandonment.
- Mail tab is a **separate tab**, never a navigation on the target tab.
- If the hunt browser profile has Multi-Account Containers (operator's Firefox has this), isolate the mail tab from the target's container so cookies don't bleed.

## 4. Disposable mail (temp-mail) — retrieval

Provisioning: see `skills/disposable-identity.md` (mail.tm API primary, smailpro Chrome-MCP fallback, scripts/temp_mail.py helper).

Retrieval mechanics are identical to §2 in spirit — poll, regex, extract, submit — but the API differs:

### mail.tm

```
GET  /messages                              Authorization: Bearer <JWT>
# newest first; poll every 2-3 s
GET  /messages/<id>                         full message w/ "text" + "html"
```

Extract code via regex on `text`; extract link via regex on `text` or by parsing `html` anchors. Delete the mailbox after the test: `DELETE /accounts/<id>`.

### smailpro / temp-mail.org / mailinator / YOPmail (Chrome MCP)

Treat as §3 browser-mode but against the temp-mail inbox URL instead of Gmail. **Public-inbox providers (mailinator, YOPmail, receive-smss) are world-readable** — never use them to receive password-reset or account-takeover tokens for anything reportable.

## 5. SMS OTP

### 5.1 Owned SIM (primary mobile from `accounts.md`)

The agent cannot read the SIM directly. Workflow:

1. Submit the phone from `accounts.md` → `Primary mobile number` to the target.
2. Output a message to Master: `[Master] SMS OTP sent to <+XXXXXXXXXXXX>. Paste the code when you have it, or type "skip" to abort.`
3. Wait for the paste; submit it to the target.
4. Log the flow (no code value in the ledger — redact).

Use this only when a reportable finding requires a real, identifiable number — fintech / KYC / banking / anything that blocks sms-activate ranges. Otherwise prefer §5.2.

### 5.2 sms-activate.org API (disposable)

Provisioning + the full API flow is in `skills/disposable-identity.md`. Retrieval reduces to:

```
poll GET  /stubs/handler_api.php?api_key=<K>&action=getStatus&id=<activationId>
         -> STATUS_WAIT_CODE  | STATUS_OK:<code>  | STATUS_CANCEL
```

On `STATUS_OK:<code>`, submit to the target's OTP input and finalize the rental (`action=setStatus&status=6`). On a 180 s timeout with no code, cancel (`status=8`) and switch provider.

### 5.3 Public-SMS pages (receive-smss, sms-receive-free)

Chrome MCP scrape — same shape as §3 but against the public-number page. Treat as burn-after-use and public-readable.

## 6. TOTP (2FA)

Covered in §1.5. The only extra operational note: if Master pastes a **QR-code image** into the session, don't try to OCR it — decode with `zbarimg` or `python-qrcode-decoder` to get the `otpauth://totp/...?secret=<base32>` URI, extract the `secret` query param, and that's the seed. Store the seed in `accounts.md` under the right account's 2FA row; never commit the QR image.

## 7. Security questions

Static lookup. No skill-specific logic. If the target asks a question that isn't in `login.md`/`accounts.md`, STOP and ask Master — do not guess.

## 8. Hygiene & audit trail

Every retrieved code or link, every account used, every password set:

1. Append to `testing/<root>/<sub>/notes/accounts-used.md`:
   `<ISO-timestamp> | <identity> | <flow: login-otp|registration|magic-link|reset|totp|sms> | <code/link-redacted> | <source: imap|chrome|mail.tm|sms-activate|…> | <result: success|expired|wrong|aborted>`.
2. Append one line to `memory/CONTEXT_LEDGER.md` per non-trivial flow (first login per target, every password reset, every cross-user retrieval). Keep code values redacted — the ledger is committed.
3. IMAP app passwords, sms-activate API keys, TOTP seeds: `accounts.md` only (gitignored). If one of these appears in a tracked file, rotate immediately — same rule as `login.md` §4.
4. Evidence screenshots that include a retrieved code: redact before committing. The OTP is ephemeral but the screenshot is forever.
5. Magic-link / reset URLs captured in notes: redact the token (`...?token=REDACTED`) in anything that will be committed. Keep the raw link in the `scratchpad/` or `scripts/.tmp/` while the test runs, then delete.

## 9. When NOT to use this skill

- Self-hosted lab with no SMTP (`juice-shop.local` is the canonical case — `login.md` already says N/A).
- Target's flow is purely UI state machine with no out-of-band code.
- Master explicitly says "I'll paste the code" (rare — treat as §5.1 flow regardless of channel).

## 10. Helper scripts (write on first use, commit to `scripts/`)

| Script | Purpose | First-write trigger |
|---|---|---|
| `scripts/mail_reader.py` | IMAP poll + regex extract (§2 full flow) | First IMAP-mode retrieval |
| `scripts/temp_mail.py` | mail.tm API wrapper (already referenced in disposable-identity) | First mail.tm retrieval |
| `scripts/totp.py` | TOTP computation from base32 seed | First TOTP flow |
| `scripts/sms_activate.py` | sms-activate.org API wrapper | First disposable-SMS flow |

All helpers: no secrets in-code — read from `accounts.md` or `.env`. Exit non-zero on timeout. Print the retrieved code to stdout only, never a log file.

## 11. Resolver registration

Registered in `runtime/registry.json` under `auth`, phase `exploit`. Aliases cover: `login`, `register`, `signup`, `otp`, `magic-link`, `password-reset`, `forgot-password`, `email-verification`, `2fa`, `totp`, `security-question`, `code-retrieval`, `mail-reader`, `gmail-imap`. The resolver returns this skill whenever a scenario touches login, registration, or any out-of-band code/link submission. Pairs with `skills/disposable-identity.md` when a disposable mailbox/number is needed, and with `skills/firefox-browser-control.md` when the browser path is active.

## 12. Quick checklist for the agent

Before entering any auth flow:

- [ ] Flow shape identified (§1).
- [ ] Identity source picked per the §0 decision tree.
- [ ] Code-retrieval mode picked (§2 IMAP / §3 Chrome / §4 temp-mail / §5 SMS / §6 TOTP / §7 lookup).
- [ ] If IMAP: app password present in `accounts.md`; helper script exists or will be written now.
- [ ] If Chrome mode: target tab's `tab_id` captured so the agent can return after reading mail.
- [ ] Ledger line + `accounts-used.md` row drafted before the flow runs (so you can't forget after).
- [ ] Code / token redaction plan for screenshots and notes.

When the flow completes: mark the message `\\Seen` (IMAP) or close the rental (sms-activate) or dispose the mailbox (mail.tm), and update the ledger entry with the result.
