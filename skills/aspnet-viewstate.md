---
id: aspnet-viewstate
name: ASP.NET ViewState / MachineKey Forgery
phase: exploit
severity: critical
aliases: [viewstate, machinekey, aspnet-viewstate, viewstate-deserialization]
tags: [web, deserialization, dotnet, rce]
---

# ASP.NET ViewState / MachineKey Forgery

## When to use

Any classic ASP.NET Web Forms app that ships a `__VIEWSTATE` hidden field
(and usually `__VIEWSTATEGENERATOR`) on its pages. If the app's
`machineKey` (`validationKey`/`decryptionKey` in `web.config`) is one of the
many that have leaked publicly over the years (tutorials, Stack Overflow
answers, GitHub repos, default keys shipped by some hosting panels), the
ViewState's MAC can be forged against a known key, and a crafted ViewState
payload deserialized server-side -- this is a well-documented path to full
RCE (the same class Microsoft warned about after widespread 2023 exploitation
of leaked machine keys found on GitHub).

## Quick checks

1. View page source; confirm `__VIEWSTATE` and `__VIEWSTATEGENERATOR` hidden
   fields are present.
2. Note the `__VIEWSTATEGENERATOR` value (the "modifier") -- it's required
   for the key-matching step below.
3. Check whether ViewState is **MAC-only** (signed, not encrypted -- more
   common and easier) vs **encrypted+signed**. An unencrypted-but-signed
   ViewState is often human-readable after base64-decoding if you strip the
   trailing MAC bytes; a fully encrypted one requires a successful key-match
   before anything is readable.
4. Confirm `customErrors`/`EnableViewStateMac` configuration isn't visibly
   hardened (verbose `Yellow Screen of Death` stack traces on a tampered
   ViewState submission are themselves informational -- confirms
   deserialization is attempted server-side).

## Payloads / test cases

1. Try to MAC-decode the captured ViewState against the leaked-key dataset:
   `wordlist/orwa_aspnet-machinekeys.txt` (a large curated list of known/
   leaked `validationKey`/`decryptionKey` pairs).
2. On Windows (or a Mono-capable Linux box), the reference tool for this is
   `AspDotNetWrapper.exe` (a CLI wrapper, the same approach as the
   NotSoSecure "Blacklist3r" tool):
   ```
   AspDotNetWrapper.exe --keypath orwa_aspnet-machinekeys.txt \
     --encrypteddata <__VIEWSTATE value> --decrypt --purpose=viewstate \
     --modifier=<__VIEWSTATEGENERATOR value> --macdecode
   ```
   A hit returns the decoded ViewState object graph and confirms which
   key/purpose combination the app is using.
3. Once a key is confirmed, generate a malicious ViewState payload with
   `ysoserial.net` (`--generate -o base64 -g TypeConfuseDelegate -c "<cmd>"`
   or an appropriate ObjectDataProvider/ActivitySurrogateSelector gadget
   depending on target .NET Framework version), signed with the confirmed
   key and the correct `--generator`/`--viewstateuserkey` parameters.
4. Submit the crafted `__VIEWSTATE` as a normal form POST to the same page.
   A successful payload executes server-side before the page even renders.

## Detection & confirmation

1. Response-diff: a tampered-but-unsigned ViewState should produce a MAC
   validation error (`"Validation of viewstate MAC failed"` or similar); a
   successfully-forged one should NOT produce that error and instead behaves
   like a normal postback (or shows your injected command's side effect).
2. For blind confirmation of RCE, use a time-delay (`ping -n 15 127.0.0.1`
   / `timeout 15`) or an OOB callback per `AGENTS.md` section 12 (Collaborator
   domain only, never self-curl'd).
3. Reproduce 2x before treating a key hit as confirmed -- key lists can
   contain near-duplicates that look like false matches.

## Escalation

A confirmed key match + working deserialization gadget is full remote code
execution -- **Critical**, no further chain needed to justify severity.
Even a confirmed key match WITHOUT yet proving code execution (e.g. you can
decode but haven't built a working gadget chain) is still a strong P1/P2
lead: document the matched key clearly, note what's left to prove.

## Evidence to capture

- The exact `__VIEWSTATE` + `__VIEWSTATEGENERATOR` values from a baseline
  page load.
- The matched key/purpose/modifier from the decode step.
- The crafted malicious `__VIEWSTATE` value and the raw request that
  submitted it.
- Server-side proof (command output reflected, timing delay, or OOB
  callback) -- a key match alone is a lead, not yet a finding.

## Common false positives / pitfalls

- A page with `__VIEWSTATE` but `EnableViewStateMac=false` AND no
  `decryptionKey` matched is just unsigned/unencrypted state -- readable but
  not automatically a deserialization RCE path; check what the app actually
  deserializes from it.
- Key-list false positives: a "successful" decode that returns garbage
  rather than a plausible .NET object graph is not a real match -- confirm
  the decoded structure looks like real ViewState content.
- `__VIEWSTATEGENERATOR` changes per-page/per-control-tree -- always use the
  modifier from the SAME page response you captured the ViewState from.

## Related skills
- [[deserialization]]
- [[rce]]
