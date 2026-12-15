---
id: windows-command-injection
name: Windows Command Injection (BatBadBut / CreateProcess batch-file quirk)
phase: exploit
severity: high
aliases: [batbadbut, windows-cmd-injection, cmd-exe-injection, batch-file-injection, createprocess-injection]
tags: [windows, injection, rce]
---

# Windows Command Injection (BatBadBut)

Credit: RyotaK (GMO Flatt Security), ["BatBadBut: You can't securely execute
commands on Windows"](https://flatt.tech/research/posts/batbadbut-you-cant-securely-execute-commands-on-windows/)
(2024) — multi-language vendor vulnerability (CERT/CC VU#123335; patches or
documentation updates in Node.js, PHP, Rust, Haskell; "won't fix" in Java;
documentation-only in Go/Python/Ruby/Erlang).

## When to use

Target is a Windows server/service/CLI tool, written in ANY language, that
executes an external command where **any part of the command arguments is
attacker-influenced** — even if the application uses an argument-array API
(`spawn(cmd, [args])`, `exec.Command(cmd, args...)`, etc.) specifically to
avoid shell injection. This bug bypasses that protection because the
vulnerable layer is Windows' own `CreateProcess`, not the application's
shell-escaping.

Trigger conditions (per the flowchart in the original research):
1. The application executes a command on Windows.
2. The command run is either an explicit batch file (`.bat`/`.cmd`) OR has
   **no file extension specified** (Windows' `PATHEXT` includes `.bat`/
   `.cmd`, so an attacker-plantable or coincidentally-named batch file on
   `PATH` can get picked up even when the developer meant to run a `.exe`).
3. User-controlled input reaches the command's **arguments**.
4. The language runtime's argument-escaping doesn't specifically account for
   `cmd.exe`'s parsing rules (most don't, by default — this is the actual bug).

## Root cause (why argument-array APIs don't save you here)

`CreateProcess()` on Windows can't execute a batch file directly — Windows
implicitly spawns `cmd.exe /c <batfile> <args>` under the hood whenever a
`.bat`/`.cmd` is the target, **even if the calling application never
mentioned `cmd.exe`**. Most runtimes correctly escape arguments for a normal
`.exe` (backslash-escaping, matching Unix conventions), but `cmd.exe` uses
completely different, famously inconsistent parsing rules (caret `^` as the
escape character, variable expansion happening *before* quote parsing, etc.).
The mismatch between "how the runtime escaped it" and "how `cmd.exe` actually
parses it" is the injection point.

## Quick checks

1. Identify any external command execution on the Windows target/service
   (CLI tool, Windows service, IIS/CGI handler, build pipeline runner).
2. Check whether the command run omits a file extension, or is explicitly
   a `.bat`/`.cmd` — grep source/config/docs for the invocation if source is
   available; otherwise infer from behavior (a `.bat` dropped next to a
   same-named `.exe` on `PATH` will shadow it).
3. Identify exactly which argument(s) carry user input.
4. Confirm the runtime/language in use against Appendix B status in the
   original research — Java is "won't fix" (always worth testing); Go/
   Python/Ruby only got documentation updates (still exploitable if the app
   doesn't follow the advisory); Node.js/PHP/Rust/Haskell got runtime
   patches (check version against the advisory date).

## Payloads / test cases

Minimal PoC shape (language-agnostic — this is what gets passed as ONE
argument-array element, not shell-concatenated):
```
"&calc.exe
```
i.e. a leading double-quote followed by `&<command>`. When this reaches a
`.bat`/extensionless command via `CreateProcess`, the unmatched quote breaks
out of `cmd.exe`'s quoting and `&` chains a new command.

If naive double-quote-escaping via caret (`^"`) appears to be in place,
test the deeper bypass using `cmd.exe`'s pre-quote variable expansion —
confirm with the built-in `%CMDCMDLINE%` variable (always present, contains
a double quote via substring extraction) rather than needing a custom env
var:
```
cmd.exe /c 'echo "%CMDCMDLINE:~-1%&calc.exe"'
```
This proves that caret-escaping `"` alone is insufficient, because `cmd.exe`
expands `%...%` variables *before* parsing quotes — so a `"` smuggled in via
variable expansion still breaks out even when literal `"` in the input was
escaped.

## Detection & confirmation

1. Non-destructive canary first: use a command with an observable but
   harmless side effect appropriate to the context (timing delay, a file
   write to a scratch path you control, or an OOB callback per AGENTS.md
   section 12 — never `calc.exe`-style GUI pops against a real target).
2. Confirm server-side execution, not a client-rendering artifact — command
   output should appear in a log, a response body, a file write, or an OOB
   callback.
3. Reproduce 2x. Note the exact runtime/language/version in the evidence —
   this bug's exploitability is version- and patch-state-dependent per
   Appendix B of the source research.

## Escalation

Confirmed command execution on a Windows host via this path is **Critical**
(RCE) regardless of the vendor's library-level CVSS score — per CVSS v3.1's
own scoring guidance, library CVSS scores assume worst-case and must be
recalculated for the actual application context; don't just cite the
upstream CVE's CVSS number as your severity without validating exploitability
in the specific application end-to-end.

## Evidence to capture

- The exact argument value that triggered execution, and which runtime/
  language/version/patch-level is in use.
- Proof the command executed where the app runs (not client-side).
- For the deeper bypass, show both: (a) that literal `"`/`&` alone is
  blocked/escaped, and (b) that the `%CMDCMDLINE%`-based bypass still works
  — this distinguishes "basic case, likely already patched" from "needs the
  vendor's actual CVE".

## Common false positives / pitfalls

- Testing against a `.exe` target (not `.bat`/`.cmd`/extensionless) — this
  bug is specific to Windows implicitly invoking `cmd.exe` for batch files;
  a correctly-escaped `.exe` invocation is not affected by this class.
- Assuming a patched runtime version is still vulnerable — check the
  Appendix B status (Node.js/PHP/Rust/Haskell have real patches; confirm
  the target's runtime version against the fix date) before reporting.
- Reporting the upstream library's CVSS score as the application's severity
  without validating that the specific trigger conditions (extensionless/
  batch command + attacker-controlled argument) actually hold here.

## Related skills
- [[race-condition]]
- [[rce]]
