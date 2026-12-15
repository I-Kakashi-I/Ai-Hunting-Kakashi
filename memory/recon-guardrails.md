# Recon Guardrails — hard rules earned the hard way

Every rule below exists because the thing on the left actually happened during
the inDrive run. "Enforcement" is the code that now makes the mistake
impossible or loud, so a future session does not have to remember the story.

Read this before starting any recon job. If a rule conflicts with a clever
idea, the rule wins.

---

## 1. Scope

### 1.1 Crawlers must be field-scoped, then filtered

**Happened:** katana ran without `-fs rdn`, followed outbound links, and
produced **5,911,557 lines of which 42,849 (0.72%) were in scope** — it crawled
instagram.com, carnegieendowment.org, mktorest.com. 2 GB of disk, plus
out-of-scope requests.

**Rule:** every crawler runs with an explicit field/root scope flag AND its
output passes through `scope_filter.py` before anything reads it.

```bash
katana ... -fs rdn -o out.raw
python3 scope_filter.py out.raw > out.txt && rm -f out.raw
gau --subs "$d" >> hist.raw
python3 scope_filter.py hist.raw > hist.txt && rm -f hist.raw
```

**Enforcement:** `_filter_public_file()` in `indrive_recon2.py`,
`in_scope()` in `indrive_recon3.py`, `scope_filter.py`, and rule 1.3.

### 1.2 The exclusion list lives in code, not in your head

Program ineligible items are a regex module, applied before every probe and
again when OSINT phases merge new hostnames.

**Enforcement:** `EXCLUDED_HOSTS` / `EXCLUDED_HOST_RE` in `indrive_recon2.py`;
`EXCLUDED` in `scope_filter.py`; documented in `testing/<target>/notes/scope.md`.

### 1.3 A scope ratio below 50% is a bug, not a big corpus

If a collected corpus is mostly out of scope, the collection is wrong — stop
and fix the collector instead of filtering and moving on.

**Enforcement:** `guard_scope_ratio()` in `recon_guard.py` (warns below 0.5).

---

## 2. Never trust a zero

### 2.1 Empty output must be distinguishable from broken output

**Happened three times in one night:**
- Shodan returned `total=0` for every query because `fields` + `minify` are
  mutually exclusive → HTTP 400 → parsed as "no results".
- Every gf bucket was `0` because `~/.gf` did not exist.
- The same buckets stayed `0` on retry because `gf` was not on `PATH` in a
  non-interactive shell and the `|| : > file` swallowed `command not found`.

**Rule:** before a phase is allowed to report a count, assert the phase *could*
have produced output: the binary exists, the config exists, the input is
non-empty, and the tool exited 0.

**Enforcement:** `recon_guard.require_tools()`, `guard_gf_patterns()`,
`guard_yield()`. A phase that produces 0 while its input has >100 candidate
rows raises instead of writing an empty file.

### 2.2 Never `|| true` a step whose result you are about to trust

`|| true` is fine for a best-effort enrichment. It is forbidden for anything
whose output count you later report.

---

## 3. Cost and throughput

### 3.1 Probe each host once

**Happened:** the first driver ran httpx twice (once `-json`, once text) —
doubling the slowest phase. Derive the text view with `jq` from a single JSONL.

### 3.2 Drop unroutable hosts before probing

**Happened:** 1,583 private-only (`10.x`) hosts each burned the full timeout.
Throughput collapsed and the run looked "hung".

**Rule:** resolve first, keep hosts with ≥1 public A record, only then probe.

### 3.3 Timeouts must be shorter than the patience of the job

`-timeout 8 -retries 0` for discovery sweeps. `-rl 5 -t 5` stays (policy), but
bound the input (`MAX_HOSTS`) so a 10k-host domain cannot eat the whole job.

**Enforcement:** `MAX_HOSTS` + per-step `timeout-minutes` in CI, `_filter_public_file`
on the VPS.

### 3.4 Any O(hosts x templates) scanner needs a wall-clock budget

**Happened:** nuclei on 545 URLs with the default template set at `-rl 5` sat
at 0 findings for 18+ minutes. That is not "nothing found" — it is "not
finished", and at that rate it would run for hours.

**Rule:** wrap template scanners in `timeout <budget>`, always write results
incrementally (`-o` streams), and report *partial* results with the budget
stated. Never report a mid-run scanner as a negative.

```bash
timeout 3600 nuclei -l live.txt -severity high,critical -rl 5 -c 5 -o out.txt || true
echo "nuclei ran under a 60-minute budget; results are partial if it hit the cap"
```

Reduce the work instead of the rate: `-severity high,critical`, `-tags cve,exposure`,
or run per-host with a named template set.

---

## 4. Shell and quoting (Windows → VPS)

### 4.1 Never inline a complex remote command

PowerShell mangles `&`, `<`, `||`, `$(...)`, and JSON passed to `curl -d` (it
returns `Problems parsing JSON`). Each mangling costs a failed round trip.

**Rules:**
- Write the logic to a `.sh`/`.py` file, upload with `put_file.py`, run
  `bash /path/script.sh`.
- JSON bodies: write a file, send with `--data-binary @file`.
- PowerShell: use `'single'` quoting for regexes and SQL; there is no
  backslash escaping.
- `$ErrorActionPreference='Stop'` breaks scripts that call `adb`/`emulator`
  (warnings go to stderr). Use `'Continue'` + `$PSNativeCommandUseErrorActionPreference = $false`.

### 4.2 Non-interactive shells have no `~/go/bin` on PATH

Call tools by absolute path (`~/go/bin/gf`) or `export PATH="$HOME/go/bin:$PATH"`
at the top of every script.

---

## 5. VPS jobs and the watchdog

### 5.1 Every long job is launched the watchdog's way

```bash
printf '%s' '<command>' > ~/recon/logs/<job>.cmd
tmux new-session -d -s <job> \
  '(<command>) 2>&1 | tee ~/recon/logs/<job>.log; ec=$?; echo EXIT_CODE=$ec >> ~/recon/logs/<job>.log'
```

No sidecar = no supervision. No `EXIT_CODE` trailer = the watchdog cannot tell
success from failure.

### 5.2 Do not fight the watchdog

**Happened:** killing a supervised tmux session made the watchdog's headless
Claude relaunch the *old* script while I was editing the new one.

**Protocol when deliberately restarting a supervised job:**
1. `pkill -f "autonomous ops watchdog for this VPS"` (stop the in-flight fix).
2. Kill the tmux session.
3. Reset the job's retry counter in `~/recon/watchdog/state.json`.
4. Relaunch with the sidecar pattern.

**Enforcement:** `restart_recon.sh` does all four.

### 5.3 Archive finished one-off jobs

A `.log` with no session and no `EXIT_CODE` looks "failed" to the watchdog and
wastes its 3 retries. Move finished one-shots to `~/recon/logs/archive/`.

---

## 6. Mobile / Android

- A **Play Store** AVD cannot be rooted — no `adb root`, no writable `/system`,
  no system CA, no `frida-server`. Use a `google_apis` image.
- `avdmanager` needs `JAVA_HOME` to a JDK 17+ and `SKIP_JDK_VERSION_CHECK=1`.
- On these images `su` is toybox and rejects `su -c`; after `adb root` the shell
  is already uid 0 — run commands directly.
- `adb remount` needs a reboot after it enables overlayfs, then remount again.
- Mirrors lie: verify the downloaded APK is a ZIP (`PK` magic) and unwrap XAPK
  (nested `.apk` files) before treating it as an APK.
- Split installs: pass **all** splits to `install-multiple`; a base-only install
  fails with `INSTALL_FAILED_MISSING_SPLIT`, and arm64 splits can still install
  on an x86_64 emulator.

---

## 7. Secrets

- API keys live in `~/.<service>_key`, mode `0600`, loaded by a launcher script.
  Never inline a key in a tmux command, a `.cmd` sidecar, or a repo file — the
  sidecar is written to disk and the log is world-readable.
- GitHub/GitHub-Actions work: send JSON from a file, never from an inline `-d`.
- Rotate any token that was pasted into a chat.

---

## 8. Verification protocol (applies to every deliverable)

A phase is not done because the script exited 0. It is done when:

1. **Counts are plausible** — compared against the previous phase's candidate
   count (e.g. live ≤ resolved ≤ candidates).
2. **A sample is eyeballed** — 5 rows, do they look like the target?
3. **The negative case is explained** — if a bucket is empty, say *why*
   (no params / tool missing / WAF), never leave a silent 0.
4. **Evidence is pulled locally** into `testing/<target>/…`, not left only on
   the VPS.
5. **The ledger is updated** with numbers, defects, and leads.

---

## 9. Pre-flight (run before every job)

```bash
python3 ~/recon/indrive/recon_preflight.py
```

Checks binaries, `~/go/bin` on PATH, `~/.gf` patterns, scope module, disk
headroom, and whether a supervised job is already running. Non-zero exit means
do not start.

## 10. Post-run acceptance

```bash
bash ~/recon/indrive/vps_results.sh
```

Fails the "plausible counts" and "explained zeros" checks from §8 by eye, in
one screen.
