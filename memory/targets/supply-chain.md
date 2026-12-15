# Software Supply-Chain Attack Surface (Dependency Confusion, CI/CD, Registries) — vuln-class knowledge base

> Distilled 2026-11-09 from skills2 corpus + writeups corpus. Reference material only —
> NOT a confirmed finding. Promote any specific instance through the normal Exploitability
> Gate (AGENTS.md §10) before reporting. **Recon/identification only** — actually publishing a
> typosquat/dependency-confusion package is EXTERNAL-OFFENSIVE and requires explicit written
> sign-off; it can affect the whole npm/PyPI ecosystem, not just the target.

## Attacker Model

The target's build pipeline trusts names and references it doesn't fully control: internal
package-scope names leaked in JS bundles/APKs/SBOMs that are unclaimed on public registries
(dependency confusion), third-party GitHub Actions pinned to mutable tags that can be
repointed, `pull_request_target` workflows that run attacker-controlled PR content with repo
secrets, and public Docker images/SBOMs that leak internal names or secrets in layers. None of
this requires touching the target's internal network — it's all public-registry and
public-GitHub reconnaissance.

## Testing Checklist

1. Discover the target's GitHub org (brand-name guesses, employee profile reverse-lookup).
2. `gh repo list <org> --json name,visibility` — flag names matching
   `internal|infra|deploy|config|secret|setup|sdk|api`.
3. Extract internal package-scope names from JS bundles (`@[a-z-]+/[a-z-]+`), `package.json` in
   public repos, and `requirements.txt`.
4. For each internal-looking name, check registry claim status:
   `curl -sI https://registry.npmjs.org/<name>` / `curl -sI https://pypi.org/project/<name>/` —
   `404` = unclaimed = dependency-confusion *candidate*, not yet a confirmed vuln.
5. Severity gate before claiming dependency confusion: confirm (a) the build system resolves
   from the public registry, not a scope-mapped internal one, AND (b) the name is actually
   referenced in a real `package.json`/`requirements.txt` used by CI, not dead code.
6. Scan `.github/workflows/*.yml` for `pull_request_target`, `${{ github.event.* }}`
   interpolated into `run:` blocks, and third-party actions pinned to a mutable tag
   (`uses: org/repo@v1`/`@main` instead of a 40-char commit SHA). Use `zizmor` for automated
   flagging.
7. Pull public GitHub Actions run logs and grep for leaked secrets
   (`token|key|secret|password|credential|aws_`).
8. Mine public Docker Hub / GHCR images for the org: list tags, `docker pull`, `docker save` +
   extract layers, run `trufflehog filesystem` over the extracted tree.
9. Pull SBOMs (SPDX/CycloneDX) or lockfiles from GitHub releases; cross-reference exact versions
   against `osv.dev` for known CVEs in the dependency tree.
10. Check for compromised/historically-weaponized CDNs embedded in the target's HTML/JS
    (e.g. polyfill.io, compromised 2024).

## Technique / Payload Library

```bash
# Dependency-confusion candidate check
NAME="@target-internal/utils"
curl -sI "https://registry.npmjs.org/$NAME" | head -1     # 404 = registerable

# GitHub Actions injection sinks
grep -E 'pull_request_target' .github/workflows/*.yml
grep -E '\$\{\{[^}]*github\.(event|head_ref|pull_request)[^}]*\}\}' .github/workflows/*.yml
grep -E 'uses: *[^ ]+/[^ ]+@(v?[0-9]+([.][0-9]+)*|main|master|latest)\b' .github/workflows/*.yml \
  | grep -v '@[0-9a-f]\{40\}'   # mutable-tag third-party action

# Typosquat candidate generation (recon only — never publish without sign-off)
python3 -c "
name='react-router-dom'
for i in range(len(name)):
    print(name[:i] + name[i+1:])
"
```

**Severity table (from skills2):**

| Finding | Severity |
|---|---|
| Internal name unclaimed + no scope-mapping + actually in builds | Critical — dep-confusion RCE |
| `pull_request_target` + secrets + PR-controlled exec | Critical — org-wide token theft |
| Third-party action on mutable tag (unpinned) | High — repointable supply-chain vector |
| Docker image with leaked secret in a layer | High (varies by secret) |
| Internal registry URL disclosed, no creds | Low — info-disc only |
| Typosquat candidate identified, not published | Informational |

## Known False-Positive Patterns

- "Name is unclaimed on npm" alone is Informational — many orgs properly scope-map
  `.npmrc`/`pip.conf` to an internal registry, which fully mitigates dependency confusion even
  with an unclaimed public name.
- A bare `pull_request_target` workflow is not automatically Critical — check whether it also
  checks out `pull_request.head.sha` and uses repo secrets in the same job.
- 1000+ unused org-owned names that *could* be claimed is a hygiene note (Informational), not a
  per-name finding.

## Evidence Requirements

A supply-chain finding needs: the exact internal package name / workflow file path / image tag;
the specific mechanism (dep-confusion / typosquat / injection); exploitability evidence that the
build would actually consume the attacker's payload (not just "unclaimed"); blast-radius-based
severity; and a specific remediation (e.g. "register the unused name defensively; add
`.npmrc` scope mapping"). Never publish a proof-of-concept package without explicit written
authorization — document the candidate list and reproduction steps instead.

## Related Writeups

No disclosed public writeup specific to dependency confusion or GitHub Actions injection was
found in this corpus's index. The 12-case disclosed catalogue (SolarWinds/SUNBURST, 3CX,
MOVEit, Codecov, ua-parser-js, event-stream, PHP git compromise, Log4Shell, tj-actions/
changed-files, PyPI typosquats, Alex Birsan's original dependency-confusion research, XZ Utils)
is preserved in full in the source skill file with citations, for use in report-writing
background/precedent sections.

## Sources

- `skills2/supply-chain-attack-recon/SKILL.md`
