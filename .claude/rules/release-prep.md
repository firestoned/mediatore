# Release Prep

> "Prep a release" means more than checking that `main` is green. Every waiver we carry
> against a vulnerability is re-reviewed before the tag, because the reason for it may be
> gone: a fixed upstream, a bumped base image or a dependency that left the tree turns a
> waiver into a statement nobody checks, and a stale one hides the next real finding.

## VEX statements and `deny.toml` exceptions are re-reviewed every release

What counts as a waiver:

- **VEX statements**: one OpenVEX document per vulnerability in `.vex/` (`CVE-*.json`,
  `GHSA-*.json`), as in banlieue. mediatore has none yet: the grype/VEX triage loop is
  not ported (`.github/workflows/build.yaml` header). Once it is, this rule covers it.
- **Advisory waivers**: `deny.toml` `[advisories] ignore`, and its mirror
  `.cargo/audit.toml`, which must say the same thing with the same justification.
- **Every other allowance in `deny.toml`**: `[licenses] allow` and any `exceptions`,
  `[sources] allow-git` and `allow-registry`, and `[bans] skip`, `skip-tree` and
  `allow-wrappers` when there are any. An entry nothing in `Cargo.lock` needs any more
  widens what the next dependency may bring in without a review, so it goes. `[bans]
  deny` (`ring`, `openssl-sys`) is policy, not an allowance, and is never pruned here.
- **Copied code** (ADR-0090, `rules/small-dependencies.md`): every module marked
  `under ADR-0090` is invisible to `cargo deny`. Check each marker's upstream crate and
  version against the RustSec advisory database; an advisory against the copied lines is
  fixed in the copy. A marker whose crate is back in `Cargo.lock` through another
  dependency is a candidate to drop the copy.

For each one, before the tag:

1. **Is it still needed?** Scan what is being released *without* the waiver: the
   release images with grype and no `--vex`, and `cargo deny check advisories` with the
   ID taken out of `ignore`. For the other `deny.toml` allowances, `cargo deny check`
   names the unused ones itself: `license-not-encountered`, and the unmatched-source,
   unmatched-skip and unused-wrapper warnings; a git source is also checked against
   `Cargo.lock` (`grep 'source = "git+' Cargo.lock`). If the finding is gone (fixed upstream, the base image or
   crate bumped, the dependency removed), **delete the statement or the ignore entry**
   in the release-prep change, and say which and why in the commit body.
2. **Still reported: does the justification still hold?** Re-read the
   `impact_statement` / comment against the code being released. "Not in the execute
   path" is re-checked (no new FFI, no new linker of the library, no new caller). If it
   no longer holds, the waiver goes and the finding is fixed or tracked, never re-worded
   to fit.
3. **Still holds: refresh it.** Bump the VEX document's `timestamp` and `version`, and
   update any "drop this once ..." condition it names (a fixed version now released is a
   step-1 case, not a refresh).
4. **Report the outcome** in the release-prep hand-back: each waiver as kept (why),
   removed (what fixed it), or escalated. "Nothing changed" is still stated, with the
   count reviewed.

A release is not prepped until this review is done. A waiver added during release prep
(a new finding against the release) follows the same bar: an OpenVEX statement or ignore
entry with a justification that names what would end it.

## The version in Cargo.toml is the release line, never a patch

The tag is the version. On a release, every job that compiles the binary runs
`make set-version-from-tag`, which sets the tag's full version (`0.6.4`, `0.7.0-rc.2`) over
the committed one, so the two binaries, the SBOMs, the three images (which copy the musl
build) and the release assets all carry it; `release-assets` refuses a binary that reports
anything else. Nothing needs a commit for that.

- `[workspace.package] version` in `Cargo.toml` is `MAJOR.MINOR.0`, the line being released.
  Never a patch number, never `-rc.N`. `make version-line-check` (in `make check` and CI)
  refuses anything else.
- **Prep a release that changes the major or minor version** (`0.6.x` to `0.7.0`, or to
  `1.0.0`, its rcs included): `make set-version VERSION=0.7.0` and `make openapi`, and commit
  `Cargo.toml`, `Cargo.lock` and `docs/api/openapi.json` in the prep PR, once for the line.
- **Prep a patch, or a later rc of the same line**: no version commit at all. The tag and the
  release do it.
- On the release run, `set-version-from-tag` refuses a tag on another line than `Cargo.toml`
  (a `v0.7.0` tag on a tree still at `0.6.0`): the minor bump was missed, and the release
  stops before it builds.

## Check before finishing

```sh
make version-line-check                                 # MAJOR.MINOR.0; bumped only if the line moves
ls .vex/ 2>/dev/null                                   # every file reviewed
rg -n '^ignore' -A10 deny.toml; cat .cargo/audit.toml   # entries match, each justified
rg -n 'under ADR-0090' crates                          # every copy checked against RustSec
cargo deny check 2>&1 | rg 'not-encountered|unmatched|unused'   # prints nothing
cargo deny check                                        # green with what remains
```
