# Release Prep

> "Prep a release" means more than checking that `main` is green. Every waiver we carry
> against a vulnerability is re-reviewed before the tag, because the reason for it may be
> gone: a fixed upstream, a bumped base image or a dependency that left the tree turns a
> waiver into a statement nobody checks, and a stale one hides the next real finding.

## VEX statements and advisory waivers are re-reviewed every release

What counts as a waiver:

- **VEX statements**: one OpenVEX document per vulnerability in `.vex/` (`CVE-*.json`,
  `GHSA-*.json`), as in banlieue. mediatore has none yet: the grype/VEX triage loop is
  not ported (`.github/workflows/build.yaml` header). Once it is, this rule covers it.
- **Advisory waivers**: `deny.toml` `[advisories] ignore`, and its mirror
  `.cargo/audit.toml`, which must say the same thing with the same justification.

For each one, before the tag:

1. **Is it still reported?** Scan what is being released *without* the waiver: the
   release images with grype and no `--vex`, and `cargo deny check advisories` with the
   ID taken out of `ignore`. If the finding is gone (fixed upstream, the base image or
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

## Check before finishing

```sh
ls .vex/ 2>/dev/null                                   # every file reviewed
rg -n '^ignore' -A10 deny.toml; cat .cargo/audit.toml   # entries match, each justified
cargo deny check advisories                             # green with what remains
```
