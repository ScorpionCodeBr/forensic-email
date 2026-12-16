# Round 173 — 2026-12-16: a signature proves key possession, not authorship; help must help

Post-v1.0 hardening, human-use pass. Two honesty gaps a first-time
reader would hit before any cryptography:

## 1. "Proves authorship" over-claimed, in the project's own documents

Several summary surfaces (README pillar table and "together" line,
ARCHITECTURE mode table and §"time is proven by hashes", LEGACY_EMAIL
tiers, LEGAL US row, IMPLEMENTATION "do not over-claim", WHITEPAPER
and PT-BR twins) said a verified message "proves authorship" / "this
person signed this exact content". That is exactly the over-claim the
thesis warns against elsewhere: a signature proves that whoever held
the key signed; a shared, leaked, stolen or coerced key produces a
bit-identical signature. Personal authorship is a rebuttable
inference that still needs custody evidence. All those surfaces now
say "key possession at signing", with the inference stated as such.
The legacy-mail core claim is untouched and, if anything, sharpened:
the same discipline applied to Tier 0 ("nothing, from the artifacts
alone") now applies to our own tiers.

README limits also gained two explicit entries a hurried reader needs:
there is no sign-your-own-email button (the demo signs hardcoded
samples; the production verifier is an expert tool needing pinned key,
checkpoint and headers out of band), and attachment filenames/types
are not bound by the hash (renaming `invoice.pdf` to
`invoice.pdf.exe` under a verified message is possible; binding part
metadata belongs to a future freeze under a new tag, round 136).

## 2. The CLI surface a hurried user touches lied by omission

- `merkle_demo.py --help` ignored the flag and ran the whole demo;
  an unknown argument did the same. Now `--help`/`-h` prints usage
  and exits 0 without running; unknown arguments print usage to
  stderr and exit 2.
- `acceptance_lab.py --help` exited 2 as if help were an error; now
  prints usage and exits 0.
- `mail_canonical.py` run as a script exited 0 in silence; now it
  says it is a library and points to the demo, verifier and tests.
- README quick-start said `python3 -m pytest ...`, but the suite is
  standard-library only; it now says `python3 run_tests.py`.

New `proof-of-concept/test_cli_help.py` (4 tests) pins all of this via
subprocess, including that `--help` does not run the demo.

## Verification

313/313 tests passing (4 new), demo clean (exit 0), FE3 golden vector
unchanged (no canonicalization change). Diff scanned: no personal
data, no company names.

## Open (unchanged)

Live public-chain anchor remains opportunistic/post-v1.0; HTML-only
mail has no frozen canonical form; independent review; FE4 candidate
for attachment-metadata binding. Nothing waiting on the maintainer.
