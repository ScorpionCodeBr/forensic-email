# Round 211 — hidden rigorous clients, eight defects, and an
output that never destroys its input: v1.6.3 (2026-12-18)

Two fronts and one sequential integrator. No new format, no
golden vector moved, no size cap invented, and nothing already
signed changes meaning. The installer was rebuilt so the
published binary carries the fixes.

## Front A — lazy imports: stopped, honestly, and still open

Round 210 measured startup as import-dominated (about 0.2 s of
CPU before any work a person asked for) and recorded lazy
imports as a real opportunity. This round's front for it
stopped at a system security check in a new worktree. It was
not circumvented and not reformulated to slip past it; no code
changed on that front, and the item stays open, named below.
The round continued on the front that did not depend on it.

## Front B — hidden rigorous clients on v1.6.2

Three clients walked the finished tool as people would: a
manual-only user (8.5/10), a rigorous technician trying to
break or abuse it (8.5/10), and a hurried user clicking wrong
(8.0/10). The finding that matters most first: **no wrongful
acceptance** — nothing tampered, swapped or hostile was ever
called good. What they found instead was eight defects around
the verdict, each reproduced before it was fixed:

1. `sign --force` could destroy its own input: pointing the
   output at the private key file or at the message replaced
   it, exit 0. A path-identity guard (same-file and resolved
   identity, hardlink and symlink included) now refuses on
   sign, anchor and anchor-upgrade, naming what would have
   been destroyed; `--force` does not override it.
2. The date written in the bundle was described as if the
   signer had vouched for it. It is not signed: anyone holding
   the file can change it, and at most it was the signer's
   clock. That sentence, in those terms, is now in the command
   line, the strict verifier, both screen languages, the manual
   and FE4.md. No format change; the claim was the defect.
3. The screen kept a stale verdict under changed inputs. Any
   input change now clears result and error (pinned key
   included, caret kept), so what is shown belongs to what is
   loaded.
4. A dead local server was swallowed in silence. It is now a
   sentence in the tab that asked (`no_answer`), and the time
   commands keep their own honest wording: they do not claim
   the 32 bytes never left, because a dead server proves no
   such thing.
5. The app's 25 MB window cap was a wall with no way out named.
   It is documented, and the refusal names the command line as
   the way through. The cap itself is the window's, not a new
   format bound.
6. Wrong-typed uploads could surface as a server error
   (a type error on the upload path). They are now a plain
   `upload_broken` refusal.
7. Clear usage errors spent verdict vocabulary: not JSON, a
   key where a bundle belongs, a receipt in the wrong slot,
   swapped files, a missing key (now with the next step) no
   longer say FAILED, while a broken exhibit claiming to be a
   bundle stays a verdict. Residue, open below: a PDF or an
   empty file as the message, and a malformed receipt, still
   come back FAILED.
8. The not-proved column was silent about the headers the
   signature does not cover. It now names them — the covered
   set is from, to, cc, date, subject and the conversation
   identifiers; Reply-To, Bcc, transport headers and X- fields
   may have been added or changed afterwards — and the
   one-byte claim is narrowed to what is covered.

Seven regression tests pin these
(`proof-of-concept/test_round211_hidden_clients.py`), the
screen behaviour was also exercised in a script runtime
(11/11), and the anchor tests prove the path guard fires
before any transport is touched. Key possession is still not
identity; a written date is still not time; a receipt is still
never delivery observed.

## Response speed, measured

The machine was heavily shared all round (load averages around
5 on a small shared machine at the close), so wall clocks are
ceilings and the small numbers are the evidence. The new path
guard costs 0.121 ms against a roughly 100 ms verify — the
refusal that saves a key is not a wait a person can feel.
Success paths are otherwise unchanged by this round, hostile
refusal paths stayed linear and bounded, and no new cap was
invented anywhere: where acceptance ends remains the author's
decision, and an undeclared bound is unbounded, not "fast".
The round-210 ruler (`proof-of-concept/bench_response.py`)
stands for the main paths; lazy imports, its one named
opportunity, are the open item front A did not take.

## The artifact: v1.6.3

- `download/CronoHash-Setup-1.6.3.exe` — **9,687,178 bytes**,
  SHA-256
  `1bbaa946a047e5e4d7908019703803d49e731c2bc723e7b53d07e63b29022729`,
  unsigned, `.sha256` beside it, SmartScreen explained beside
  the hash in both READMEs and the app README. Same proven
  pipeline as rounds 207, 209 and 210 (Portuguese wizard,
  per-user, no administrator, embedded pinned Python, desktop
  and Start Menu shortcuts, own window, no terminal,
  Portuguese uninstaller that never touches keys, bundles or
  e-mail). The v1.6.2 installer and its checksum are withdrawn
  from `download/`; history keeps them. One version everywhere:
  `VERSION` = command line = app = installer = 1.6.3, pinned by
  the doc-consistency tests, which also pin this file's name,
  size and SHA-256 wherever they are printed.

Tested as a user, exact artifact, in a clean Wine prefix in the
home directory, Wine in Windows 11 mode (build 22000, registry
confirmed). The wizard is the round-207 wizard unchanged but
for version and payload — driven page by page with screenshots
then; this round installed it fresh (silent switch) and walked
what changed:

1. Install completed (per-user path, about 11 s wall under
   emulation and load), desktop and Start Menu shortcuts
   created, registry uninstall entry `DisplayVersion 1.6.3`,
   Portuguese uninstaller present.
2. `manifest.json`: 50 files, every SHA-256 matching the
   installed copy; all 14 named payload files byte-identical
   to this source tree.
3. The installed command line, under the bundled Windows
   Python: `cronohash.py 1.6.3`, keygen, sign a realistic
   `.eml` in FE4, verify — "OK: the signature verifies (FE4)",
   with the written date called NOT signed and the uncovered
   headers named in the same output — a tampered amount fails
   ("the message does not match the signed hash", exit 1), and
   the round-211 guard itself, on the installed copy:
   `sign --force` aimed at the private key and then at the
   message was refused both times (exit 2, "--force does not
   override this"), with key and message intact afterwards.
   Wine process startup dominates every Wine wall time — an
   emulation artifact, not the program.
4. The installed app payload served its first screen locally:
   Portuguese first, loopback only, version 1.6.3 on the page,
   and no page without the per-run token.

## Measures

Two fronts plus one sequential integrator on 2026-12-18 (-03),
on a heavily shared machine: front A stopped at the security
check described above and changed nothing; front B (three
hidden clients, then the fixes) closed eight named defects
with seven regression tests; the integrator rebuilt, tested
and documented the artifact. Conflicts: none — only one front
produced a batch. Defects fixed: an output destroying its key
or message, an unsigned date misattributed, a stale verdict,
a silent dead server, a cap with no way out named, a
wrong-typed upload as a server error, usage errors saying
FAILED, and a not-proved column silent about uncovered
headers. Suite: **517 tests** (510 + 7, one runner, app and
installer included). No PDF was generated.

## Limits and what remains open

Tested as a user under Wine in Windows 11 mode, not yet
retested by the author on real Windows 11 — that retest is the
final proof, and 1.6.3 is the file to retest. Only real Windows
proves the stock browser's app window with its own name and
icon, SmartScreen's actual warning, real file locking and the
close-running-session path, and desktop and taskbar icon
rendering. The installer is unsigned.

Open, named: lazy imports (measured in round 210, front A
stopped this round, not taken); size and count caps are the
author's decision (no declared bound on message, bundle, part
or calendar count; unbounded is unbounded, not fast); the
per-run token's passage on a command line is deferred until
real Windows can judge it; the item-7 residue — a PDF or an
empty file as the message, and a malformed receipt, still say
FAILED where a usage sentence would be kinder; distinct
pending calendars still cost one request each. Unchanged: no
non-technical user yet, no independent code audit, the
section-8 and signed-sidecar branches never observed live,
HTML-only refused by design, diversity synthetic only. Key
possession is not identity; time is a window, never an
instant; a receipt is never delivery observed; canonical
covered content is not byte identity.
