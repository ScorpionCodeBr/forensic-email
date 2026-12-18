# Round 210 — the key never a file, hostile cost at the other
doors, and a speed ruler: v1.6.2 (2026-12-18)

Three disjoint fronts and one sequential integrator. No new
format, no golden vector moved, no size cap invented, and
nothing already signed changes meaning. The installer was
rebuilt so the published binary carries the fixes.

## Front A — the private key without a temporary file

`load_key_bytes` in `proof-of-concept/cronohash.py` reads a key
strictly from memory, and the app no longer writes an uploaded
key to any file, not even briefly in a temporary directory
deleted with the request. Other uploaded files may still pass
through such a directory when a strict reader needs a path;
the key never does.

Equivalence, not assertion: 100 named cases (14 accepted, 86
refused) plus a 761-case mutation sweep give identical results
and identical refusals from disk and from memory, modulo the
label `<key in memory>`. A correction found on the way: the
path reader never had permission checks — `keygen` writes
0600, but loading accepts any mode and any symlink — so
nothing was lost by leaving the filesystem; only the
filesystem's own refusals are path-only, and the tests say so.

Speed, measured: `load_key_bytes` 2.65 ms minimum / 2.81 ms
median, against 3.39 / 4.52 ms for the old temporary-directory
path. Tests: `test_key_in_memory.py` (7) and
`app/test_key_never_a_file.py` (3, including traps that bite:
signing and inspecting a key create no file, and the temporary
and working directories stay empty).

Key possession is still not identity, and the key still has no
password; this removes one place its bytes used to sit, it does
not make a lost or shared key safe.

## Front B — hostile-input cost at the anchor, verifier and
script doors

Round 208 measured canonicalization, the multipart walk and
the bundle JSON. This front measured the doors that remained.
CPU seconds on a shared machine, so wall clock was a ceiling
and the ratios are the evidence; the full account is the
docstring of `proof-of-concept/test_hostile_cost_210.py`
(10 tests, pinning structure — how many times work runs, what
is shared, what the records say — not grading a shared
machine).

- The signed verifier re-read the whole header file and
  re-hashed the whole checkpoint span for every attestation:
  200 identical attestations 8.616 s → 0.038 s, and 5,000
  identical attestations now cost 0.072 s. The file is indexed
  once and the union of covered spans read once.
- The script reading in `merkle_demo.py`: one 7,550-byte
  scriptSig 6.272 s → 0.001 s; an in-cap nested witness input
  0.797 s → 0.070 s per input. The false-result lookahead sees
  only the capped prefix no interpreter would pass, runs only
  where a later signature slot can change, and a public key's
  point is remembered.
- The anchor proof: memory amplification 86.2 MB → 2.61 MB of
  hex (a forked node spells its commitment once), 1,000
  identical pending calendar requests → 1, and recursion
  2 frames per level → 1, so a proof at the depth cap no
  longer raises where it used to.
- The production verifier: 500,000 junk bundle keys made a
  5.39 MB refusal reason → 116 characters; a 20-million-
  character hex salt, decoded whole on its way to not being
  32 bytes, 0.336 s → about zero.

Equivalence against v1.6.1 (`18e358a`): anchor proof 6,009
cases, script fuzz 4,000 + 3,000, header records and exact
error wording identical. No new cap anywhere: where acceptance
ends is the author's decision, not an optimisation's side
effect.

Honest residue, in the same breath: distinct pending calendars
still cost one request each; counts and total sizes stay
uncapped and therefore unbounded, not "fast"; the script
lookahead keeps a quadratic residue within the at-most-201
operations a script may execute.

## Front C — a response-speed ruler for the main paths

`proof-of-concept/bench_response.py` only: 14 rows, outside
the mandatory suite, no thresholds, nothing passes or fails
except a run that produced no verdict. CPU medians, two runs
on a shared 4-CPU machine (run 2 load 7.55 → 3.02, run 3 load
0.64 → 5.26; wall clock is a ceiling under that load, CPU is
the number):

| path | run 2 | run 3 |
|---|---|---|
| app startup + first page | 178 ms | 213 ms |
| warm first page | 1.8 ms | 1.7 ms |
| app sign, realistic | 19.1 ms | 18.1 ms |
| app verify, realistic | 19.3 ms | 25.1 ms |
| app verify, large (5.39 MB) | 175.7 ms | 191.5 ms |
| command line keygen | 161.8 ms | 156.1 ms |
| command line sign, realistic | 179.9 ms | 183.4 ms |
| command line verify, realistic | 191.6 ms | 177.6 ms |
| command line sign, large | 339 ms | 317 ms |
| command line verify, large | 328.5 ms | 306.5 ms |
| bundle load | 0.1 ms | 0.1 ms |
| FE4 digest, 1 MiB | 27.1 ms | 19.6 ms |
| FE4 digest, 5 MiB | 100.6 ms | 98.2 ms |
| production Full verify | 30.6 ms | 42.0 ms |

The digest is linear in size. The finding worth naming:
startup is import-dominated, about 0.2 s of CPU before any
work a person asked for, so lazy imports are a real
opportunity — recorded, not rushed in this round, because an
import reshuffle bought with a broken door is no bargain. The
command line still has no size cap; that bound stays the
author's pending decision, coherent between message and
bundle, as rounds 208-209 recorded.

## The artifact: v1.6.2

- `download/CronoHash-Setup-1.6.2.exe` — **9,684,925 bytes**,
  SHA-256
  `cb680cdea1c475e726e951551ef937595163a509c97e400c8460276a76896e7d`,
  unsigned, `.sha256` beside it, SmartScreen explained beside
  the hash in both READMEs and the app README. Same proven
  pipeline as rounds 207 and 209 (Portuguese wizard, per-user,
  no administrator, embedded pinned Python, desktop and Start
  Menu shortcuts, own window, no terminal, Portuguese
  uninstaller that never touches keys, bundles or e-mail). The
  v1.6.1 installer and its checksum are withdrawn from
  `download/`; history keeps them. One version everywhere:
  `VERSION` = command line = app = installer = 1.6.2, pinned
  by the doc-consistency tests, which also pin this file's
  name, size and SHA-256 wherever they are printed.

Tested as a user, exact artifact, in a clean Wine prefix in the
home directory, Wine in Windows 11 mode (10.0.22000):

1. Install completed (per-user path, about 12 s wall under
   emulation and load), desktop and Start Menu shortcuts
   created, registry uninstall entry `DisplayVersion 1.6.2`,
   Portuguese uninstaller present.
2. `manifest.json`: 50 files, every SHA-256 matching the
   installed copy; every payload file byte-identical to this
   source tree, and `load_key_bytes` present in both the
   installed core and the installed app.
3. The installed command line, under the bundled Windows
   Python: `cronohash.py 1.6.2`, keygen, sign a realistic
   `.eml` in FE4, verify — "OK: the signature verifies (FE4)"
   — a tampered value fails ("the message does not match the
   signed hash"), the round-208 hostile shape (60-letter
   display name with a backslash) is rejected in plain words,
   and the installed key reads back strictly from memory.
   Wine process startup dominates every Wine wall time (seconds
   of wall against the program's own milliseconds in the table
   above) — an emulation artifact, not the program.
4. The installed app payload served its first screen locally:
   Portuguese first, loopback only, version 1.6.2 on the page.

## Measures

Three fronts in disjoint worktrees plus one sequential
integrator, about 14:06 to the close of integration on
2026-12-18 (-03), roughly an hour of wall time on a heavily
shared machine. Merges: zero conflicts (fronts touched
disjoint files; targeted tests green between merges — key
10/10, hostile cost 10/10, the bench harness answering its
own help). Defects fixed: a key that used to touch a file, a
chain re-read per attestation, a script lookahead past the
operation cap, an 86 MB hex amplification, a thousand identical
calendar requests, a 5.39 MB refusal reason, and a
20-million-character hex decoded whole. Suite: **510 tests**
(490 + 7 + 3 + 10, one runner, app and installer included).
No PDF was generated.

## Limits and what remains open

Tested as a user under Wine in Windows 11 mode, not yet
retested by the author on real Windows 11 — that retest is the
final proof, and 1.6.2 is the file to retest. Only real Windows
proves the stock browser's app window with its own name and
icon, SmartScreen's actual warning, real file locking and the
close-running-session path, and desktop and taskbar icon
rendering. The installer is unsigned.

Open, named: size and count caps are the author's decision
(no declared bound on message, bundle, part or calendar count;
unbounded is unbounded, not fast); distinct pending calendars
still cost one request each; the per-run token's passage on a
command line is untouched this round; lazy imports are an
opportunity measured, not taken; the script lookahead's
quadratic residue lives within 201 operations. Unchanged: no
non-technical user yet, no independent code audit, the
section-8 and signed-sidecar branches never observed live,
HTML-only refused by design, diversity synthetic only. Key
possession is not identity; time is a window, never an
instant; a receipt is never delivery observed; canonical
covered content is not byte identity.
