# Round 209 — the installer catches up: v1.6.1 (2026-12-18)

Round 208 fixed real defects in source while the published
Windows installer stayed v1.6.0 without them. Nobody should
retest a binary with a known defect, so this round is the
release and nothing else: no new format, no new feature, no
cap invented.

## The artifact

- `download/CronoHash-Setup-1.6.1.exe` — **9,679,858 bytes**,
  SHA-256
  `8440194c1e3294ccde036fc5a65f5b23d85691738a13a8831373c6b41462e671`,
  unsigned, `.sha256` beside it. Same proven pipeline as round
  207 (NSIS MUI2 in Brazilian Portuguese, per-user, no
  administrator, embedded pinned Python, desktop and Start
  Menu shortcuts with CronoHash's icon, own window, no
  terminal, Portuguese uninstaller that never touches keys,
  bundles or e-mail). The v1.6.0 installer and its checksum are
  withdrawn from `download/`; history keeps them, no current
  document links them. SmartScreen is explained beside the
  hash in both READMEs and the app README, as before.
- Inside: round 208 whole — the exponential phrase ReDoS
  replaced by a linear predicate of the same language, the
  quadratic encoded-word and nesting costs, the launcher
  making the server prove itself (HMAC challenge with the port
  bound in, token never sent to an unauthenticated listener),
  presenter shapes that cannot crash a screen, and documents
  that say canonical covered content, not byte identity.
  Golden vectors unchanged; nothing already signed changes
  meaning. One version everywhere: `VERSION` = CLI = app =
  installer = 1.6.1, pinned by the doc-consistency tests,
  which also pin this file's name, size and SHA-256 in every
  document that prints them.

## Size caps: recorded, not invented

There is still no declared cap on total message or bundle
size, part count, header size, or calendar count. That is an
honest unbounded limit, not "fast": round 208 recorded the
recommendation — decide it with the next format version, with
verifier policy bounds coherent between message and bundle
(an honest bundle can be far larger than its message), and
settle whether the command line matches the app's 25 MiB or
the production path's 64 MiB. This round confirms the record
stands in the round-208 log and now in both READMEs; nothing
waits on it.

## Tested as a user, exact artifact

The exact `download/CronoHash-Setup-1.6.1.exe` above, in a
clean Wine prefix in the home directory, Wine in Windows 11
mode. The wizard itself is the round-207 wizard unchanged but
for the version and payload — driven page by page with
screenshots then; this round installed it fresh and walked
what changed:

1. Install completed (per-user path), desktop shortcut
   created, registry uninstall entry `DisplayVersion 1.6.1`,
   Portuguese uninstaller present.
2. `manifest.json`: 50 files, every SHA-256 matching the
   installed copy; the installed app, launcher, core and
   `VERSION` are byte-identical to this source tree, and the
   round-208 probe (`cronohash-probe-v1`) is in both the
   installed launcher and app.
3. The installed command line, under the bundled Windows
   Python: `cronohash.py 1.6.1`, keygen, sign a realistic
   `.eml` in FE4, verify — "OK: the signature verifies
   (FE4)" — a tampered value fails ("the message does not
   match the signed hash"), and the round-208 hostile shape
   (60-letter display name with a backslash, under 150 bytes,
   effectively forever before the fix) is rejected in plain
   words.
4. The installed app payload served its first screen locally
   (Portuguese first, loopback only).

Response time, measured rather than assumed (shared machine,
so treat wall clocks as ceilings): Wine process startup
dominates every Wine wall time (26–38 s wall against ~0.4 s
of CPU under heavy parallel load — an emulation artifact, not
the program); the program's own costs, on the installed
payload, are the hostile 60-letter phrase rejected in
0.4 ms, ordinary canonicalization 1.9 ms each over 50 runs,
app startup to listening about 1.1 s and the first page in
about 0.4 s under load. Round 208's numbers stand for the
rest (4,000 encoded-words 13.8 s to 0.07 s; 90 nested
multiparts 34.2 s to about 1 s), with the residue it declared:
nesting still copies the inner body once per level, and no
declared size cap means unbounded inputs stay unbounded.

## Limits, in the same breath

Tested as a user under Wine in Windows 11 mode, not yet
retested by the author on real Windows 11 — that retest is
the final proof, and 1.6.1 is the file to retest. Only real
Windows proves the stock browser's app window with its own
name and icon, SmartScreen's actual warning, real file
locking and the close-running-session path, and desktop and
taskbar icon rendering. The installer is unsigned. Unchanged:
no non-technical user yet, no independent code audit, the
section-8 and signed-sidecar branches never observed live,
HTML-only refused by design, diversity synthetic only. Key
possession is not identity; time is a window, never an
instant; a receipt is never delivery observed.

Suite: 490 tests. No PDF was generated.
