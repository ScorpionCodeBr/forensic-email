# Round 207 — the Windows 11 installer (v1.6.0)

Date: 2026-12-17/18 (UTC). Scope: make CronoHash installable on
Windows 11 by a non-technical person — Portuguese step-by-step
wizard, desktop icon, its own window with its name and icon, no
terminal, no address to type, nothing pre-installed — by reusing
the proven `packaging/windows/` pipeline of the author's other
projects rather than inventing a new one. No format changed; the
opt-in time proof was not touched and nothing was submitted live.

## The artifact

- `download/CronoHash-Setup-1.6.0.exe` — **9,677,223 bytes**,
  SHA-256
  `777627358fc05b272651a58fac5cef9f5ee04ad2f6d437205cf44dcab904bbd7`,
  unsigned, with a `.sha256` beside it. The installer is versioned
  in git under `download/`, the same pattern the sibling projects
  use for their site downloads; this repository has no Pages site,
  so the repository path is the download.
- NSIS MUI2, Portuguese, 64-bit unicode, per-user
  (`%LOCALAPPDATA%\Programs\CronoHash`, no administrator), LZMA.
  Welcome, licence (a plain Portuguese MIT summary first, the
  original text below it), folder, install, finish with "Abrir o
  CronoHash agora", and a Portuguese uninstaller. Desktop and
  Start-menu shortcuts, registry uninstall entry (1.6.0).
- Embedded official Python 3.12.10 amd64, pinned by URL and
  SHA-256 in `packaging/windows/build_installer.py`; the builder
  refuses unverified bytes. The payload is the source itself, an
  explicit file list (launcher, app, manual, the core import
  closure, licence, VERSION, a generated LEIA-ME and a
  `manifest.json` hashing every payload file) — no tests, no
  research, no compiled bundle hiding what runs.
- The windowless launcher starts the app on loopback with its
  per-session token, waits for it, and opens it in a
  Chromium-family browser's app mode with a dedicated profile:
  its own window, CronoHash's name, CronoHash's icon. Stock
  Windows locations are tried first; with no app-mode browser it
  falls back to the default browser and logs that it did. A second
  click reuses the running session instead of starting another;
  the token lives only in a per-user state file and is never
  logged. Failure shows a Portuguese message box and writes an
  error log. No auto-update, ever.
- One version everywhere: `VERSION` = CLI = app = installer =
  1.6.0, now also visible in the app's rail. A doc-consistency
  test bans the old "no Windows installer / sem instalador
  Windows" sentences and pins the download itself: the file
  exists, its hash and size match every document that prints
  them, SmartScreen is explained beside it, and the limit is in
  the same breath.

## Tested as a user, exact artifact

The exact `download/CronoHash-Setup-1.6.0.exe` above, in a clean
Wine prefix in the home directory, Wine in Windows 11 mode
(registry confirmed: ProductName Microsoft Windows 11, build
22000), driven page by page with real clicks and screenshots
looked at, offline throughout:

1. Welcome (deep near-black, brass clock, clean white), Portuguese
   licence, folder page (per-user path), install, finish page with
   "Abrir o CronoHash agora" checked; Concluir started the app.
2. Desktop and Start-menu shortcuts created; registry
   DisplayVersion 1.6.0. Opening the desktop shortcut again logged
   "Sessão já estava rodando; reaproveitando."
3. First screen in Portuguese, "CronoHash 1.6.0" in the rail. A
   realistic `.eml` (accented attachment
   `proposta-de-acordo-última-versão.pdf`, R$ 48.500,00) inspected,
   a new key created and downloaded (the "I saved it" checkbox
   stays disabled until the download), signed, bundle downloaded.
4. Verify: "A assinatura confere." with the two columns — whoever
   held the key signed exactly this; possession is not identity,
   the key was not pinned, the date is the signer's clock claim.
5. Tampered copy (R$ 84.500,00): "Não confere. Este e-mail não é o
   e-mail que foi assinado com este pacote." Renamed attachment:
   "Não confere." and the difference named, with the caveat that
   the bundle description is not signed.
6. Time screen: preview of the exact 32 bytes, submit disabled
   without consent, **nothing submitted**. Manual tab read.
7. Uninstaller in Portuguese, saying first that keys, bundles and
   e-mail are never deleted; afterwards the program, shortcuts,
   registry entry and disposable data folder were gone, and the
   key, e-mail and bundle in Downloads were untouched.

Screenshots (working folder, not in the repository):
`~/cronohash-installer-work/screenshots/v6-*.png` — 01 welcome,
02 licence, 03 folder, 04 finish, 07 first screen, 08 wrong file,
09 covered e-mail, 10 key, 11 signed, 12 OK verdict, 13 tampered,
14 renamed attachment, 15 time proof without sending, 16 manual,
20–22 uninstall.

## Hidden rigorous clients — three passes, flaws fixed

**Manual-only** (only the manual/README instructions, clicking what
the screens say). Found, fixed and retested: the welcome said
"Clique em Avançar" while the button says "Próximo"; the licence
page was English-only MIT in a Portuguese wizard (now a Portuguese
summary first); the finish page had no "open now" checkbox at all
(MUI2 needs the `MUI_FINISHPAGE_RUN` define itself, not only its
text and function); with install details shown by default the
install page never advanced to the finish page (details are now
hidden behind the usual button); the finish text was cut off
mid-sentence by the checkbox — twice, until it was shortened to
what fits; and the uninstaller's own words never appeared, because
MUI2 has no `MUI_UNWELCOMEPAGE_*` defines — the same defines must
be redefined before the uninstall welcome page. That last one
mattered: the missing text is the sentence promising keys and
bundles are not deleted.

**Rigorous technician.** The app showed no version anywhere (now in
the rail, served from the core). The payload's import closure was
missing `signed_bundle_verifier.py` — caught by writing the closure
test, not by luck. The installed core command line died under
`._pth` isolation (`No module named 'ots_anchor'`); the path file
now includes `app/` and `proof-of-concept/`, and the installed CLI
verified the bundle the window had just produced: "OK: the
signature verifies (FE4)", with possession-is-not-identity in its
output. Manifest: 50 files, every hash matching the installed
copy. Loopback only; no token and wrong token both 403; the token
is not in the log. Reinstalling while the app was running produced
the Portuguese retry dialog (Wine has no PowerShell to close the
session first; on real Windows the wizard closes only processes
under the install folder, then offers that same dialog if files
stay locked).

**Hurried, clicking wrong.** A PDF renamed `foto.eml` was refused
in clear Portuguese — but the refused file stayed sitting in the
green "chosen" box, looking accepted; refused files are now
cleared, on the sign and time screens alike, and retested. The key
checkbox gate and the time-proof consent gate both held.

## Limits, in the same breath

Tested as a user under Wine in Windows 11 mode, not yet retested
by the author on real Windows 11 — that retest is the final proof.
Wine here has no stock Chromium-family browser, so the launcher
logged its default-browser fallback and the pages were driven in a
headless Chromium against the Wine server; the app-window command
is unit-tested, but the own window on a real machine, SmartScreen's
actual warning, real file locking and the PowerShell close, and
desktop/taskbar icon rendering are exactly what only real Windows
proves. The installer is unsigned. Still true from before: no
non-technical user has used CronoHash yet, no independent code
audit, the §8/signed-sidecar branch has never been observed live,
HTML-only mail is refused by design. And the ceilings on every
screen: key possession is not identity; time is a window, never an
instant; a receipt is never delivery observed.

Suite: 476 tests, green (466 before, +9 installer, +1
doc-consistency). No PDF was generated.
