# CronoHash in a window

The command line in `../proof-of-concept/` is English and technical.
This is the same proof for a person who does not use a terminal: a
local app, **Portuguese first, English one tap away**, standard
library only, no account and no network by default.

*Manual em português: [`MANUAL.pt-BR.md`](MANUAL.pt-BR.md) — and the
same manual is a tab inside the app.*

## Install it on Windows, or run it from source

**Windows:** [`../download/CronoHash-Setup-1.6.3.exe`](../download/CronoHash-Setup-1.6.3.exe)
— 9,687,178 bytes, SHA-256 `1bbaa946a047e5e4d7908019703803d49e731c2bc723e7b53d07e63b29022729`
(also in the `.sha256` beside it). A Portuguese step-by-step
wizard, per-user, no administrator, embedded Python so nothing
else needs installing, a **CronoHash** icon on the desktop and in
the Start Menu, and this exact app in its own window: no
terminal, no address to type, offline. The installer is
**unsigned**, so SmartScreen may show a blue screen saying it
prevented an unrecognized app from starting — "never seen this
program", not "this is a virus", and not a safety certificate
either; only continue (**More info** → **Run anyway**, in
Portuguese **Mais informações** → **Executar assim mesmo**) with a
copy from this project whose SHA-256 you checked. The limit, in
the same breath: it was tested as a user under Wine in Windows 11 mode, not yet retested by the author on real Windows 11 —
that retest is the final proof. Round 207
(`../docs/research/2026-12-17-round-207-windows-installer.md`)
records exactly what was driven: a clean prefix, the wizard
page by page, the shortcut, signing a realistic message with an
accented attachment, the OK verdict, a tampered value and a
renamed attachment failing in Portuguese, the time screen with
nothing submitted, and the uninstaller. What emulation cannot
prove is named there too: the stock browser's app window on a
real machine (Wine has none, so the logged default-browser
fallback is what ran, and the page was driven in headless
Chromium), SmartScreen itself, and real file locking.

How the installed copy works, without makeup: the shortcut runs
the bundled `pythonw.exe` on `cronohash_launcher.pyw`, which
starts this app on 127.0.0.1 with a fresh per-run token, waits
until it answers, and opens its own application window (a
Chromium-family browser in app mode, a window profile of its
own; the default browser only as a logged fallback). A second
click reuses the running session; the session file carrying the
token lives in the person's own per-user folder and the token is
never logged. Closing the window leaves an idle loopback session
the next click reuses; reinstalling or uninstalling ends it
first, scoped to the install folder. Keys, bundles and e-mail
never live inside the program, so uninstalling touches none of
them. `manifest.json` in the install records the version and the
SHA-256 of every payload file; the payload is the source itself,
named file by file in `../packaging/windows/build_installer.py`,
with the interpreter pinned by hash. amd64 only, no auto-update.

**From source** (Linux, or anywhere with Python 3):

    python3 app/cronohash_app.py

That serves one page to 127.0.0.1 alone, on a free port, with a
fresh secret token in the address it opens, and opens its own
window when a Chromium-family browser offers an app mode (own
window, own name, no address bar); otherwise it uses the default
browser. Close the terminal window to stop it.

## What it does, really

1. **Sign an e-mail.** Choose the `.eml` (the screen shows what
   will be covered, and refuses what FE4 refuses, in a sentence),
   create a key or bring yours, sign, download the proof bundle.
   FE4 only: the app never offers the format that lets a renamed
   attachment pass. A new key must be downloaded before the
   "I saved it" box even opens, and the screen says plainly what
   losing or sharing it means.
2. **Verify.** The `.eml`, the bundle, and optionally the time
   receipt and the public key you expect. The verdict is two
   columns — *what this proves / what this does NOT prove* — and a
   renamed attachment fails with the visible difference named,
   labelled as a reading aid because the bundle's description is
   not signed. A failure also says what it does not prove: not
   fraud, not who, not why.
3. **Proof of time, opt-in.** The screen shows the exact 32 bytes
   that would leave (`SHA-256(digest || signature)`), what does
   not leave, what the calendars still learn (those bytes, your
   internet address, the time), and that the answer is a pending
   promise. Consent is a checkbox the server also enforces.
   Receipts can be checked offline and advanced later. Even a
   receipt that reaches a block is **not** declared proof of time
   here: nobody in this window checked that block's header. That
   check is `production_verifier.py verify-signed`, with the
   verifier's own headers, and its result is a window, never an
   instant.
4. **Manual**, short, in both languages.

Errors are sentences about the file you actually handed it: a PDF
is not the e-mail, a key is not a bundle, an HTML-only message has
no unambiguous body. The canonicalizer's exact English reason
stays available, collapsed, as technical detail — never the
headline, never hidden.

## What it does not do

- It does not prove **which person** held the key. Possession is
  not identity, in every verdict, in both languages.
- Without an anchor there is **no proof of time**; pending is not
  anchored; a window is never an instant.
- No delivery receipt in this window, no sending, no mail-client
  button, no account, no cloud, no telemetry. (Since v1.4.0 the
  server receipt and Full exist in the production verifier,
  `cronohash-bundle/3`, in a regtest laboratory only -- an expert
  tool with pinned keys and headers, not a screen here; a receipt
  is a signed attestation, never delivery observed or reading.)
- The private key is never stored by the server and has no
  password. Its protection is where you keep it. The Ed25519 is
  the proof of concept's: real, strict, pure Python, not
  constant-time.

## How it is built

`cronohash_app.py` imports `proof-of-concept/cronohash.py` and
calls its exact functions — FE4 canonicalization, the strict
bundle/key/anchor readers, Ed25519, the OpenTimestamps client. No
cryptography is reimplemented; at integration the three core
helpers the app needs were given public names (`load_key`,
`fingerprint`, `safe_display`, same functions, no behaviour
change), and the app
and the command line sign and verify each other's bundles, tested
both ways. The private key is read strictly in memory
(`load_key_bytes`, the same refusals as the path reader) and is
never written to a file by this app, not even briefly. Other
uploaded files live in memory, plus a temporary directory deleted
with the request when the core's strict readers need a path.

A local server is still a server: loopback only, the page itself
needs the per-run token (another local account guessing the port
does not have it), every API call carries it in a header (a web
page you visit cannot read it cross-origin), the Host header must
be loopback, no CORS, a strict CSP, no caching, bounded bodies,
and presenter-written text (a subject, a calendar label) is
escaped before it reaches the page.

## Tests

    python3 app/test_app.py

Those 11 tests also run inside the project's one suite
(`proof-of-concept/run_tests.py`, 517 tests at v1.6.3, the installer's 9 included), and
`python3 app/cronohash_app.py --version` prints the same release
as `../VERSION` and the command line.

Offline: calendar answers come from the independent wire builder
in `proof-of-concept/test_ots_anchor.py`. The live calendar
measurement is in `proof-of-concept/OTS_ANCHOR.md` -- the Bitcoin
branch observed and checked for an unsigned test leaf, one calendar
of four, never a signed anchor; nothing was submitted live again to
make this app. Mail diversity was measured on a synthetic corpus of 2,326 messages in 36 classes, per-class table in `../docs/research/2026-12-17-round-203-mail-diversity.md` — a synthetic corpus measures the shapes it was told about, so that is not a percentage of real mail; HTML-only mail stays refused by decision until a new versioned format can say raw bytes were bound and no rendering was. Since v1.6.0 this app also installs on Windows (`../download/`, unsigned, tested as a user under Wine in Windows 11 mode, not yet retested by the author on real Windows 11).
