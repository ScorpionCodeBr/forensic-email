# CronoHash in a window

The command line in `../proof-of-concept/` is English and technical.
This is the same proof for a person who does not use a terminal: a
local app, **Portuguese first, English one tap away**, standard
library only, no account and no network by default.

*Manual em português: [`MANUAL.pt-BR.md`](MANUAL.pt-BR.md) — and the
same manual is a tab inside the app.*

## Run it today, without makeup

    python3 app/cronohash_app.py

That is the honest command. It serves one page to 127.0.0.1 alone,
on a free port, with a fresh secret token in the address it opens,
and opens its own window when a Chromium-family browser offers an
app mode (own window, own name, no address bar); otherwise it uses
the default browser. Close the terminal window to stop it.

**There is no Windows installer yet.** That is the exact remaining
slice, and it is not small print: an embedded Python, a
Portuguese step-by-step installer, desktop icon, own window with
own name and icon, no terminal on first run, an unsigned-installer
explanation with a SHA-256 on the download page, and a real
Windows 11 retest as the final proof. Nothing in this directory
should be announced as that installer. The path is credible —
standard library only, one page, no dependencies to bundle beyond
Python itself — but credible is not built.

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
both ways. Uploaded files live in memory, plus a temporary
directory deleted with the request when the core's strict readers
need a path.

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
(`proof-of-concept/run_tests.py`, 466 tests at v1.5.0), and
`python3 app/cronohash_app.py --version` prints the same release
as `../VERSION` and the command line.

Offline: calendar answers come from the independent wire builder
in `proof-of-concept/test_ots_anchor.py`. The live calendar
measurement is in `proof-of-concept/OTS_ANCHOR.md` -- the Bitcoin
branch observed and checked for an unsigned test leaf, one calendar
of four, never a signed anchor; nothing was submitted live again to
make this app. Mail diversity was measured on a synthetic corpus of 2,326 messages in 36 classes, per-class table in `../docs/research/2026-12-17-round-203-mail-diversity.md` — a synthetic corpus measures the shapes it was told about, so that is not a percentage of real mail; HTML-only mail stays refused by decision until a new versioned format can say raw bytes were bound and no rendering was. There is still no Windows installer: this app runs with `python3 app/cronohash_app.py`.
