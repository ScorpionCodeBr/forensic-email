# Round 204 — the proof in a window, Portuguese first (2026-12-17)

Front D of the maximum-parallelism round. The v1.3.0 surface a
person could touch was an English command line, and the explainer
said so plainly: "nenhum botão em cliente de e-mail (uma linha de
comando em inglês não é isso)". An ordinary lawyer does not use a
terminal. This round builds the window, and is careful that the
window is not a pretty shell over a broken flow: every flow below
was driven in a real browser, as a user, before it was described.

## What exists now

`app/` at the root — its own directory, not inside the proof of
concept, because it is a surface over the core rather than part of
the mechanism, and because the remaining installer slice will live
beside it. Standard library only: a loopback server, one page, an
icon. Portuguese is the first language; English is one tap away
and every sentence exists in both (tested by key parity). Clean
white and deep near-black, brass as a fine line only.

- **Sign.** Choose the `.eml` (drag or picker); the screen shows
  what will be covered before anything is signed, or refuses in a
  sentence. Create a key or bring one. FE4 only — the app never
  offers the format that lets a renamed attachment pass; old FE3
  bundles still verify, with the limit in the verdict. Download
  the bundle; jump straight to verification or to the proof of
  time with the files already in place.
- **Verify.** `.eml`, bundle, optionally the receipt and the
  public key you expect. Two columns, *what this proves / what
  this does NOT prove*, in every outcome. A renamed attachment
  fails naming the visible difference — and labelling the bundle's
  description as unsigned, because the digest decided, not the
  list. A failure also refuses the inferences people want from it:
  not fraud, not who, not why, plus what to do now.
- **Proof of time, opt-in.** The exact 32 bytes, what does not
  leave, what the calendars still learn, the four destinations,
  and "the answer will be a pending promise", before a consent
  checkbox the server also enforces. Offline receipt status and
  the upgrade round are in the same tab. A block attestation is
  never declared proof of time in this window; the header check
  is named where it lives, and its result is a window.
- **Manual**, short, both languages, also `app/MANUAL.pt-BR.md`.

No cryptography was reimplemented and the core was not edited at
all: `cronohash_app.py` imports `cronohash.py` and calls
`summary_and_digest`, the strict `load_bundle` / `_load_key` /
`load_anchor`, `bundle_crypto`, `anchor_document`, Ed25519 and
`ots_anchor`. Two private names are used (`_load_key`,
`_fingerprint`, plus `_safe_display`); making them public in the
core is a one-line integration decision, not a behavior change.
Interoperability is tested both ways: signed in the app, verified
by the CLI; signed by the CLI (FE4 and FE3), verified in the app.

Errors are sentences about the file actually handed over — a PDF
is not the e-mail, a key file where a bundle belongs is named as a
key and told never to send it, a bundle where a key belongs, a
receipt in the bundle field, an empty file, a ZIP, 25 MB. The
canonicalizer's hundreds of precise refusals are translated by
family (HTML-only, attachment-name encoding, names disagreeing,
unsafe names, bad date, malformed headers, broken structure or
encoding, unknown charset, duplicated field, encoded-word, raw
accents, header problem, and an honest catch-all), with the exact
English reason collapsed as technical detail.

## A local server is still a server

Loopback only; a fresh token per run, and the page itself needs it
in the address the program opens — the first version served the
page to anyone who guessed the port, token inside, which the
rigorous-client pass caught before anyone else had to. API calls
carry the token in a header, Host must be loopback (DNS
rebinding), no CORS, strict CSP, no caching, bounded bodies, no
file names in logs. The private key is never stored by the server:
generated, handed over, sent back by your own window only for the
signing you asked for. Presenter-written text — a subject, a
calendar label — is escaped before it reaches the page, the same
lesson rounds 199–200 taught the verdict's voice in a terminal.

## Driven as a user, then looked at

A headless Chromium drove the real window end to end: a realistic
fictitious Portuguese e-mail (accented subject,
`proposta-de-acordo-última-versão.pdf`) chosen, inspected, a key
created and actually downloaded, signed, verified OK in two
columns, the attachment renamed to `.pdf.exe` and refused with
the difference named, a PDF handed in as the e-mail, an HTML-only
message refused with its reason, the proof-of-time consent screen
with the 32 bytes, English, the manual, and a 480 px window.
Screenshots were looked at, not merely taken, and they found real
flaws, all fixed in this round:

1. The logo was broken — the CSP's `img-src` blocked the app's own
   icon. A strict policy that breaks your own page is still a bug.
2. The clock claim was raw ISO (`2026-12-17T23:35:22+00:00`) in a
   screen for non-technical people. Now a human date, UTC stated.
3. Only the fingerprint was shown, so the "paste the public key
   you expect" field asked for something the app never gave
   anyone. The public key is now shown, copyable, wherever the
   fingerprint is.
4. The proof-of-time screen displayed the bundle's description
   with no caveat. It is unsigned, and now says so.
5. A failure left half the verdict empty. It now carries "what to
   do now" beside "what this does not prove".
6. The hurried user could tick "I saved the key" without ever
   downloading it. The box now opens only after the download.
7. The note background had drifted warm; it is neutral again.

Hidden clients, all three hats worn here rather than delegated:

- **Manual-only user.** Gets the `.eml` instructions, the files,
  and the limits without leaving the window; the sign screen
  itself explains the key before asking for one. Remaining
  friction, named not hidden: getting an `.eml` out of a real
  mail program is still the hardest step, and no screen here can
  do it for them; the date inside the e-mail is shown as the
  header wrote it, in English, because it is evidence, not prose.
- **Rigorous technician.** Found the token-in-an-open-page flaw
  above; checked that the anchor leaf is the signature-bound leaf
  and never the raw digest, that consent is enforced server-side,
  that a receipt for another message is refused rather than
  displayed, that the unsigned description never decides a
  verdict, that FE3 is labelled, and that no screen says
  "anchored" or names a person. Remaining: pure-Python Ed25519,
  not constant-time, exactly as the core records; the key has no
  password; another process of the *same* local account can read
  the address the program opened.
- **Hurried user.** Drag and drop, files carried from signing into
  verification and time, disabled buttons instead of error
  round-trips, language switching without losing work. The one
  deliberate speed bump is the key download, and it stays.

Usability, honestly: the flows are complete and the verdict is
readable by the person it is for; what keeps this from being
software a lawyer installs is the installer, not the screens.

## What remains, exactly

- **The Windows installer.** Embedded Python, Portuguese
  step-by-step installer, desktop icon, own window with own name
  and icon, no terminal on first run, unsigned-installer
  explanation with a SHA-256, and a real Windows 11 retest as the
  final proof. Not attempted here rather than half-proved under
  Wine in a contended round; the command that runs today is
  `python3 app/cronohash_app.py`, said without makeup in the app
  README and the manual.
- Live calendar submission *from the window* was not performed:
  the transport is tested offline against the independent wire
  builder, and the live measurement already exists in
  `OTS_ANCHOR.md`. Nothing was submitted live again to decorate
  this round.
- No mail-client button, no delivery receipt, no adoption, no
  independent audit. The app changes who can touch the proof; it
  does not change what the proof is.

## Numbers

App tests: 11/11 (`python3 app/test_app.py`, offline). Project suite in this worktree: **410/410**, unchanged — the
core was not edited. Integration may recount with the app tests
folded in; 410 + 11 is the arithmetic, not a claim made here.
