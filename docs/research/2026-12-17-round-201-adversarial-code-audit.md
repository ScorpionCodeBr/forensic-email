# Round 201 — adversarial code audit: forge the verdict (2026-12-17)

Post-v1.0 maintenance, front A of a parallel round. The external
audit of round 198 read documents and ran no code; the code had
never had an audit pass whose only job was to forge a verdict.
**This is not an independent audit.** The same project that wrote
the code wrote the attacks, with the code open. An independent
reviewer would bring different blind spots, and nothing in this
round may be sold as that. What it is: every attack executed,
the ones that worked reproduced before any fix, each fix at the
root with a permanent regression in
`proof-of-concept/test_adversarial_forgery.py`. Offline
throughout: regtest lab chains, injected transports, no network,
no real key, no live submission, nothing already signed changes
meaning, no new format.

## Real holes, reproduced before fixing

1. **A presenter-written height hung the strict verifier.**
   `_check_bitcoin_attestation` measured header coverage with
   `range(span_from, span_through)`. The attestation height is a
   varuint in proof bytes, up to 2^64; a height of 10^12 in a
   few-hundred-byte receipt hung the verifier (killed at a 5 s
   timeout, one header held). Coverage is now measured against
   the headers actually held — the first missing height comes
   from the sorted heights in hand, and the difficulty-boundary
   scan runs only on a fully covered span — so the work is
   bounded by the verifier's own header file. A far checkpoint
   is the same fast coverage answer.

2. **SHA-1 and RIPEMD-160 steps replayed to a checked anchor.**
   A hand-built path (append, SHA-1, append, Bitcoin attestation)
   replayed exactly like a calendar path. A 160-bit step is the
   weakest link of the anchor, and SHA-1 chosen-prefix collisions
   are demonstrated, not theoretical: two messages prepared in
   advance — both outcomes of a contract — can collide their
   leaves through that step, one path anchors in a transaction of
   the preparer's own, and the other message later exhibits under
   the same checked block. That is the equivocation the SHA-256
   signature-bound leaf exists to prevent, reopened by an
   operation no calendar aggregation needs (append/prepend/
   SHA-256). Both operations are now recognised and refused, like
   Keccak. Cost, honestly: a proof some other client built with a
   160-bit step no longer verifies here; no receipt this project
   ever recorded carries one, and the recorded real calendar
   fixture still parses.

3. **A receipt could authorise its own host.** `upgrade()` added
   the receipt's own calendar entries to the allowed-host list,
   so a rewritten receipt that relabelled an entry to an attacker
   host *and* pointed its pending URI there passed the check the
   earlier test pinned for the half-rewritten case; the injected
   transport recorded the request to the attacker address. Only
   the caller's calendar list authorises a host now; a custom
   calendar must be named again to be upgraded. Beside it: the
   default HTTP opener followed redirects anywhere, one 302 from
   an internal address, so redirects now stay on the named host
   over HTTPS. (The offline test that poisons
   `urllib.request.urlopen` no longer intercepts the transport,
   which builds its own opener; the paths it exercises never call
   a transport at all, but that test is weaker than it reads.)

4. **Invented corroboration.** Offline status counted every
   distinct calendar *label* as an independent operator group, so
   one proof copied under ten invented hosts reported ten groups.
   Only recognised operator groups count now — and even a known
   label is only a label, said in the code: nothing offline proves
   that operator answered.

5. **A field name spoke in the verdict's voice.** Rounds 199–200
   closed presenter values and chain names; the CLI's
   unexpected-fields error still joined JSON key names raw, so a
   key carrying a newline, a false `OK: identity proved` line, a
   terminal escape and a bidi override printed all four inside
   the FAILED line. Names are quoted with `repr` there and in the
   production verifier's unknown-field reason.

6. **Four hostile JSON spellings.** Nesting past the parser's
   recursion raised an uncaught `RecursionError` — a traceback,
   no verdict. `1e999` is valid grammar Python reads as `inf`,
   through the NaN/Infinity door. A 4300-digit negative freshness
   height parsed and then crashed a rejection reason formatting
   `height - 10` past Python's integer-string limit. A lone
   surrogate escape is not Unicode text: it crashes a UTF-8
   terminal and reads differently per consumer. Strict JSON now
   refuses all four at the door — integers fit a signed 64-bit
   field, floats are finite, nesting is a `ValueError`, strings
   are text — so every caller (bundle, headers, receipt, key)
   gets a verdict or a configuration error, never a traceback.
   The dict-level API can still be handed a 4300-digit integer by
   a Python caller; the file formats, which are the presenter
   surface, cannot.

## Attacked and refuted, now pinned

- **Content:** body, covered header, attachment bytes, name case,
  one bit of salt, one bit of each signature half, zero salt, an
  invented proof step — all reject with `proved` empty. One
  attack of mine "verified": it flipped only base64 pad bits,
  which decode to the same bytes. The decoded leaf binds, never
  its spelling; pinned as dressing, not a hole.
- **Window:** claimed times at F-1, A+1, 0, negative and huge;
  bool/float/string claims; median and raw-stamp lies; `g_max`
  0, negative and inflated (inflation still verifies because the
  enforced value is the published cap — the claim never moved
  it); an older and a newer real block swapped in as freshness
  (the digest commits to B_F, so the signature dies first);
  anchor moved to the freshness block, earlier and later. The
  inclusive edges verify, and F < A: a window, never an instant.
- **Anchor and chain:** a real Lite anchor borrowed for a signed
  leaf, this bundle on another issuance's headers, checkpoints
  one block off / wrong height / past the tip, a header re-nonced
  until its work misses the ceiling with stated fields updated to
  match, the bundle on a chain name the verifier did not pin.
- **Downgrades:** /2 as /1, /2 as Lite, Lite as /2, a signature
  bolted onto Lite, `mode` and `digest_format` claims on /2, Lite
  FE4 relabelled FE3. A key obtained after a Lite anchor, signing
  the true digest correctly, still cannot spend the anchor.
- **Salt:** with it, a candidate costs one hash — modelled by
  `dictionary_recovery`, never denied; without it the same
  dictionary finds nothing. Short/long/uppercase/odd/spaced
  credential hex never reaches the cryptography. Two signings
  draw different salts, two keygens different keys.
- **Canonicalization, paths the suite had not walked:** filename
  case, inline re-disposition, RFC 2231 language tags (en vs pt
  vs none), a zero-width joiner in a name, dotfiles, double dots,
  a size claim, a charset on a binary part — all move the digest;
  percent-escape case, the charset a name travelled in and
  content-type case are dressing. Two split readings are the
  freeze's stated cost, pinned so nobody "fixes" them silently
  into FE4: a recased domain and the same instant in another zone
  are different claims as written (availability, never forgery).
- **Types and nesting:** trust roots and junk at every level,
  `external` as `"true"` and `1`, bool and float heights, a
  negative inclusion index, a branch repeated 200 times,
  non-object bundles.
- **Bounds:** proof past the step cap, a message past 64 MiB
  refused on the hex text, 100 KB of anchor-transaction garbage,
  an oversized timestamp. The script analyzer was probed with
  nested conditionals, checksig and stack floods: the 10,000-byte
  script and 201-operation caps refuse in hundredths of a second.
- **Dependencies:** every import in the production modules is the
  standard library or this directory, checked by parsing the
  sources. The hand-rolled cryptography is Ed25519 (strict:
  canonical points, S < L, prime subgroup, domain-separated
  payload; declared not constant-time, so a timing adversary
  against a signing key is out of scope and a hardware key is the
  answer) and RIPEMD-160 only for reading script opcodes, never
  for a commitment of ours. Verdict-guarding hash comparisons are
  `compare_digest` or comparisons of public recomputed values a
  presenter already holds; the signature is an equation, not a
  byte comparison. The one seeded `random` is a simulation; every
  secret comes from `secrets`.

## Measured limits, not fixed here

- Canonicalization is linear but slow per byte, and nesting
  multiplies it: 90 multiparts around 900 KB took 7.7 s, 20,000
  parts 1.9 s, a 900 KB folded subject 3.2 s (some fifteen
  per-character passes in the header text checks). A 64 MiB
  message at the nesting cap is minutes of verifier work. The
  caps are the freeze's; lowering them would reject messages the
  format admits, so this round measures and reports rather than
  silently narrowing FE3/FE4. The CLI `.eml` path has no byte cap
  at all — the operator's own file, but a presented one is
  unbounded work.
- Many attestations in one receipt each re-check the header span;
  bounded by proof caps, still a multiplier a hostile receipt
  controls.
- `/1` keeps no proof-step or attachment cap (new-format bounds
  only, as v1.3.0 said); the work is linear in the exhibit.
- TOCTOU: each verifier reads the message and bundle it judges
  once and judges those bytes; a file swapped after the verdict
  is a different exhibit, which no verifier can prevent. The CLI
  checks bundle existence before loading it — the load is the
  reading that counts.
- Header version and most-work are not checked (the checkpoint
  and the verifier's own header source carry chain identity, as
  everywhere); a minority fork following the schedule and
  continuous with the checkpoint is the stated limit, unchanged.
- Not attacked: the receipt composition inside
  `verify_issued_bundle` beyond its existing rounds (front B's
  ground this round), the signet/regtest labs as producers,
  timing channels, fault injection, the Python and OpenSSL
  implementations underneath, and any live calendar or chain.
  No collision was computed; the SHA-1 hole is closed on the
  demonstrated state of the art plus an executed replay, not on
  a collision of ours.

## Count

426/426 tests (410 on the base, 16 new in
`test_adversarial_forgery.py`), full suite on this tree. FE3/FE4,
every format and the section-8 path unchanged; the behaviour
changes are the refusals above, each of a spelling or path no
honest producer in this repository emits.
