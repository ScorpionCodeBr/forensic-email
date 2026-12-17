# Round 199 — presenter text cannot speak in the verdict's voice (2026-12-17)

Post-v1.0 maintenance, rigorous-technician probe of the v1.3.0 surface.

## Defect found, reproduced before fixing

The display-attack work of earlier rounds hardened what the *message*
can exhibit: canonical headers reject controls, raw non-ASCII and
bidi/invisible format characters (re-probed this round — all three
reject). The *bundle* had not received the same treatment.
`signer_clock_claim_utc` is unsigned, presenter-controlled text, and
`cronohash.py verify` printed it verbatim inside the verdict. A
rewritten bundle carrying a newline, a false verdict line
("OK: identity proved, sent and received, anchored in Bitcoin") and a
terminal escape verified with exit code 0 and printed that line under
the real verdict — the exact exhibit-vs-evidence confusion this
project exists to refuse, moved from the message to its wrapper.
Calendar names and error strings in the anchor sidecar had the same
surface: written by whoever presents the receipt, printed beside the
verdict, unbounded.

## Fix

- `load_bundle` (shared by the CLI and the strict verifier, so both
  inherit it) accepts only the one clock-claim form the tool writes:
  `YYYY-MM-DDTHH:MM:SS+00:00`, and a real date and time. The claim
  stays worth exactly what a signer's clock is worth — nothing about
  time — it just cannot forge verdict lines. Every bundle the tool
  wrote already carries this form, so nothing honest breaks.
- Receipt-supplied labels (calendar names, failure and upgrade error
  strings) are sanitised for display: controls, newlines and
  bidi/invisible format characters replaced, length bounded.
  Sanitising rather than rejecting keeps old honest receipts
  readable; the proof bytes, never these labels, carry the evidence.
- The strict verifier's JSON verdict was already safe (ASCII-escaped
  JSON), and now also inherits the clock-claim check.

## Verification

One new test: the reproduced spoof, an impossible date, a non-UTC
offset, free text and a non-string all fail without printing the
forged line or any escape, the honest bundle still verifies, and the
display sanitiser is pinned directly. Full suite and demo in the
commit message. FE3/FE4 hashes, bundle and sidecar formats and the
section-8 path unchanged; no format or version movement.

## Still open (unchanged limits)

Live calendar Bitcoin branch not yet observed (read-only watch
running), section 8 never anchored live, no adoption,
independent review or real-world mail diversity, English command
line, HTML-only mail rejected. Candidate from round 193 still open:
a quoted semicolon in a Content-Type `name` parameter (valid grammar
that rejects today — usability, not ambiguity).
