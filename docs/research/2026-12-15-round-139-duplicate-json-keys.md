# Research Round 139 — 2026-12-15 — Duplicate JSON Keys in the Bundle

**Scope note:** post-v1.0 critical-correctness round (marco-primeiro
exception (c): the round-134 acceptance path's claim that the
presented artifact verifies as the content it binds). The v1.0
denominator (FE3 canonicalization → regtest issuance → strict
bundle → production verifier) stays complete at 100%; the live
Signet anchor remains an opportunistic post-v1.0 item and nothing
waits on the operator.

## The defect: one exhibit, two bodies

Probing the production verifier's bundle intake reproduced a
tampering-that-still-verifies defect. `main()` read the bundle
with plain `json.load`, which keeps the **last** of duplicate
object keys. A bundle file carrying two `body` fields —

```json
{"body": "tampered body first", "format": "cronohash-bundle/1",
 "body": "<the signed body>", ...}
```

— verified `ok: true`, exit 0, against the second body, while a
first-occurrence reader of the same exhibit (a human reading the
file, a tool that keeps the first occurrence, a text search)
saw the tampered body under that verdict. The same held for
nested duplicates (`headers.from`, anchor/freshness fields) and
for the verifier's own headers file (duplicate `height` silently
resolved to the last value). RFC 8259 section 4: names within an
object SHOULD be unique, and when they are not, the behavior of
parsers is unpredictable — some keep the last, some the first,
some reject. That is presenter shopping inside a single
artifact: the strict bundle (round 132) already rejected unknown
and trust-root keys precisely so no second, presenter-supplied
value sits in the artifact for a downstream reader to pick up,
but a duplicate key smuggled exactly that past the shape check,
because the shape check only ever saw the collapsed dict.

Also probed, no defect: a lone-surrogate body string and
`claimed_send_time` as bool/float/string already reject as
malformed-bundle verdicts.

## The fix

`production_verifier.py` parses both JSON inputs strictly
(`parse_strict_json`):

- A duplicate object key at any nesting level rejects. Keys
  compare after JSON string decoding, so `"bod\u0079"` duplicates
  `"body"`.
- The non-JSON constants `NaN`/`Infinity`/`-Infinity`, which
  Python's parser otherwise accepts into numeric fields, reject
  (the RFC 8259 grammar has no such literals).
- A duplicate/malformed bundle is a malformed-bundle verdict
  (exit 1, `ok: false` JSON on stdout) — it is the presenter's
  artifact. The same failure in the verifier's own headers file
  is a verifier-configuration error (exit 2, no verdict), as
  before. Unreadable files remain configuration errors.

No well-formed bundle changes verdict; the FE3 golden vector is
untouched. `ARCHITECTURE.md` section 7 records the rule (that
file has no PT-BR twin).

## Verification

- Reproduced before the fix: duplicate-`body` bundle verified
  `ok: true` via the CLI (exit 0); duplicate-`height` headers
  file likewise. After the fix: exit 1 with
  `malformed bundle: duplicate JSON object key 'body'`, and
  exit 2 for the headers file.
- 1 new test (`test_production_verifier.py`): top-level, nested,
  and unicode-escaped duplicate keys and `NaN` reject in
  `parse_strict_json`; CLI exit 1 for a duplicate-`body` bundle,
  exit 2 for a duplicate-`height` headers file.
- Full suite and demo results recorded in the commit message.

## What remains open

Unchanged honest post-v1.0 limits: live public-chain anchor
(Signet/mainnet, opportunistic, no faucet click gating
anything), HTML-only mail form, independent security review,
and the FE4 candidate (binding preamble/epilogue and part
metadata). Other JSON readers in the PoC (public header-fetch
helpers, the local Signet lab state file) read non-exhibit data
and were left as-is; the bundle and the verifier's headers file
are the two inputs a verdict depends on. The core claim is
unchanged: legacy mail issued outside the protocol carries
nothing in its artifacts showing the server operator did not
fabricate it.

## Sources

- RFC 8259 section 4 (object names SHOULD be unique; duplicate
  handling unpredictable) and section 6 (number grammar; no
  `NaN`/`Infinity` literals): https://www.rfc-editor.org/rfc/rfc8259
- Rounds 132–138 logs and modules, this repo.
