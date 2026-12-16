# Round 174 — 2026-12-16: MIME-Version, when present, must assert 1.0

Post-v1.0 hardening. The structural MIME fields the freeze reads
(Content-Type, Content-Transfer-Encoding) were parsed strictly, but
the field that asserts the entity is MIME at all was ignored:
`MIME-Version: banana`, `MIME-Version: 2.0`, `1.1`, an empty value
and a duplicated field all bound while the extractor parsed the
entity as MIME 1.0.

RFC 2045 section 4 makes the field the assertion of conformance:
messages composed in accordance with the document must include it
with the verbatim text `MIME-Version: 1.0`, its presence asserts
compliance, and a message received with a value other than 1.0
cannot be assumed to conform to the document. A reader honouring
that exhibits the raw body — boundaries and all — where the hash
binds the extracted leaves: the same presented bytes, two readings,
exactly the ambiguity the freeze rejects elsewhere.

Now, at the top level and inside any part, a present MIME-Version
must be a single field asserting exactly `1.0`. Comments are
ignored, as section 4's note to implementors instructs
(`1.0 (produced by a tool)`, `(produced by a tool) 1.0` and
`1.(produced by a tool)0` are all 1.0), but a comment must
terminate. `01.0` rejects: readers comparing the string and
readers comparing the number disagree. Absence still binds as
before — the freeze reads a headerless entity as text/plain, and
requiring the field would make legacy plain mail unhashable for no
ambiguity; it is the false assertion, not the missing one, that
splits readers.

The legacy-mail core claim is untouched: canonicalization makes
one presented message hash one way; it still shows nothing about
whether an operator fabricated mail issued outside the protocol.

## Verification

314/314 tests passing (1 new), demo clean (exit 0), FE3 golden
vector unchanged (no canonicalization change for conforming mail).
Diff scanned: no personal data, no company names.

## Sources

- RFC 2045 section 4, MIME-Version Header Field
  (https://www.hjp.at/(de)/doc/rfc/rfc2045.html).

## Open (unchanged)

Live public-chain anchor remains opportunistic/post-v1.0; HTML-only
mail has no frozen canonical form; independent review; FE4
candidate for binding preamble/epilogue and part metadata.
Nothing waiting on the maintainer.
