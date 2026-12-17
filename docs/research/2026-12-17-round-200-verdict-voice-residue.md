# Round 200 — the verdict's voice, the residue (2026-12-17)

Post-v1.0 maintenance. Round 199 was first committed on the
v1.2.0 base as a second "round 194" and rebased over the published
v1.3.0 audit correction (round 198; retrospectives 194–197 already
hold those numbers); the loop renumbered it to 199, corrected its
test count to the real base, and published it. This round checks
the surface that rebase left unexamined: the formats v1.3.0 added,
and every verdict printer round 199 claimed was already safe.

## Defect found, reproduced before fixing

Round 199 recorded that "the strict verifier's JSON verdict was
already safe (ASCII-escaped JSON)". It was not.
`signed_bundle_verifier.py` printed its verdict with
`ensure_ascii=False`. JSON escapes controls and newlines either
way, so a forged newline or terminal escape in a
presenter-written calendar label stayed inert — but a bidi
override (U+202E) and a line separator (U+2028) reached the
terminal raw, inside a verdict that verified with exit code 0,
free to reorder or break the lines around a real OK. Reproduced
with a pending receipt whose calendar label carried both, beside
a false "identity proved" claim.

## Fix

The strict verdict is now printed ASCII-escaped, exactly like the
production verifier's. A JSON reader decodes the escapes and gets
every label back exactly; a terminal never obeys them. No field,
format or verdict meaning changes — accented summary text is
escaped in the printed bytes and identical once parsed.

## Bundle/2 and Lite, checked and pinned

The two v1.3.0 formats could not do this, and now a test proves
it instead of a reading asserting it. Their only
presenter-written strings a verdict can echo are the chain names
in a refusal — everything else is canonical hex, an integer, a
fixed format or digest-format name, or recomputed from the
message — the refusal quotes the name with `repr`, and the
production CLI prints ASCII-escaped JSON. A `cronohash-bundle/2`
and a `cronohash-lite/1` relabelled, freshness and anchor
together, with a chain name carrying a bidi override, U+2028, a
terminal escape, a newline and a false OK line both refuse with
exit code 1, ASCII-only stdout, and the verifier-pinned chain
reason intact. The error paths were swept too: duplicate JSON
keys and canonicalizer refusals quote presenter text with `repr`
or from fixed allowlists, malformed bundles are JSON verdicts,
and configuration errors carry only the verifier's own inputs.

## Verification

Two new tests, the reproduced strict-verdict spoof and the
bundle/2 + Lite relabeling. Full suite and demo in the commit
message. FE3/FE4 hashes, every format and the section-8 path
unchanged; a maintenance round, so no version movement and the
documented 407 stays the v1.3.0 release count, as in round 199.

## Still open (unchanged limits)

Live calendar Bitcoin branch not yet observed, section 8 never
anchored live, no delivery receipt or Full verdict in the
production verifier, no adoption, independent review or
real-world mail diversity, English command line, HTML-only mail
rejected. Candidate from round 193 still open: a quoted semicolon
in a Content-Type `name` parameter.
