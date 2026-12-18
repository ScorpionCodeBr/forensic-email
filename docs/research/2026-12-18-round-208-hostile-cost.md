# Round 208 — hostile-input cost, the server proves itself, canonical truth (2026-12-18)

Maintenance after v1.6.0, three disjoint fronts probed read-only first,
every defect reproduced before any fix, one sequential integrator.
490/490 tests (476 + 10 core + 4 app), golden vectors unchanged.
The published Windows installer is still the v1.6.0 artifact and does
**not** contain these fixes; they enter the next release. The author's
real Windows 11 retest remains the installer's final proof.

## Core: what a presenter's bytes may cost the verifier

1. **Exponential phrase ReDoS, critical.** The display-name phrase
   regex partitioned a contiguous atext run in Fibonacci-many ways:
   a 94-byte message with 26 letters and an invalid tail took over
   10 s, about 40 letters would take hours. Replaced by a linear
   predicate with the same language, checked against the old
   expression on 21,435,888 strings with zero mismatches. The same
   case now rejects immediately.
2. **Quadratic encoded-word check.** 4,000 accepted encoded-words
   took 13.8–23 s because each rescanned the whole prefix. One
   left-to-right pass carrying quote/angle/bracket state, resuming at
   the match start (an earlier encoded-word's own characters count),
   40,000 fuzz cases with zero mismatches; 4,000 words now 0.07 s.
3. **Nesting amplification.** A shared delimiter-candidate splitter
   for both walks, 60,000 fuzz bodies × 5 markers with identical part
   bytes; 90 nested multiparts around 200,000 empty lines went from
   34.2 s to about 1 s. Honest residue: nesting still copies the
   inner body once per level (now in C); bounded work is not claimed.
4. **JSON and anchor.** Surrogate scan compiled; bundle field errors
   truncated (500,000 keys once made a 5.39 MB error line);
   `proof_b64` length precheck before decoding (87,384 = 4·⌈65536/3⌉,
   exact); the verify command reads the bundle once, ending a
   time-of-check/time-of-use gap between two reads.

Corpus identity gate: 288 messages, FE3 triples and rejections plus
FE4 hashes and messages, digest
`5e3169fb153eb7c18478dc47761210354e49a803c91cacb7fb7acb767445285f`
identical before and after. Nothing already signed changes meaning.

**Not decided here:** there is still no declared cap on total message
or bundle size, part count, header size, or calendar count in a
receipt. A cap rejects honest mail above it and changes what having
the form means, so the bound — and whether the command line matches
the app's 25 MiB or the production path's 64 MiB — is the author's
call, best taken with the next format version, not smuggled in as an
optimization. An honest bundle can be far larger than its message
(100,000 minimal parts: 600 KB message, 12.4 MB summary), so message
and bundle bounds must be coherent.

## App: the server proves itself

The launcher authenticated the client, not the server: it accepted a
public title string and sent the session token to whoever squatted
the stale port. Now a fresh nonce is answered with
`HMAC-SHA256(token, "cronohash-probe-v1:{port}:{nonce}")` — the port
is bound in, so a squatter cannot relay the nonce to a genuine
session — and the token is never transmitted to an unauthenticated
listener. A fake server and a relaying squatter are both rejected in
tests. Presenter-controlled bundle summaries are shape-checked before
display (the exact verdict comparison still runs on the raw summary,
so sanitizing never turns an altered description into a pass);
malformed `Content-Length` and non-ASCII tokens get clean responses,
not handler tracebacks; temporary paths stay out of technical detail;
an unusable receipt is no longer styled green; handler sockets time
out.

Recorded, not hidden: the token still rides in the browser's argv
(readable via `/proc` on shared Linux; same-user/administrators on
Windows) — the clean cure changes how the installed window
authenticates, and that window has not yet been retested on real
Windows 11, so it waits for that confirmation. The private key still
passes through a per-user temporary file because the core's strict
reader takes a path; an in-memory reader in the core would close it.

## Documents: canonical content, not byte identity

The copyable wrong one-line issuance formula survived in the
proof-of-concept README and the hash-time binding spec (EN/PT-BR);
replaced by prose pointing at the exact FE3/FE4 definitions, and
banned in current documents by test. "Byte for byte" overclaims were
empirically false — CRLF to LF and an added `Received:` header verify,
correctly — so README, explainer, whitepaper and spec now say the same
canonical covered content: any change that survives canonicalization
in a covered field fails; transport stamps and normalization do not,
and are not proved either. One line still said the key witnesses
authorship; it shows key possession, never personal identity.
`cronohash-bundle/3` joined the enumerations that omitted it.

Exact artifact checked: installer SHA-256, size and version match
every current document. The command line was walked as a user:
keygen, sign, verify, one-byte tamper fails, wrong pinned key fails,
HTML-only refused in plain words.

## Limits, unchanged

100% of v1.0 maintained (denominator: only us and code). No
independent code audit, no adoption, the section-8 and signed-sidecar
branches never observed live, HTML-only refused by design, diversity
synthetic only. Key possession is not identity; time is a window,
never an instant; a receipt is never delivery observed.

Measures: 3 probe fronts + 3 implementation fronts, 1 integrator,
0 merge conflicts, defects fixed 4 core + 5 app + 5 document classes,
suite 490/490 in 38 s on a shared machine.
