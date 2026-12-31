# Reproducible Legal-Evidence Walkthrough (Forensic Email)

This walkthrough shows how an independent party (counsel, forensic
expert, court clerk, or journalist) verifies a Forensic Email bundle
completely offline, using only this repository's own tools. Every
step below was checked against the code in this repository; the
commands are the ones the repository actually provides.

Read the limits in section 4 before relying on any verdict. A
verified bundle proves less than intuition suggests, and this
project states that ceiling everywhere, including here.

## 1. Evidence Bundle Structure

A complete Forensic Email evidence package commits to up to four
verifiable layers. Not every bundle carries every layer: the
receipt and the two-sided issuance window exist today in the
production verifier over a local regtest laboratory chain only,
and no live §8 anchor has ever been observed (see section 4).

1. **Canonical message + salted hash:** commits to the exact
   canonical covered content (headers and body as canonicalized by
   FE3/FE4) without putting plaintext into public anchors.
2. **Local author signature (Ed25519):** proves that whoever held
   the private key signed that covered content. It does not prove
   which person held the key; personal authorship is a rebuttable
   inference from custody evidence, never a cryptographic fact.
3. **Signed delivery receipt:** a signed attestation by whoever
   held the destination system's receipt key, over that exact hash.
   It attests acceptance by that system as the key holder states
   it; it does not prove delivery to, or reading by, any person,
   and a dishonest key holder could sign a false attestation —
   which is why the key must be pinned and custody still argued.
4. **Merkle inclusion proof + timechain anchor:** an anchor proves
   the hash existed **no later than** the anchored bound — never
   that the message was created at that time. The two-sided
   freshness window (lower-bounded by a recent block hash,
   upper-bounded by the anchored Merkle root) is the §8 issuance
   form; it has been exercised end to end in the regtest laboratory
   and never anchored on a live public chain.

## 2. Offline Verification Procedure

```bash
# 1. Run the repository's reference test suite (standard library
#    only — no pytest or any other dependency is needed or used)
python3 proof-of-concept/run_tests.py

# 2. Verify an e-mail and its bundle offline via the CLI
python3 proof-of-concept/cronohash.py verify message.eml message.eml.cronohash.json

# 3. Strict routes: for a CLI bundle with an anchor sidecar, the
#    strict verifier checks the sidecar against its own headers —
python3 proof-of-concept/production_verifier.py verify-signed --help
#    and for a §8 / Full lab bundle, `verify` with the bundle, its
#    headers file, the pinned keys and the checkpoint (the exact
#    invocations are printed by proof-of-concept/acceptance_lab.py
#    and listed in proof-of-concept/README.md)
```

Every verdict prints a *what this proves / what this does NOT
prove* column. The second column is part of the evidence: file it
with the first.

## 3. Chain-of-Custody Checklist for Judicial Submission

- [ ] Preserve the original raw `.eml` bytes and the bundle file
  exactly as received; do not re-encode, re-wrap or edit either.
- [ ] Record the SHA-256 digest of the archive in the formal
  report alongside the verifier version (see `VERSION`).
- [ ] Include the pinned public key fingerprint relied on, and,
  where an anchor is claimed, the block height/hash of both
  bounds and the headers the verifier checked them against.
- [ ] Verify offline on a clean machine and attach the full
  deterministic verification output, including the
  *does NOT prove* column.

## 4. What a Verified Bundle Does Not Prove

- It does not prove which person sent, signed or received anything:
  only that whoever held a key signed that covered content, that
  whoever held a receipt key attested to that hash, and that both
  existed no later than their public bounds.
- It does not prove the content is true, complete or in context.
- A pending OpenTimestamps attestation is a calendar's promise,
  not proof of time.
- Today this is a research proof of concept, not a deployed exhibit
  system: no live §8 anchor, no live signed anchor end to end (the
  one live observation is an unsigned test leaf in a real block),
  no adoption and no independent review. The legal analysis in
  `LEGAL.md` is about the design and the verdict's ceiling.
