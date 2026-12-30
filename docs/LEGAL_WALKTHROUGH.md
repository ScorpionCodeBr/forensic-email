# Reproducible Legal-Evidence Walkthrough (Forensic Email)

This walkthrough shows how an independent party (counsel, forensic expert, court clerk, or journalist) verifies a Forensic Email bundle completely offline with zero third-party trust.

## 1. Evidence Bundle Structure

A complete Forensic Email evidence package commits to four verifiable layers:
1. **Canonical message + salted hash:** commits to the exact RFC 5322 headers and body without leaking plaintext into public anchors.
2. **Local author signature (Ed25519):** proves origin integrity under the author's published keypair.
3. **Signed delivery receipt:** proves counterparty/relay receipt at a specific point in the exchange.
4. **Merkle inclusion proof + timechain anchor:** bounds the message inside a bilateral freshness/anchor window (lower-bounded by a recent block hash, upper-bounded by the anchored Merkle root).

## 2. Offline Verification Procedure

```bash
# 1. Verify the repository's reference test suite locally
python3 -m pytest -q

# 2. Verify any evidence bundle offline via CLI
python3 -m forensic_email --help
```

Cross-implementation verification is also supported by [**`ScorpionCodeBr/cypherverify`**](https://github.com/ScorpionCodeBr/cypherverify) (offline universal verifier) and [**`ScorpionCodeBr/cronohash`**](https://github.com/ScorpionCodeBr/cronohash) (bilateral temporal-window conformance vectors).

## 3. Chain-of-Custody Checklist for Judicial Submission

- [ ] Preserve original raw `.eml` bytes and bundle JSON without re-encoding line endings (`CRLF`/`LF`).
- [ ] Record SHA-256 digest of the archive in the formal report alongside the verifier version tag.
- [ ] Include both the public author key fingerprint and the independent block height/hash for the freshness and anchor bounds.
- [ ] Verify offline on a clean air-gapped machine and attach the deterministic verification output.
