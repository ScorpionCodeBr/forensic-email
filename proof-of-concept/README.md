# Proof of concept — Merkle-tree anchoring demo

Dependency-free Python (standard library only).

## What it proves

The *mechanism* of Pillars B and D of the proposal:

1. A salted hash binds a message (body + headers + attachments) to a fingerprint that reveals nothing and changes completely if one byte changes.
2. A signature over that hash binds the author to the fingerprint.
3. A Merkle tree aggregates many message hashes (and receipt hashes) into a single 32-byte root.
4. A logarithmic-size inclusion proof lets anyone verify that a given hash was in the batch that produced the root.
5. In production, that root — and only that root — is anchored in a public timechain (Bitcoin via OpenTimestamps). This demo prints the root instead of broadcasting a transaction.

## What it does NOT prove

- It does not implement a real signature algorithm: Python's standard library has no Ed25519, so the demo uses HMAC with a device key as an explicit *stand-in* for a hardware-key signature. The binding (sign over H) is what is demonstrated.
- It does not broadcast to Bitcoin, run a mail server, or implement SMTP.
- It does not prove the deployment is secure. It proves the mathematics of the Merkle layer works.

## Run

```bash
python3 merkle_demo.py
python3 -m pytest test_merkle_demo.py -q
```
