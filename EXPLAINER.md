# Forensic Email, explained in plain language

_This document explains the proposal without assuming any technical background. For the full specification, see `WHITEPAPER.md`. The Portuguese version is `EXPLAINER.pt-BR.md`._

## The problem

Today, when an email is used as evidence — in a lawsuit, a dispute, an investigation — we are forced to **trust the server**. Email passes through servers that store, stamp, and deliver the message, and there is no independent proof of when it was sent or that its content is the original.

If the server operator wants to, they can fabricate an old email: rewrite the date, insert the message straight into the inbox, re-sign with an old key. And the email's own files may give nothing away, because the date, the delivery stamps, and the logs are all produced by the same server whose word is being questioned. In this project we call that **"the server cannot be its own witness"**.

The worst case is when sender and recipient use the **same provider** — one admin console, one key, no independent hop. And it also covers the gravest scenario: a state that wants to incriminate someone by fabricating emails and then presenting their "discovery" as evidence.

## The proposal

An opt-in mode, called **Forensic / Auditable Email**, that anyone can turn on. Anyone who does not turn it on keeps ordinary email exactly as it is — nothing changes for them. For those who turn it on, four pillars:

1. **Author signature, on the author's own device.** The message is signed with a private key that is supposed to be controlled only by the author — preferably on a hardware device, like a physical key. "Supposed to" matters: the system cannot see who really held the key, and if it was shared or stolen the signature looks exactly the same. Under that premise, the server never holds the key and cannot sign by itself. Today "authorship" is tied to a session logged into the server, not to the person.
2. **Content hash.** Before sending, a mathematical fingerprint of the message is computed — body, attachments, important headers, plus a random salt. Any covered byte changed afterwards changes the fingerprint. This shows the covered content was not altered *after* it was computed — in the older FE3 format attachment names were not covered and could still be swapped; FE4 (v1.1.0) binds every part's name, type and order as well, while transport headers and rendering stay outside any format here.
3. **Signed delivery receipt.** Whoever holds the receipt key — the recipient's server, or in the strong mode the recipient's device — signs an attestation over that exact message hash, or a signed non-delivery statement. The time written inside the receipt is that signer's claim until the receipt itself is anchored, and a server that drops a message and signs nothing leaves a gap, not a confession. Today there is no proof of delivery: the sender must prove the email arrived, and an ordinary email does not prove that.
4. **Anchoring on an external public blockchain.** Only the root of a hash tree goes on the chain — never the content, and never the bare message hash either: a signed message's leaf binds its signature too, and the unsigned Lite mode has its own leaf that proves existence only, never who wrote anything. This proves that hash **existed no later than** the anchor time. And the chain must be external and public: a log run by the provider itself does not count, because it is the same server witnessing itself.

## The two proofs

Everything comes down to two proofs:

- **The hash proves the content**: if the message is altered afterwards, the hash no longer matches.
- **The blockchain bounds the time**: an anchor alone only says "existed no later than this" — so an email claiming 2010 and anchored in 2026 is *not* refuted by the anchor alone; any earlier date passes a one-sided test. That is exactly why the issuance form below binds both sides of the window, so a claimed date outside the window fails.

The fusion of the two has its own name in this project: **Hash-Time Binding** — and its bilateral form is called **CronoHash**. The idea is to bind content to time on both sides: the hash carries the latest public block at issuance time, and the anchor carries the hash. The result is not "it was sent at exactly 10:04" — a blockchain cannot prove that — but "this signed form was issued inside this roughly 1-to-2-hour window" (the width is measured from the chain, and congestion or clock skew among miners can widen it). That is less than it sounds, but it is honest and checkable by anyone with the bundle, the pinned keys and the chain headers — trusting the chain's consensus and the verifier's code, not the server.

## What it does NOT prove

This part matters as much as the proposal:

- **It does not prove the content is true.** It only shows the covered content was not altered after it was hashed and signed. A signed and anchored lie is still a lie.
- **It does not fix the past.** An email from 2010 without these protections still has no proof — proof cannot be created retroactively. For old mail, what exists is a corroboration table: what strengthens or weakens its credibility.
- **It does not stop coercion.** If someone seizes the device or forces the person to sign, cryptography does not save them. And someone fabricating an accusation can simply not turn the mode on — ordinary email keeps existing and being accepted.
- **It does not prove authorship.** The hash proves the covered content, the anchor bounds the time (a window, never an instant), and the signature proves only that whoever held the key signed — a third party with the password or key produces an identical signature. Authorship by a specific person remains an inference, rebuttable by evidence the key was shared, leaked, or stolen.

## Where the project stands

The project is public, with a whitepaper and manifesto in Portuguese and English, legal analysis, a threat model, and a Python proof of concept demonstrating the mechanics. Adversarial review rounds inside the project — not an independent outside audit, which has not happened — found real flaws — the main one being that the anchor bound the hash, not the signature — and they were fixed in the following rounds.

Since v1.1.0 (2026-12-17) there is also a command a technical person can use on a real e-mail file: sign it (in FE4, so attachment names and types are bound and renaming an attachment breaks verification), verify it offline, and — only if they choose, after being told exactly what leaves the machine — submit 32 bytes to public OpenTimestamps calendars. That anchor client was tested live as far as a pending promise from all four public calendars; the Bitcoin branch has not been observed live yet, because calendars mine on their own schedule, usually hours, and a pending promise is not proof of time. Even a path ending in a block still needs the verifier's own headers checked before any time is proved; since v1.2.0 that check exists (`production_verifier.py verify-signed`: the FE4 bundle and the anchor receipt against headers, proof of work and a checkpoint the verifier pinned itself, an attestation outside its headers' coverage reported present but unchecked), and then it proves existence no later than that block — one-sided, with block-stamp slop, never an instant, and never which person held the key. It is tested offline with mined test headers; no live calendar block has been checked yet, because none has been observed yet.

What does not exist yet, so nobody has to guess: no adoption or deployment, no live issuance anchor with real confirmations, no independent audit, no button in a mail client (a command line in English is not that), no testing against the real diversity of mail in the wild, and the two-sided issuance form has never been anchored live. What changed: `cronohash-bundle/2` now carries FE4 — names, types and the MIME tree bound — through that two-sided §8 window `[F, A]` in the production verifier, exercised in a regtest laboratory and never on a live chain; `cronohash-bundle/1` remains FE3, whose attachment names and types are unbound, and the CLI's OpenTimestamps verdict remains one-sided in time. There is no delivery receipt and no Full verdict in the production verifier at all: `cronohash-bundle/1`, `cronohash-bundle/2` and `cronohash-lite/1` carry no receipt field (a presented one rejects as an unknown field), and the receipt composition exists only inside `merkle_demo.verify_issued_bundle`, coupled to the FE3 form, with the lab unable to model a second anchor beside the issuance anchor (no UTXO set). Full is the mode as designed, not a verdict that ships; what ships is Lite and Standard. The README keeps the current list.
