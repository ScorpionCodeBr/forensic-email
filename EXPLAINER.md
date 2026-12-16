# Forensic Email, explained in plain language

_This document explains the proposal without assuming any technical background. For the full specification, see `WHITEPAPER.md`. The Portuguese version is `EXPLAINER.pt-BR.md`._

## The problem

Today, when an email is used as evidence — in a lawsuit, a dispute, an investigation — we are forced to **trust the server**. Email passes through servers that store, stamp, and deliver the message, and there is no independent proof of when it was sent or that its content is the original.

If the server operator wants to, they can fabricate an old email: rewrite the date, insert the message straight into the inbox, re-sign with an old key. And nothing in the email's files gives it away, because the date, the delivery stamps, and the logs are all produced by the same server whose word is being questioned. In this project we call that **"the server cannot be its own witness"**.

The worst case is when sender and recipient use the **same provider** — one admin console, one key, no independent hop. And it also covers the gravest scenario: a state that wants to incriminate someone by fabricating emails and then presenting their "discovery" as evidence.

## The proposal

An opt-in mode, called **Forensic / Auditable Email**, that anyone can turn on. Anyone who does not turn it on keeps ordinary email exactly as it is — nothing changes for them. For those who turn it on, four pillars:

1. **Author signature, on the author's own device.** The message is signed with a private key only the author controls — preferably on a hardware device, like a physical key. The server never holds that key. Today "authorship" is tied to a session logged into the server, not to the person.
2. **Content hash.** Before sending, a mathematical fingerprint of the message is computed — body, attachments, important headers, plus a random salt. Any byte changed afterwards changes the fingerprint. This proves the content was not altered *after* it was computed.
3. **Signed delivery receipt.** The recipient returns a signed receipt confirming receipt — what and when — or a signed non-delivery receipt. Today there is no proof of delivery: the sender must prove the email arrived, and an ordinary email does not prove that.
4. **Anchoring on an external public blockchain.** Only the root of a hash tree goes on the chain — never the content. This proves that hash **existed no later than** the anchor time. And the chain must be external and public: a log run by the provider itself does not count, because it is the same server witnessing itself.

## The two proofs

Everything comes down to two proofs:

- **The hash proves the content**: if the message is altered afterwards, the hash no longer matches.
- **The blockchain proves the time**: if someone says the email is from 2010 but the anchor is from 2026, the date is false — because the proof only covers "existed by the anchor", never an exact instant.

The fusion of the two has its own name in this project: **Hash-Time Binding** — and its bilateral form is called **CronoHash**. The idea is to bind content to time on both sides: the hash carries the latest public block at issuance time, and the anchor carries the hash. The result is not "it was sent at exactly 10:04" — a blockchain cannot prove that — but "it was issued inside this 1-to-2-hour window". That is less than it sounds, but it is honest and verifiable by anyone, without trusting anyone.

## What it does NOT prove

This part matters as much as the proposal:

- **It does not prove the content is true.** It only proves the content was not altered after it was signed. A signed and anchored lie is still a lie.
- **It does not fix the past.** An email from 2010 without these protections still has no proof — proof cannot be created retroactively. For old mail, what exists is a corroboration table: what strengthens or weakens its credibility.
- **It does not stop coercion.** If someone seizes the device or forces the person to sign, cryptography does not save them. And someone fabricating an accusation can simply not turn the mode on — ordinary email keeps existing and being accepted.
- **It does not prove authorship.** The hash proves the content, the anchor proves the time, and the signature proves only that whoever held the key signed — a third party with the password or key produces an identical signature. Authorship by a specific person remains an inference, rebuttable by evidence the key was shared, leaked, or stolen.

## Where the project stands

The project is public, with a whitepaper and manifesto in Portuguese and English, legal analysis, a threat model, and a Python proof of concept demonstrating the mechanics. An independent adversarial review found real flaws — the main one being that the anchor bound the hash, not the signature — and they were fixed in the following rounds.
