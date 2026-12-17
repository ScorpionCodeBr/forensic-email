# Manifesto for Forensic Email

## Email is evidence. Build it like evidence.

Every day, courts convict and acquit on the basis of an email. Governments fall on the basis of an email. Careers end on the basis of an email.

And every day, that email rests on nothing but trust in a server.

We are told to trust that the provider did not alter it. To trust that the administrator did not fabricate it. To trust that the log was not rewritten. To trust that the key that signed it five years ago — a key that has since been rotated and deleted — once said what the provider now claims it said.

**Trust is not proof. And in a criminal trial, trust is not enough.**

## The asymmetry

A citizen accused by an email cannot inspect the server that produced it. They cannot subpoena the signing key that no longer exists. They cannot prove a negative — that a message was *not* written, *not* altered, *not* backdated — when the only witness is the infrastructure of the accuser.

A state that can fabricate the email that incriminates you does not need to fabricate anything else. The rest of the process — the warrant, the indictment, the trial — follows lawfully from a lie.

This is true in every country, under every legal system, for every citizen. It is not a partisan claim. It is an architectural fact.

## What we demand is small

We do not demand that all email change. We do not demand that anyone publish their messages. We do not demand a new company, a new coin, or a new trusted authority.

We demand four things, all of them already possible, all of them cheap:

1. **That the author sign the message on their own device**, with a key the server never holds — so a server alone cannot forge the signature. A signature proves whoever held the key signed, never by itself which person that was: a shared, leaked or stolen key signs identically.
2. **That the message be hashed with a fresh random salt** — so any alteration of a covered field is detectable and the hash gives an observer without the salt no practical way to test guesses about the content (a salt-holder can dictionary-attack a short message — round 14).
3. **That delivery be attested by a signed receipt** — whoever held the receipt key signing that exact hash and status, so existence is not confused with transmission, and the attestation itself anchored rather than its claimed time taken on faith.
4. **That the commitment be anchored in a public timechain, through a Merkle tree** — the signature-bound leaf in a signed mode, never the bare hash a key obtained later could sign into the past (the unsigned Lite leaf proves existence only) — so time itself is witnessed by the world, not by the suspect, as a window and never an instant.

No content goes public. One 32-byte root per period anchors thousands of messages. The cost is tens of dollars a day at today's fees — and it can spike a hundredfold when the network congests, which is why the fee policy is part of the standard, not an afterthought (IMPLEMENTATION.md §4.1). The primitives are decades old. What is missing is harder than a decision: canonicalization that survives real mail, key custody ordinary people can keep, and adoption. This repository does the first in the open and says plainly where the other two stand.

## To the largest providers, and to every provider

You carry the world's official correspondence. That is not only a business. It is a public trust.

Lead. Build the optional Forensic Mode. Publish it as an open standard. Invite your competitors to adopt the same format, so that a forensic email from Provider X verifies in Provider Y, and vice versa. The provider that makes forgery *without the author's key* infeasible — including forgery by itself — will not lose trust. It will become the place trust can be checked.

## To governments and courts

Require forensic email for official acts. And when the state offers an email as evidence in a criminal case, require the verification bundle: the signature, the hash, the receipt, the Merkle proof, the anchor.

If it verifies, you know exactly what it shows: whoever held the key signed that covered content, and it existed no later than a public bound — inside a stated two-sided window in the issuance form — custody and truth still to be judged. It is one verifiable link inside a documented chain of custody, never the chain itself: who collected, held and transferred the evidence still has to be documented by people. If it does not verify, do not let a server log carry the weight alone.

A legal system that accepts "trust us" as proof has already decided who wins.

## To everyone reading this

An email that can be forged by the powerful is a weapon. An email a server alone cannot forge is a shield — for the innocent, for the whistleblower, for the journalist, for the official who did nothing wrong and needs to prove it.

We publish this proposal in the open, in English and in Portuguese, so that it can be attacked, improved, translated, and implemented by anyone. No permission is needed. No one owns it.

**Do not trust the server. Verify the mathematics — and ask who held the key.**

*Read the full argument: [WHITEPAPER.md](WHITEPAPER.md)*
