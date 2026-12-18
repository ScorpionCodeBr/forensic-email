# Forensic Email — An Auditable, Time-Anchored Standard for Email as Legal Evidence

> **Email is treated as evidence. It is not built to be evidence.**
>
> Today, an email can be fabricated, altered, or backdated with the connivance — or the compromise — of the central servers that carry it. DKIM, SPF, and DMARC prove that *a server* sent something. They do not prove that *a human* wrote it, that it was actually delivered, or that it existed at the claimed time.
>
> This project proposes an open, optional **Forensic / Auditable Email** mode that removes blind trust in the server for the covered content and its time bound — without publishing the content itself (metadata and salt-holder limits are stated below).

**Português:** [README.pt-BR.md](README.pt-BR.md) · **Whitepaper (EN):** [WHITEPAPER.md](WHITEPAPER.md) · **Whitepaper (PT-BR):** [WHITEPAPER.pt-BR.md](WHITEPAPER.pt-BR.md) · **Manifesto (EN):** [MANIFESTO.md](MANIFESTO.md) · **Manifesto (PT-BR):** [MANIFESTO.pt-BR.md](MANIFESTO.pt-BR.md)

---

## Status: v1.6.0 — and what that honestly means

Version 1.0 of this proposal was complete and published: specification, architecture, threat model, legal analysis (Brazil, US, EU), and a working, dependency-free proof of concept — including the display attacks (text that exhibits as one thing on screen and hashes as another) that a forensic exhibit must reject. **v1.1.0 (2026-12-17)** added the three things a person actually touches — FE4, a command to sign your own e-mail, and an opt-in public anchor — and **v1.2.0 (2026-12-17)** joined the FE4 bundle and its anchor receipt to the strict verifier's own headers (386 tests then), and **v1.3.0 (2026-12-17)** is the external-audit correction: `cronohash-bundle/2` (FE4 inside the two-sided §8 window), implemented Lite (`cronohash-lite/1`, freshness mandatory, existence only), one pinned leaf-payload set, the `/1` nested shape closed, and the documents corrected where they contradicted the code or each other ([AUDIT_RESPONSE.md](AUDIT_RESPONSE.md)), with 407 tests then. **v1.4.0 (2026-12-17)** integrates one parallel round whole: the receipt decoupled and `cronohash-bundle/3` Full in the production verifier over a lab chain with a real UTXO set; six real holes found by an internal adversarial code audit and closed, each reproduced before fixing — **not an independent audit**, the same project wrote the code and the attacks, with the code open; the live calendar Bitcoin branch observed and checked offline for an **unsigned test leaf** (height 980581, one calendar of four — not a signed anchor, not §8); and a Portuguese-first local app in [`app/`](app/). 457 tests then. **v1.5.0 (2026-12-17, round 203)** closes that round's honest gap, mail diversity, measured on a synthetic corpus of 2,326 messages in 36 classes, per-class table in `docs/research/2026-12-17-round-203-mail-diversity.md` — a synthetic corpus measures the shapes it was told about, so that is not a percentage of real mail: FE3 accepted 1,623 and FE4 1,533 of those 2,326 before, 1,836 and 1,746 after five corrections of shapes falsely rejected (RFC 2231 `name*=`/`name*0*=` in `Content-Type` — the ordinary accented attachment, 0 of 100 to 100 of 100 — a quoted semicolon as content, charset aliases naming exactly one allowlisted charset, a bare `UTC` zone, one leading byte-order mark), each with its adversarial test and none bought by loosening an ambiguity; 248 FE3 triples and 233 FE4 digests recomputed identical and the golden vectors unchanged, so nothing already signed changes meaning. HTML-only mail stays refused by recorded decision (below). Performance on a shared machine: a ~5 MB text body 25.6 s to 0.918 s in FE3 and a ~900 KB folded subject 10.5 s to 1.219 s, while huge nesting, 20,000 parts and large attachments remain slow, with numbers in the round-203 log. 466 tests then. **v1.6.0 (2026-12-17, round 207)** makes that app installable on Windows: [`download/CronoHash-Setup-1.6.0.exe`](download/CronoHash-Setup-1.6.0.exe), an unsigned Portuguese step-by-step installer with embedded Python (nothing pre-installed required), a desktop icon and the exact same app in its own window — no terminal, no address to type — tested as a user under Wine in Windows 11 mode, not yet retested by the author on real Windows 11; formats, digests and verdicts intact, and the download section below carries the size, the SHA-256 and the SmartScreen explanation. **476 tests** (count verified 2026-12-17, the app's and the installer's included in the same runner; run `proof-of-concept/run_tests.py` for the current count). Minor releases, not major ones, because nothing already signed changed meaning in them: FE3 hashes, FE4 digests and honest bundles and sidecars keep their meaning — a verifier learned to read more, no artifact was rewritten. `cronohash-bundle/2`, `cronohash-bundle/3` (that `/2` plus an anchored server receipt) and `cronohash-lite/1` (below) are new formats beside `cronohash-bundle/1`, not edits to it. One v1.3.0 behavior change, said out loud: a `/1` exhibit carrying unknown nested fields, a nested trust root or non-canonical nested hex (uppercase, embedded spaces) that passed before no longer passes, and the legacy `anchor.confirmations` snapshot is reported stated-but-unchecked; no honest lab bundle carries any of that, and an honest `/1` bundle verifies with the same meaning and its FE3 limits.

What v1.1.0 added, v1.2.0 joined up, v1.3.0 corrected against an external audit, v1.4.0 closed or observed, v1.5.0 counted, and v1.6.0 installed:

- **FE4, which binds what the reader exhibits** ([proof-of-concept/FE4.md](proof-of-concept/FE4.md)). FE3 binds the body, the covered headers and attachment *bytes*, so the same bytes relabeled `invoice.pdf.exe`, re-typed, re-dispositioned or moved to another container verified under FE3. FE4 is a new format beside the freeze, under its own tag: the same body and headers plus the whole MIME tree — every part's name, type, disposition, parameters, Content-ID, order and nesting. Renaming an attachment now fails verification. **FE3 still does not bind names or types** — which format a verdict is in is part of the verdict. Since v1.2.0 the same entry point also reads FE4 strictly (`verify-signed`, below), and `cronohash-bundle/2` now puts FE4 inside the §8 issuance form in code (below); neither retro-fits FE4 into an existing `cronohash-bundle/1`, which remains the FE3 triple with its limits stated.
- **A command to sign your own e-mail** (`proof-of-concept/cronohash.py`): `keygen`, `sign message.eml` (FE4 by default), `verify`, plus `public-key`. It is a command line in English, **not a graphical button**, standard library only, and those commands never touch the network. Since v1.4.0 there is also a window: [`app/`](app/) is a Portuguese-first local app (English one tap away) over this exact core — sign, verify in two columns (*what this proves / what this does NOT prove*), opt-in proof of time — loopback only, no account, no network by default, the private key never stored by the server. On Windows it installs from [`download/CronoHash-Setup-1.6.0.exe`](download/CronoHash-Setup-1.6.0.exe) (unsigned, Portuguese wizard, embedded Python, desktop icon, own window; tested as a user under Wine in Windows 11 mode, not yet retested by the author on real Windows 11); from source it still runs as `python3 app/cronohash_app.py`. Every verdict states what it does not prove: possession of the key, not which person held it; and, without a checked anchor, nothing about when.
- **An opt-in public anchor** (`cronohash.py anchor` / `anchor-upgrade`, [proof-of-concept/OTS_ANCHOR.md](proof-of-concept/OTS_ANCHOR.md)). Only because you ran it, after it says exactly what will leave and to where and asks: 32 bytes, the signature-bound leaf `SHA-256(digest || signature)` — deliberately not the raw digest, which a key obtained later could sign later — to public OpenTimestamps calendars, at least two independent operator groups required, receipt kept in a sidecar file so old bundles verify exactly as before. It was **tested live on 2026-12-17, with a test hash, as far as `pending` on all four public calendars**. Calendars batch and mine on their own schedule, usually hours, and on 2026-12-17 that batch was mined: the Bitcoin branch **was observed live for that unsigned test leaf** — one calendar of four (only its pending proof had been kept), Bitcoin attestation at height **980581**, spliced and replayed offline and checked `checked` against the verifier's own headers and a non-circular checkpoint (979574, frozen a week before the test digest existed). That proves the wire format, parser, upgrade splice and header code on a real calendar block, and that those 32 test bytes existed no later than that block, given the checkpoint. It is **not a signed anchor** (a hash of a test string, not a message, not the signature-bound leaf), **not §8**, one-sided, and a live signed sidecar end to end remains unobserved. A pending attestation is a calendar's promise, **not proof of time**, and a path ending in a block height is not proof in this tool either — checking that block needs the verifier's own headers, proof of work and checkpoint — the separate step `verify-signed` now does, below; `cronohash.py` itself still fetches and checks no header. Even checked, the CLI anchor is one-sided: existence **no later than** the block, a window with block-stamp slop, never an instant. It carries no freshness commitment, so it is not the §8 issuance window.

- **The strict verifier now consumes that bundle and that receipt** (`production_verifier.py verify-signed`, `proof-of-concept/signed_bundle_verifier.py`, v1.2.0). FE4 end to end — digest recomputed from the message presented, signature, the unsigned summary recomputed, a pinned public key enforced when supplied, FE3 refused here rather than verified under the weaker binding — and the sidecar replayed offline, a Bitcoin attestation included, against headers, proof of work, the difficulty schedule and a checkpoint the verifier pinned itself, reusing the FE3 path's own checking code. The header file is the verifier's (its node's 80-byte headers; this code never fetches them, and never accepts them from the presenter): it must cover the checkpoint span, ten blocks before the attestation and six confirmations past it, plus a difficulty period's first block for any boundary inside — updating is appending newer headers. Outside that coverage an attestation is **present but unchecked**, in those words; inside it, a commitment that is not that block's Merkle root is false evidence and rejects. Checked, the bound is still one-sided: the signature-bound leaf existed **no later than that block**, the height hard and any time reading carrying block-stamp slop — no freshness, not the §8 window, never an instant, never a person. `--require-checked-anchor` refuses anything shorter. This path is covered offline with mined regtest-format headers and mocked calendars; its attestation core has now also checked one real live calendar block (the unsigned test leaf above, height 980581 — which found a real defect: confirmations counted mere header presence past the checked span, so twenty all-zero headers turned six checked confirmations into twenty-six; fixed and pinned). The full `verify-signed` has still never run on a live signed sidecar, because no signed leaf has been anchored live.

"100%" here meant the package in code, specification, and labeled emulation is complete. It does **not** mean the world has adopted it, and no release changes that. Honest limits, current:

- **No adoption, no deployment, no anchor service.** No provider runs this, no court has accepted a bundle, and the live §8 issuance anchor (Signet/mainnet, real confirmations) has still not been run. An OpenTimestamps test leaf checked in a real block is a client measurement, not a public anchor in production.
- **No independent review** — no outside cryptographer has audited this design, FE4 or the anchor client included. The tests are written by the same project that wrote the code, and so was v1.4.0's adversarial code audit: it executed real attacks with the code open and closed six real holes (a presenter-written attestation height of 10^12 hanging the strict verifier; SHA-1 and RIPEMD-160 steps replaying to a checked anchor, now refused; a rewritten receipt authorising its own attacker host, and redirects leaving the named host; invented calendar labels counting as independent operator groups; a hostile JSON field name speaking in the verdict's voice; four hostile JSON spellings crashing or splitting strict parsing), each reproduced before fixing — and it is **not an independent audit**, in its own words.
- **Mail diversity measured only synthetically** — measured on a synthetic corpus of 2,326 messages in 36 classes, per-class table in `docs/research/2026-12-17-round-203-mail-diversity.md` — a synthetic corpus measures the shapes it was told about, so that is not a percentage of real mail, and a producer quirk nobody listed is not measured; there is no licensed, representative sample of real mail here, and real clients and providers will still find things it cannot. After round 203's five corrections the recorded costs are refusals with reasons: HTML-only mail (0 of 100 in that corpus; the body slot is decoded text, rendering differs by reader, remote content is not in the bytes and CSS can hide what was signed, so raw HTML needs a new versioned format whose verdict says raw bytes were bound and no rendering was — HTML beside a plain body already binds, and a swapped exhibit fails by test), `format=flowed`, lines over 998 octets, encoded-word or raw non-ASCII filenames, a plain `filename=` beside `filename*=`, encoded-words over 75 characters, Windows-1252 bytes under an ISO label, delivery reports and security multiparts, `name` and `filename` disagreeing, and paths and colons in a name. Per-class table, reasons and performance limits (huge nesting still slow): `docs/research/2026-12-17-round-203-mail-diversity.md`; format detail: FE4.md.
- **No non-technical use yet** — nobody's grandmother has verified a forensic email. There is a CLI a technical person can use on a real `.eml`, in English, and since v1.4.0 a Portuguese-first local app driven as a user in a real browser, and since v1.6.0 a Windows installer for it (tested as a user under Wine in Windows 11 mode, not yet retested by the author on real Windows 11, and no non-technical person has used either yet); there is still no button in a mail client, and the production verifier is an expert tool that needs a pinned author key, checkpoint and header file supplied out of band.
- **FE4 and the two-sided §8 window now meet in code, in a laboratory — never yet live.** `cronohash-bundle/2` carries FE4 (attachment names, types and the MIME tree bound) through the §8 issuance form — freshness commitment, Merkle batch, anchor transaction — and the production verifier checks the two-sided window `[F, A]` over it. That path is exercised in a regtest laboratory; **no §8 anchor, in any bundle format, has ever been run live**, and the only live anchor this project has observed is the unsigned OpenTimestamps test leaf above. `cronohash-bundle/1` remains FE3, whose attachment names and types are unbound, and a bundle/1 verdict must be read with that limit; the CLI's OpenTimestamps verdict remains one-sided in time, with no freshness commitment. Which format and which time form you are holding is part of the verdict. Since v1.4.0 the receipt and Full do exist in the production verifier, in a regtest laboratory and nowhere live: `cronohash-bundle/3` is `/2` plus exactly three mandatory fields (a server — Level 1 — receipt under the unchanged `FE-RECEIPT-3`, its Merkle proof and its anchor), `/1`, `/2` and Lite still reject a presented receipt as an unknown field, the receipt composition was decoupled from the FE3 form without changing a signed byte, and the lab chain carries a real UTXO set, so the receipt anchor spends the issuance anchor's change instead of re-spending its coin (scripts and signatures still unmodeled). The server key and the recipient are pinned out of band, the expectation enforced in both directions — a `/3` without the pins is a configuration error with no verdict, and any receipt pin beside `/1` or `/2` rejects it — the claimed time mandatory and capped (7 days generic, 24 hours server, the smaller governing, never bundle- or CLI-widened), and non-delivery verifies as its own attestation, with no reason code in `FE-RECEIPT-3`: named, not filled with unsigned prose. The ceiling is a passing test: the lab delivers no mail, a pinned server key signs "delivered" anyway and every check passes, so a Full verdict credits the signed attestation of whoever held that key, delay and backdating room stated — never delivery observed, never reading, never identity, never operator independence. No client (Level 2) receipt in production yet; a genuine anchored one refuses.
- **What no format here binds:** uncovered headers (`Reply-To`, `Sender`, transport headers), unknown part headers, multipart preamble and epilogue, remote content an HTML part points at, how a reader sanitizes a name on save, and deception inside an exact name (homoglyphs, `invoice.pdf.exe` signed *as* `invoice.pdf.exe`). FE4 stops a name being changed; it does not certify a name is honest. And nothing here proves which person held a key, that a message was sent or received, or that `From` tells the truth.

**This is a message in a bottle.** If you build mail clients, work on digital evidence, or do cryptography: take it, attack it, improve it, build the next stage — a client, an anchor service, a public verifier. Open an issue; the design is stronger for criticism. No permission needed (MIT).

---
---

## Download for Windows

**[`download/CronoHash-Setup-1.6.0.exe`](download/CronoHash-Setup-1.6.0.exe)** — 9,677,223 bytes (9.7 MB), Windows 64-bit, Portuguese step-by-step wizard, per-user (no administrator), embedded Python so nothing else needs installing, a **CronoHash** icon on the desktop and in the Start Menu, and the app in its own window: no terminal, no address to type, works offline. Uninstalling removes the program and its data folder and never touches your keys, proof bundles or e-mail. It was tested as a user under Wine in Windows 11 mode, not yet retested by the author on real Windows 11 — that retest is the final proof, and until it happens this is an installer that has been driven end to end in emulation, not on the author's own machine.

SHA-256 (also in [`download/CronoHash-Setup-1.6.0.exe.sha256`](download/CronoHash-Setup-1.6.0.exe.sha256)):

    777627358fc05b272651a58fac5cef9f5ee04ad2f6d437205cf44dcab904bbd7

The installer is **unsigned** — there is no code-signing certificate — so Windows SmartScreen may show a blue screen saying it prevented an unrecognized app from starting. That means "I have never seen this program", not "this program is a virus"; it is also not a safety certificate. Only continue (**More info** → **Run anyway**) with a copy downloaded from this project whose SHA-256 you checked against the one above. In PowerShell: `Get-FileHash .\CronoHash-Setup-1.6.0.exe`. No auto-update: a new version is a new download, and installing over an old copy keeps everything that matters, because none of it lives in the install folder. The window is drawn by a Chromium-family browser in app mode, with a profile of its own; if none exists on the machine, CronoHash opens in the default browser and logs that fallback. What it proves does not change with packaging: whoever held the key signed exactly that content — key possession is not identity, time is a window and never an instant, a receipt is a signed attestation and never delivery observed.

## The problem in one paragraph

In court, in Congress, in a company investigation, and in journalism, an email is routinely treated as a document: who wrote it, when, to whom, and what it said. But the architecture of email was designed for delivery, not for proof.

If sender and recipient use the same provider — Server X to Server X — a single operator controls both ends, both mailboxes, the logs, and (historically) the signing keys. An insider, an attacker who compromised the infrastructure, or a provider coerced by a state can:

1. **Fabricate** a message that was never written;
2. **Alter** a real message and re-sign it;
3. **Backdate** a message by re-signing it with an old key or by rewriting logs;
4. **Deny** a real message by deleting it from both mailboxes and the logs.

DKIM does not prevent any of this. DKIM is a *server* signature, not an *author* signature. It expires in practice when keys rotate and old DNS records disappear. And a timestamp from the same server that is accused of forgery is not independent evidence — it is the suspect testifying for itself.

This is not a hypothetical edge case. It goes to the heart of criminal law in every country: forgery of documents, procedural fraud, obstruction of justice, spoliation of evidence, and the chain of custody. When the original proof is vulnerable, everything built on it falls — the "fruit of the poisonous tree."

## The proposal in one paragraph

Add an **optional, open, interoperable Forensic Mode** to email — first for a major provider's enterprise / government offering, then as an IETF open standard for every provider — built on four pillars that together remove blind trust in any single server:

| # | Pillar | What it proves | What it removes |
|---|--------|----------------|-----------------|
| 1 | **Local author signature** | Whoever held the author's key signed this exact content. If custody works as designed — key on the author's device, never held by the server — the server alone cannot produce it; the protocol itself cannot see where the key actually was — key possession, not personal authorship: a shared, leaked or stolen key produces an identical signature, so authorship by a specific person remains a rebuttable inference | Forgery by a server admin or a compromised cloud |
| 2 | **Salted cryptographic hash** | This body, attachments, and critical headers existed, in their canonical covered form — the same content after the format's normalization, not necessarily the same raw file | Silent alteration; precomputation / guessing of short messages by an observer who lacks the salt (a salt-holder can still dictionary-attack — round 14) |
| 3 | **Signed delivery receipt** | Whoever held the receipt key attested, over *this* hash, to a stated status and role; the time inside the receipt is that signer's claim until the receipt itself is anchored, and even then the anchor bounds when the attestation existed, not when delivery happened | "Drawer proof" — a timestamp that proves existence but not transmission or receipt |
| 4 | **Public timechain anchoring via Merkle trees** | This hash was committed in a public, append-only-in-practice chain (reorganizations and rewrite cost are real, §5.7 of ARCHITECTURE.md), giving a no-later-than bound — a window, not an instant | Backdating, retroactive fabrication, and key-rotation amnesia |

No message content ever goes to the public chain. Only a 32-byte hash — and, periodically, only the 32-byte root of a Merkle tree aggregating thousands of messages — is anchored. Content itself never goes on-chain, but privacy is not 100%: a holder of the salt and the covered headers (both travel with the message) can dictionary-attack a short body, and batch volume can leak metadata — see Pillar 2 below and research round 14. One root can commit to arbitrarily many hashes, so the on-chain cost per message falls as the batch grows — but batching, proof distribution, storage and support are not free, and chain fees spike (IMPLEMENTATION.md §4.1).

## The two proofs, stated precisely

Everything in this project rests on two proofs, and both ideas are technically sound — with one precision each:

- **The hash proves the content itself was not altered.** Recompute `H` from the message and compare it with the signed `H`: any change to a *covered* field that survives canonicalization — a different word in the body, different attachment bytes, a different covered header value — makes the hash fail, short of a SHA-256 collision. What canonicalization deliberately normalizes away (line endings, for instance) does not, and neither do bytes outside the covered set, which it does not protect — transport headers, an added `Received:` line included, and rendering in every format, and attachment filenames and declared types in FE3 (FE4 binds those; see Status above). The limit: a hash detects alteration *after* hashing; it cannot detect content that was already altered *before* hashing, and it says nothing about who wrote it or when — that is what the signature and the anchor add.
- **The timechain bounds the date and time — it does not prove the real instant** — and it must live on an external public blockchain.** The hash and the time are stored outside every party that could forge the email: a provider-run chain or log does not count. The anchor proves the hash existed **no later than** the anchor time `A`. In the basic form a claimed send time `S ≤ A` is merely *not contradicted* — any earlier date passes, so a new fabrication claiming 2010 and anchored today is "consistent"; and `S > A` against a raw, miner-chosen block stamp can even false-reject an honest claim stamped low (HASH_TIME_BINDING.md §8.5). Only the issuance form (freshness commitment plus a maximum anchor gap) gives a two-sided window `[F, A]` that a backdated claim outside it fails. In the reference configuration the issuance window `[F, A]` is about one to two hours wide (HASH_TIME_BINDING.md §8.3) — not the exact second, and not nothing; the basic anchor's own delay and block-stamp slop, with a 10-minute period and six confirmations, are on the order of one to three hours, which is a statement about the bound's slop, not a two-sided window. Under fee-market congestion both widen further if the anchorer defers rather than pays, and the verifier must report the actual window. See WHITEPAPER.md §3.5 and ARCHITECTURE.md §5.7.

Together: *whoever held this key signed this exact content, and this exact content existed no later than this public time*. That is key possession, not proof of personal authorship — a third party with the key or its password produces an identical signature. Break any link in the chain — signature → hash → Merkle proof → anchor — and verification fails.

See [WHITEPAPER.md](WHITEPAPER.md) for the full argument, [ARCHITECTURE.md](ARCHITECTURE.md) for the protocol design, [THREAT_MODEL.md](THREAT_MODEL.md) for the adversary model, and [LEGAL.md](LEGAL.md) for the criminal-law implications in Brazil, the United States, and the EU.

## Why this matters beyond technology

- **Criminal law:** A forged email can convict the innocent or acquit the guilty. An email whose key possession, covered content and time window are independently checkable gives the court something better than the server's word — without ever proving, by itself, which person held the key. The standard of proof should not depend on trusting the accused's own infrastructure.
- **Public administration:** Orders, authorizations, and approvals sent by email by public officials must be auditable years later, after governments change and keys rotate.
- **Corporate accountability:** Internal approvals, whistleblower reports, and compliance records must survive a hostile administrator.
- **Journalism and history:** Leaked or archived emails are only as credible as their chain of custody. A time-anchored hash is one verifiable cryptographic link inside that documented chain — never the chain itself, which still has to record who collected, held, stored and transferred the evidence — and for that link it turns "trust us" into "verify it yourself."
- **Every citizen:** If the state can fabricate the email that incriminates you, no procedural safeguard downstream can save you.

## What this project is — and is not

**It is:**
- A public proposal for an open standard, addressed first to the largest institutional mail providers and then to the IETF and every provider;
- A whitepaper and a manifesto, in English and Portuguese, for public debate;
- A concrete architecture and a working proof of concept (Merkle-tree anchoring demo);
- An invitation: improve it, attack it, implement it.

**It is not:**
- A product, a company, or a claim that any provider has committed a forgery;
- A replacement for email, PGP, or S/MIME — it builds on them;
- A demand that all email become forensic. The mode is **optional** and **opt-in per message, per user, or per organization**. Ordinary email stays ordinary.
- A blockchain product pitch. The timechain is used only as a public clock, append-only in practice — one 32-byte anchor per batch. Any public timechain (Bitcoin via OpenTimestamps is the reference design) or a multi-chain anchor works.

## The four pillars, in brief

### 1. Local author signature — key possession, not session, and not personal authorship

The message is signed on the sender's device with a private key that is *supposed* to be under the author's exclusive control — exclusive custody is a deployment premise and a goal, never a protocol guarantee, and the verifier cannot observe it: S/MIME, PGP, or official government certificates (e.g., ICP-Brasil, eIDAS qualified certificates). Under that premise the server never holds the key and cannot sign on the author's behalf; a server that wants to forge would need the key, the device, or a signing client it controls — which is why a web client whose code the provider serves fresh each session is a weaker custody story than an independently installed client or hardware key. If the key was shared, leaked or stolen, the resulting signature is identical and indistinguishable.

FIDO2 / passkeys are **not** a signing mechanism here: WebAuthn signs only `authenticatorData || SHA-256(clientDataJSON)` and has no standard operation that signs document bytes. A passkey may authenticate the user to the mail client and authorize the release of the S/MIME key, but the document signature comes from the S/MIME / PGP key (see `docs/research/2026-12-09-round-03-signing-mechanism.md`).

*Improvement over the original draft:* the signature must cover the salted hash (Pillar 2), not just the body, and must be a long-term validation (LTV) signature with embedded revocation status, so it remains verifiable decades later even after the certificate expires (see ARCHITECTURE.md §3). Order matters: the message is canonicalized and hashed **as authored, before any `multipart/signed` encapsulation** — encapsulating first would change the very MIME tree FE4 binds — and the recommended form is a **detached signature over the FE4 digest** (in its domain-separated payload), carried beside the message rather than re-wrapping it. What exists in code is narrower: the proof of concept signs with **Ed25519 only and does not implement S/MIME** (or OpenPGP); S/MIME above is a proposed deployment mechanism, unimplemented and unmeasured here.

### 2. Salted hash — integrity and privacy

There is deliberately no one-line formula here, because the one this file used to print was wrong — wrong field order, no domain tag, no length framing, no freshness flag — and a copyable wrong formula in a showcase is worse than none. In prose: the digest is SHA-256 over a format tag (`FE3` or `FE4`, so neither format can be passed off as the other), then length-prefixed fields in a fixed order — the canonical body, the covered headers, and then either FE3's counted attachment hashes or FE4's encoded MIME tree — then an explicit freshness flag (with the freshness block hash in the §8 issuance form, without it otherwise), then the length-prefixed salt. Every length and count is explicit, so no bytes can be shifted between fields. The normative formulas are ARCHITECTURE.md §2.4 (FE3, frozen in §2.5) and [proof-of-concept/FE4.md](proof-of-concept/FE4.md) (FE4), implemented as `message_hash` in `proof-of-concept/merkle_demo.py` and `message_hash_fe4` in `proof-of-concept/mail_fe4.py`; WHITEPAPER.md §3.2 prints both in full. Implement from those, never from a summary.

A fresh random 256-bit salt per message prevents *precomputation* and dictionary attacks by an observer who does **not** hold the salt — e.g. a reader of the public anchor or log alone — and makes identical messages unlinkable by hash. It does **not** prevent a dictionary attack by a salt-holder: the salt is not secret (it travels in a header and in every verification bundle), so anyone holding the salt and the covered headers can test candidate bodies ("Approved.", "Yes.") at one SHA-256 each; the salt adds no work because it is known (measured in the PoC, round 14). Short, predictable bodies must therefore be treated as recoverable by salt-holders, and the bundle as confidential. The hash is the message's fingerprint: any change to a covered field produces a different hash (short of a SHA-256 collision), and the anchor carries no content — though the bundle, the salt and the message itself still travel and must be handled as confidential.

### 3. Signed delivery receipt — transmission, not just existence

A timestamp alone bounds when a hash existed. It does not prove it was *sent to* or *received by* anyone. The protocol therefore requires a signed receipt: the recipient's server (and, in the strongest mode, the recipient's client) signs the hash it received and returns a verifiable receipt. This narrows the gap: an attestation by whoever held the receipt key, over that exact hash, status and role. It is not automatically a *different* party — in the same-provider case the server receipt is signed by the same operator — and it does not prove a human read anything. The receipt is itself hashed and anchored (Pillar 4), which bounds when the attestation existed; the time claimed inside it remains the signer's claim.

*Improvement:* receipts use the existing MDN / DSN concepts (RFC 8098, RFC 3464) but with a cryptographic signature over the hash, and with a "receipt of non-delivery" that is equally signed — so suppression *by a cooperating server* leaves a signed trace. A server that simply drops the message and signs nothing cannot be forced by cryptography to confess: what the sender then holds is an absence — a gap where a receipt was due — which is evidence of a gap, not proof of what happened to the message.

### 4. Public timechain anchoring — public time, append-only in practice

Periodically (e.g., every 10 minutes), the leaves of that period are grouped into a Merkle tree — and a leaf is never the raw message hash `H`. In a signed mode the leaf payload (ARCHITECTURE.md §5.1; the tree then hashes it under the `0x00` leaf domain) is the signature-bound `SHA-256(H || sig)`, so the anchor dates the signature too and a key obtained later cannot sign an old anchored hash into the past; raw-`H` leaves are prohibited in signed modes. The unsigned Lite mode keeps its own domain-separated leaf, `SHA-256("FE-LITE-1" || 0x00 || H)`, which proves **existence only — never authorship, never delivery** — and cannot later be upgraded into a signed claim, because a signature made afterwards was never in the anchored leaf. Receipts enter the batch as their own signed artifacts. Only the tree's root — 32 bytes — is anchored in a public timechain (Bitcoin, via OpenTimestamps, is the reference; see ARCHITECTURE.md §5 for multi-chain anchoring). Anyone, years later, can verify:

- the message hashes to the leaf,
- the leaf is in the tree (Merkle proof, logarithmic size),
- the root is in a block with a known timestamp,
- therefore the committed hash existed **no later than** that block's inclusion (the block's own stamp is miner-chosen within consensus rules, so the bound is a window with stated slop, not an instant).

Inserting a hash into a *past* batch would require rewriting the public chain from that block forward — costly and visible at depth, though shallow reorganizations happen, which is why confirmations matter. What anchoring alone does *not* stop is claiming an old date for a hash anchored today, or pre-anchoring a planned fabrication; the issuance window (HASH_TIME_BINDING.md §8) is what attacks the first, and nothing cryptographic stops a patient planner from the second. Rotating a DKIM key no longer erases history, because history is anchored outside the provider.

## Proof of concept

[`proof-of-concept/`](proof-of-concept/) contains dependency-free Python — the `cronohash.py` command above, and a demo of the batch mechanism that:

- builds a salted hash for a message,
- signs it (Ed25519, standing in for a hardware key),
- builds a Merkle tree over a batch of messages and receipts,
- produces a Merkle inclusion proof,
- verifies the whole chain offline.

```bash
cd proof-of-concept
python3 cronohash.py keygen                  # your own key, offline
python3 cronohash.py sign message.eml        # FE4: names and types bound
python3 cronohash.py verify message.eml message.eml.cronohash.json
python3 cronohash.py anchor message.eml.cronohash.json   # opt-in, network, asks first
python3 cronohash.py anchor-upgrade message.eml.cronohash.json  # hours later
python3 merkle_demo.py
python3 run_tests.py   # full suite (476 tests at v1.6.0, app and installer included), standard library only — no pytest needed
python3 acceptance_lab.py run-full    # /3 Full in the regtest lab: heights, the two outpoints
python3 acceptance_lab.py emit-full   # writes bundle + headers, prints the exact verify command
python3 ../app/cronohash_app.py       # the Portuguese-first window from source (Windows: download/)
```

It demonstrates and tests the *mechanism*; tests are evidence, not a proof of correctness, and they say nothing about the *deployment*. Deployment needs the provider, the client, and the standard — that is what this proposal asks for.

## Suggested implementation path

See [IMPLEMENTATION.md](IMPLEMENTATION.md) for the full path. In short:

1. **Phase 0 — Standard (months 0–6):** Publish as an Internet-Draft; form a working group with the largest providers and independent cryptographers; freeze the canonicalization, hash, and Merkle formats.
2. **Phase 1 — Client signing (months 3–9):** a major provider's mail client adds opt-in local signing with hardware keys and S/MIME LTV; the client displays a "forensic" badge and stores the salt + signature as standard headers.
3. **Phase 2 — Receipts (months 6–12):** Signed delivery receipts between providers that support the standard; receipts stored alongside the message.
4. **Phase 3 — Anchoring (months 9–15):** Provider (or an independent anchor service) batches hashes into Merkle trees and anchors roots on a public timechain; a public verifier lets anyone check a message without an account.
5. **Phase 4 — Ecosystem (months 12+):** Other providers adopt the same format; courts, archives, and e-discovery tools accept the verification bundle as a standard exhibit; post-quantum signatures (ML-DSA) are added alongside classical ones.

## Files in this repository

| File | Contents |
|------|----------|
| `WHITEPAPER.md` / `WHITEPAPER.pt-BR.md` | Full technical and legal argument (EN / PT-BR) |
| `LEGACY_EMAIL.md` / `LEGACY_EMAIL.pt-BR.md` | The 2010 problem: why legacy email cannot be retroactively proven genuine, evidentiary tiers, archive freeze (EN / PT-BR) |
| `MANIFESTO.md` / `MANIFESTO.pt-BR.md` | Short public manifesto for debate (EN / PT-BR) |
| `ARCHITECTURE.md` | Protocol design: canonicalization, signatures, Merkle trees, anchoring, verification |
| `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md` | The Hash-Time Binding layer: salted hash + public timechain anchor as a reusable spec, with prior art (EN / PT-BR) |
| `THREAT_MODEL.md` | Adversaries, capabilities, and what each pillar does — and does not — defend against |
| `LEGAL.md` | Criminal-law and procedural implications (Brazil, US, EU) and evidentiary standards |
| `IMPLEMENTATION.md` | Implementation suggestions, rollout phases, costs, open questions |
| `proof-of-concept/` | Working Python: `cronohash.py` (sign, verify and optionally anchor your own `.eml`), FE3/FE4 canonicalization (`FE4.md`), the opt-in OpenTimestamps client (`OTS_ANCHOR.md`), Merkle anchoring, labs and the strict production verifier |
| `app/` | The Portuguese-first local app over the same core (sign, verify, opt-in proof of time) |
| `packaging/windows/` | The Windows installer: Portuguese wizard, embedded Python, windowless launcher, and the builder that pins the interpreter by SHA-256 |
| `download/` | `CronoHash-Setup-1.6.0.exe` and its `.sha256` — unsigned; see the download section above |
| `CONTRIBUTING.md` | How to contribute, attack, or improve the proposal |

## Open questions — we need your help

- Should anchoring be done by each provider, by an independent non-profit anchor service, or by both (dual anchoring)?
- One timechain or several? Bitcoin only, or Bitcoin + a second chain for redundancy?
- How should key loss, key compromise, and author death be handled for long-term verification?
- Should the receipt be mandatory for forensic mode, or is anchoring alone enough for some use cases?
- What is the right granularity: per-message anchoring for high-value mail, batched anchoring for everything else?

Open an issue. Attack the design. The proposal is stronger for it.

## License

MIT. This is a public proposal: copy it, translate it, send it to your provider, your parliament, your court. No permission needed.

---

*This repository is a proposal for public debate. It does not allege that any provider has forged any email. It argues that the architecture should make forgery *without the author's key* infeasible under standard cryptographic assumptions — a server alone could then neither forge a signature nor retroactively insert one into a past anchor — while a shared, leaked or stolen key still signs identically, so key custody and corroboration remain part of every real case — so that nobody ever needs to trust a denial or an accusation on faith alone.*
