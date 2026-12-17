# Contributing

This is a proposal for public debate. The best contribution is a good attack.

## How to help

1. **Attack the design.** Find a flaw in the threat model, the canonicalization, the Merkle construction, or the legal analysis. Open an issue with a clear statement of the attack and what it would achieve.
2. **Improve the law.** Lawyers: review `LEGAL.md` for your jurisdiction. Is the analysis right? Would a verification bundle be admissible? What should the evidentiary rule be?
3. **Improve the protocol.** Cryptographers and engineers: review `ARCHITECTURE.md`. Is the canonicalization sufficient? Is the receipt design right? Is multi-chain anchoring the right call?
4. **Translate.** The whitepaper and manifesto exist in English and Portuguese. Translations into other languages are welcome — especially Spanish, French, German, and Italian.
5. **Implement.** Build a second implementation of the hash + Merkle + verification logic, in another language, and check it against the test vectors in the proof of concept. Implement from the normative definitions — ARCHITECTURE.md §2.4–§2.5 (FE3), `proof-of-concept/FE4.md` (FE4) and the golden vectors — never from a summary in the README, whitepaper or explainer: the tag, the length framing, the counts and the freshness flag are part of the format, and a sketch that omits them hashes a different message. Leaves are never the raw message hash (signature-bound in signed modes, the domain-separated Lite leaf otherwise).

## Rules

- No personal data in issues, pull requests, or code. Ever.
- Keep the proposal universal: no references to specific ongoing cases, persons, or disputes.
- Disagree in good faith. The proposal is stronger when it survives criticism.
- Write in American English for the main (English) documents; Portuguese documents stay in PT-BR.

## Running the proof of concept

```bash
cd proof-of-concept
python3 merkle_demo.py
python3 run_tests.py   # standard library only; pytest is not required and unittest discovers none of these
```
