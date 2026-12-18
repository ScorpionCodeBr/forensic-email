#!/usr/bin/env python3
"""Round 210: the private key without a temporary file.

The local app holds the key's bytes, but the core's strict reader
took a path, so the private seed existed briefly as a file in a
per-user temporary directory on every signing.  The core now has
``load_key_bytes``, and the point of putting it in the core is
that there is still exactly one strict reading of a key: the path
reader and the memory reader both end in the same function.

These tests do not take that construction on faith.  A corpus of
valid and invalid keys -- every rejection family the reader has,
plus a truncation, deletion, substitution and space-insertion
sweep over a valid document -- goes through both readers, and
the outcomes must be
identical: the same seed and public key, or the same refusal in
the same words, with the fixed ``<key in memory>`` label where
the path stands.  The only differences allowed are the ones the
docstring states, and they are pinned too: the filesystem's own
refusals are path-only, and the path reader never checked
permissions, so no such check is lost by reading bytes.

A seed here is a published test fixture, never a real key; and a
signature made with any key proves possession of that key, never
which person held it.
"""

import hashlib
import json
import os
import tempfile
from pathlib import Path

import cronohash
from cronohash import CliError, load_key, load_key_bytes

_LABEL = "<key in memory>"
_SEED = hashlib.sha256(b"cronohash key-in-memory test fixture").digest()
_OTHER = hashlib.sha256(b"cronohash key-in-memory other fixture").digest()
assert _SEED.hex().upper() != _SEED.hex()   # the case tests need letters


def _document(seed=_SEED, public=None, **fields):
    data = {"format": cronohash.KEY_FORMAT, "seed_hex": seed.hex(),
            "public_key_hex": (cronohash.ed25519_public_key(seed)
                               if public is None else public).hex()}
    data.update(fields)
    return data


def _json(data, **kw):
    return json.dumps(data, **kw).encode()


def _raw(**fields):
    return _json(_document(**fields))


def _corpus():
    """(name, raw, accepted) -- every family, named."""
    valid = _document()
    compact = _json(valid, separators=(",", ":"))
    seed_hex, public_hex = valid["seed_hex"], valid["public_key_hex"]
    cases = []

    def add(name, raw, accepted=False):
        cases.append((name, raw, accepted))

    # Accepted: the same key in every spelling strict JSON allows.
    add("canonical", _json(valid, indent=2) + b"\n", True)
    add("compact", compact, True)
    add("field order reversed",
        _json(dict(reversed(list(valid.items())))), True)
    add("surrounding whitespace", b" \n\t" + compact + b"\r\n ", True)
    add("crlf", _json(valid, indent=2).replace(b"\n", b"\r\n"), True)
    add("spaced tokens",
        _json(valid, separators=(", ", " : ")), True)
    add("escaped format letter",
        compact.replace(b"cronohash", rb"\u0063ronohash"), True)
    add("escaped field name",
        compact.replace(b"seed_hex", rb"seed_\u0068ex"), True)
    add("escaped slash",
        compact.replace(b"cronohash-key/1", rb"cronohash-key\/1"), True)
    add("escaped hex character",
        compact.replace(seed_hex.encode(),
                        ("\\u%04x" % ord(seed_hex[0])
                         + seed_hex[1:]).encode()), True)
    add("zero seed", _json(_document(bytes(32))), True)
    add("all-ones seed", _json(_document(b"\xff" * 32)), True)
    add("another seed", _json(_document(_OTHER)), True)
    add("no final newline", _json(valid, indent=4), True)

    # Not strict JSON at all.
    add("empty", b"")
    add("whitespace only", b" \n\t\r\n")
    add("not json", b"this is not a key")
    add("truncated", compact[:len(compact) // 2])
    add("trailing junk", compact + b"x")
    add("two documents", compact + compact)
    add("trailing nul", compact + b"\x00")
    add("leading junk", b"x" + compact)
    add("trailing comma", compact[:-1] + b",}")
    add("single quotes", compact.replace(b'"', b"'"))
    add("unquoted names", b"{format: 1}")
    add("bom", b"\xef\xbb\xbf" + compact)
    add("utf-16", compact.decode().encode("utf-16"))
    add("invalid utf-8", b'{"format": "\xff\xfe"}')
    add("raw control in string",
        compact.replace(b"cronohash", b"cron\x01ohash"))
    add("raw newline in string",
        compact.replace(b"cronohash", b"cron\nohash"))
    add("nan", b'{"format": NaN}')
    add("infinity", b'{"format": Infinity}')
    add("overflowing float", compact[:-1] + b',"x":1e999}')
    add("integer past 64 bits", compact[:-1] + b',"x":' + b"9" * 40 + b"}")
    add("lone surrogate", rb'{"format": "\ud800"}')
    add("nesting past the parser", b"[" * 5000 + b"]" * 5000)
    # The duplicate that matters: a second seed under the first.
    add("duplicate seed field",
        compact[:-1] + b',"seed_hex":"' + _OTHER.hex().encode() + b'"}')
    add("duplicate through an escape",
        compact[:-1] + rb',"seed_\u0068ex":"'
        + _OTHER.hex().encode() + b'"}')
    add("duplicate format",
        b'{"format":"x",' + compact[1:])

    # JSON, but not a key document.
    for name, raw in (("null", b"null"), ("list", b"[]"),
                      ("string", b'"key"'), ("number", b"42"),
                      ("boolean", b"true"), ("empty object", b"{}")):
        add(name, raw)
    add("format missing",
        _json({k: v for k, v in valid.items() if k != "format"}))
    add("format wrong", _raw(format="something-else/1"))
    add("format next version", _raw(format="cronohash-key/2"))
    add("format wrong case", _raw(format="CronoHash-Key/1"))
    add("format trailing space", _raw(format="cronohash-key/1 "))
    add("format is a bundle's", _raw(format=cronohash.BUNDLE_FORMAT))
    add("format null", _raw(format=None))
    add("format number", _raw(format=1))
    add("format list", _raw(format=[cronohash.KEY_FORMAT]))

    # The exact three fields, no more, no fewer.
    add("extra field", _raw(note="hello"))
    add("extra nested field", _raw(note={"a": [1, 2, {"b": None}]}))
    add("seed missing",
        _json({k: v for k, v in valid.items() if k != "seed_hex"}))
    add("public missing",
        _json({k: v for k, v in valid.items()
               if k != "public_key_hex"}))
    add("renamed seed field",
        _json({"format": cronohash.KEY_FORMAT, "Seed_hex": seed_hex,
               "public_key_hex": public_hex}))
    add("many junk fields",
        _json(dict(valid, **{f"junk{i}": i for i in range(10000)})))
    add("one huge field name", _json(dict(valid, **{"j" * 100000: 1})))

    # Hex, exactly: canonical, lowercase, the exact size, a string.
    for field, good in (("seed_hex", seed_hex),
                        ("public_key_hex", public_hex)):
        short = field.split("_")[0]
        for name, value in (
                ("uppercase", good.upper()),
                ("mixed case", good[:32].upper() + good[32:]),
                ("31 bytes", good[:62]),
                ("33 bytes", good + "00"),
                ("odd length", good[:63]),
                ("65 characters", good + "0"),
                ("empty", ""),
                ("non-hex letter", "g" + good[1:]),
                ("0x prefix", "0x" + good[2:]),
                ("spaces inside", good[:31] + " " + good[31:62] + " "),
                ("trailing spaces", good[:62] + "  "),
                ("fullwidth", "ａ" * 64),
                ("null", None),
                ("number", 42),
                ("boolean", True),
                ("list", [good]),
                ("object", {"hex": good})):
            add(f"{short} {name}", _raw(**{field: value}))

    # Well formed, and not this seed's key.
    add("another seed's public key",
        _json(_document(public=cronohash.ed25519_public_key(_OTHER))))
    add("zero public key", _json(_document(public=bytes(32))))
    add("one flipped public byte",
        _json(_document(public=bytes(
            [cronohash.ed25519_public_key(_SEED)[0] ^ 1])
            + cronohash.ed25519_public_key(_SEED)[1:])))
    add("the seed posing as its public key",
        _json(_document(public=_SEED)))
    add("seed and public swapped",
        _json({"format": cronohash.KEY_FORMAT,
               "seed_hex": public_hex, "public_key_hex": seed_hex}))
    return cases


def _mutations():
    """A valid document truncated, holed and overwritten, byte by
    byte: the shapes no one thought to name."""
    base = _json(_document(), separators=(",", ":"))
    cases = [(f"truncated at {n}", base[:n])
             for n in range(len(base))]
    cases += [(f"byte {n} deleted", base[:n] + base[n + 1:])
              for n in range(len(base))]
    cases += [(f"byte {n} overwritten",
               base[:n] + (b"z" if base[n:n + 1] == b"x" else b"x")
               + base[n + 1:])
              for n in range(len(base))]
    # A space everywhere: refused inside a string or a name,
    # accepted between tokens, so the sweep carries passes too.
    cases += [(f"space at {n}", base[:n] + b" " + base[n:])
              for n in range(len(base) + 1)]
    return cases


def _outcome(fn):
    try:
        return ("ok", fn())
    except CliError as exc:
        return ("refused", str(exc))


def _both_readers(cases):
    """Run (name, raw[, accepted]) cases through both readers and
    require one outcome.  Returns (accepted, refused) counts."""
    accepted = refused = 0
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "key.json"
        for case in cases:
            name, raw = case[0], case[1]
            path.write_bytes(raw)
            from_disk = _outcome(lambda: load_key(path))
            from_memory = _outcome(lambda: load_key_bytes(raw))
            if from_disk[0] == "refused":
                # The same words, with the fixed label where the
                # path stands -- and no real path in the memory
                # reader's refusal, ever.
                from_disk = ("refused",
                             from_disk[1].replace(str(path), _LABEL))
                assert directory not in from_memory[1], name
            assert from_memory == from_disk, (
                f"{name}: memory {from_memory!r} != disk {from_disk!r}")
            if len(case) > 2:
                assert (from_memory[0] == "ok") == case[2], (
                    f"{name}: expected "
                    f"{'accepted' if case[2] else 'refused'}, "
                    f"got {from_memory!r}")
            accepted += from_memory[0] == "ok"
            refused += from_memory[0] == "refused"
    return accepted, refused


def test_the_named_corpus_reads_the_same_from_disk_and_memory():
    cases = _corpus()
    assert len({name for name, _r, _a in cases}) == len(cases)
    accepted, refused = _both_readers(cases)
    # Both halves are real: keys that pass, and far more that do not.
    assert accepted >= 14 and refused >= 80, (accepted, refused)


def test_a_mutation_sweep_reads_the_same_from_disk_and_memory():
    accepted, refused = _both_readers(_mutations())
    assert accepted > 0 and refused > 500, (accepted, refused)


def test_an_accepted_key_is_the_seed_and_its_public_key():
    seed, public = load_key_bytes(_json(_document(), indent=2) + b"\n")
    assert seed == _SEED
    assert public == cronohash.ed25519_public_key(_SEED)
    # Bytes-like spellings of the same bytes are the same key.
    raw = _json(_document())
    assert load_key_bytes(bytearray(raw)) == (seed, public)
    assert load_key_bytes(memoryview(raw)) == (seed, public)


def test_a_key_in_memory_must_be_bytes():
    # A path can only ever yield bytes; a caller handing over text
    # or a parsed object gets the core's one error type, not a
    # traceback from inside the JSON reader.
    for given in (_json(_document()).decode(), None, 42,
                  _document(), [_json(_document())]):
        try:
            load_key_bytes(given)
        except CliError as exc:
            assert "must be given as bytes" in str(exc), exc
        else:
            raise AssertionError(f"accepted {type(given).__name__}")


def test_a_refusal_never_echoes_the_seed_or_a_huge_field():
    # The seed is in the bytes being refused; it must not come back
    # out in a sentence a window or a log might keep.
    for _name, raw, accepted in _corpus():
        if accepted:
            continue
        _state, message = _outcome(lambda: load_key_bytes(raw))
        assert _SEED.hex() not in message
        assert len(message) < 400, len(message)


def test_only_the_filesystems_refusals_are_path_only():
    with tempfile.TemporaryDirectory() as directory:
        for path, words in ((Path(directory) / "absent.json",
                             "not found"),
                            (Path(directory), "is a directory")):
            try:
                load_key(path)
            except CliError as exc:
                assert words in str(exc), exc
            else:
                raise AssertionError(f"accepted {path}")


def test_the_path_reader_never_checked_permissions():
    # Pinned so the docstring stays honest, not as an endorsement:
    # keygen writes 0600, loading accepts any readable file.  If a
    # permission check is ever added, it must change this test and
    # load_key_bytes' docstring in the same breath -- that is the
    # day the memory reader would start losing a check.
    if os.name == "nt":
        return
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "key.json"
        path.write_bytes(_json(_document()))
        path.chmod(0o666)
        assert load_key(path)[0] == _SEED
        link = Path(directory) / "link.json"
        link.symlink_to(path)
        assert load_key(link)[0] == _SEED
