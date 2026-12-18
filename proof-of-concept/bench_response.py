#!/usr/bin/env python3
"""Response-speed ruler for the paths a person actually waits on.

Speed is quality (author rule, 2026-12-18): every round measures
the real response time of the main paths -- open, sign, verify,
load -- with measured numbers, and a regression or a pathological
cost is a defect, not a detail.  ``test_hostile_cost.py`` owns the
hostile-input half (crafted bytes that used to cost seconds); this
file owns the honest half: how long ordinary work takes, end to
end, so a round can say "verify got slower" with a number instead
of a feeling.

Deliberately NOT a test.  ``run_tests.py`` discovers ``test_*.py``
only, and nothing here is named that way, because a wall-clock
threshold in the mandatory suite would fail on a busy machine and
teach everyone to ignore red.  This is a ruler a person (or a
round) runs and reads:

    python3 bench_response.py            # table, medians
    python3 bench_response.py --json     # same numbers, machine-readable
    python3 bench_response.py --runs 15  # more repetitions

What each row is, and what it is not:

* App startup is a fresh interpreter per repetition: import the
  app, bind the loopback server, fetch the first page over a real
  socket, shut down.  No window is opened and nothing is rendered,
  so it measures this code's share of "the program opened", never
  the window system's.  Bytecode caches are warm (one untimed
  warm-up runs first); a first-ever run after installation also
  compiles caches and is not claimed here.
* App rows after that go through the real HTTP routes with the
  real per-run token, files base64-in-JSON exactly as the page
  sends them -- so a large message pays its real encoding cost.
* CLI rows are fresh subprocesses: interpreter start, imports,
  file reads, the work, the printed verdict.  That is what a
  person at a terminal waits for; the in-process rows beside them
  show how much of it is the work itself.
* "Full verify" is the production verifier over an e-mail, its
  chain anchor proof and its delivery-receipt attestation,
  offline, on the local regtest lab chain (``acceptance_lab``):
  issuance is untimed setup, the verdict -- header parsing,
  proof-of-work, difficulty schedule, checkpoint, receipt and
  its anchor -- is the timed part.  A receipt credits an
  attestation by whoever held the server key; nothing here, or
  anywhere in this project, proves which person held any key,
  that mail was sent, or that it arrived.
* The opt-in network anchor is not measured: calendar latency is
  somebody else's machine, and timing it would dress the network
  up as this code.  Its offline proof parsing is bounded and
  pinned in the test suite.

Messages are synthetic and deterministic (example domains, an
attachment built from a hash chain so its bytes are not a
repeating pattern): a realistic message of a few kilobytes of
text plus a small attachment, and an honest large one of about
5 MiB on the wire -- inside the app's 25 MiB per-file cap.  The
command line itself declares no size cap, so no CLI number here
should be read as "fast at any size": unbounded is unbounded,
and the 1 MiB / 5 MiB pair exists so the scaling is visible
instead of assumed.

Every timed repetition also checks its verdict (exit code, OK
line, ``verdict: ok``, Full ``ok``): a benchmark that got fast by
failing early would be a lie with good numbers.  Speed is never
bought by cutting a check; an optimization needs the same
verdicts, and this harness refuses to report a time for a run
that did not produce one.

Wall clock on a shared machine is a ceiling, not a property of
the code: the load average before and after is printed with the
table, medians are reported beside min and max, and numbers from
a loaded run should be compared only with the load stated.  A CPU
column rides beside it (this process, its server threads and its
subprocesses) because that is the number that stays comparable
when other work is sharing the machine -- round 210's first run
shared four cores with a load average above 12 and wall clock
read an order of magnitude over the work.  CPU excludes waiting,
so neither column alone is "the" response time: wall on a quiet
machine is, and the table says whether the machine was quiet.
"""

import argparse
import base64
import hashlib
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
APP = HERE.parent / "app"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(APP))

# ---------------------------------------------------------------------------
# Synthetic messages: deterministic, nobody's mail.
# ---------------------------------------------------------------------------


def _attachment_bytes(nbytes: int) -> bytes:
    """Hash-chain bytes: deterministic, not a repeating pattern."""
    out = bytearray()
    block = b"cronohash bench attachment"
    while len(out) < nbytes:
        block = hashlib.sha256(block).digest()
        out += block
    return bytes(out[:nbytes])


def make_message(attachment_nbytes: int, text_lines: int = 40) -> bytes:
    text = "\r\n".join(
        f"Line {i}: the covered content of this synthetic message, "
        f"long enough to be ordinary mail and no more."
        for i in range(text_lines))
    encoded = base64.encodebytes(
        _attachment_bytes(attachment_nbytes)).replace(b"\n", b"\r\n")
    head = (
        "From: author@example.org\r\n"
        "To: reader@example.org\r\n"
        "Subject: Synthetic benchmark message\r\n"
        "Date: Thu, 18 Dec 2026 12:00:00 +0000\r\n"
        "Message-ID: <bench-1@example.org>\r\n"
        "MIME-Version: 1.0\r\n"
        'Content-Type: multipart/mixed; boundary="BENCHBOUNDARY"\r\n'
        "\r\n"
        "--BENCHBOUNDARY\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "\r\n"
        f"{text}\r\n"
        "--BENCHBOUNDARY\r\n"
        "Content-Type: application/octet-stream\r\n"
        'Content-Disposition: attachment; filename="data.bin"\r\n'
        "Content-Transfer-Encoding: base64\r\n"
        "\r\n").encode("ascii")
    return head + encoded + b"--BENCHBOUNDARY--\r\n"


# ---------------------------------------------------------------------------
# Timing: one warm-up, N checked repetitions, median/min/max.
# ---------------------------------------------------------------------------


def _cpu_seconds() -> float:
    """This process (threads included) plus finished subprocesses."""
    try:
        import resource                    # not on every platform
    except ImportError:                    # subprocess CPU uncounted
        return time.process_time()
    children = resource.getrusage(resource.RUSAGE_CHILDREN)
    return time.process_time() + children.ru_utime + children.ru_stime


def measure(name: str, fn, runs: int, note: str = "") -> dict:
    fn()                                   # warm-up, untimed, checked
    times, cpus = [], []
    for _ in range(runs):
        start, cpu = time.perf_counter(), _cpu_seconds()
        fn()
        times.append(time.perf_counter() - start)
        cpus.append(_cpu_seconds() - cpu)
    return {"path": name, "runs": runs, "note": note,
            "median_s": statistics.median(times),
            "min_s": min(times), "max_s": max(times),
            "cpu_median_s": statistics.median(cpus)}


def _cli(*argv: str) -> str:
    done = subprocess.run(
        [sys.executable, str(HERE / "cronohash.py"), *argv],
        capture_output=True, text=True, timeout=300)
    if done.returncode != 0:
        raise RuntimeError(f"CLI {argv[0]} failed: "
                           f"{done.stdout}{done.stderr}")
    return done.stdout


_STARTUP_SNIPPET = """
import sys, threading, urllib.request
sys.path.insert(0, sys.argv[1])
import cronohash_app
server, token = cronohash_app.serve(0)
port = server.server_address[1]
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()
try:
    with urllib.request.urlopen(
            f"http://127.0.0.1:{port}/?t={token}", timeout=30) as r:
        page = r.read()
        assert r.status == 200 and b"CronoHash" in page, r.status
finally:
    server.shutdown()
    server.server_close()
"""


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Measure the main paths a person waits on. "
                    "Not a test: no thresholds, nothing passes or "
                    "fails except a run that produced no verdict.")
    parser.add_argument("--runs", type=int, default=7,
                        help="repetitions per path (default 7; "
                             "large and Full rows use at most 5)")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable output")
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be at least 1")
    small, large_runs = args.runs, min(args.runs, 5)

    load_before = os.getloadavg() if hasattr(os, "getloadavg") else None
    rows = []

    realistic = make_message(60 * 1024)            # ~85 KiB on the wire
    one_mib = make_message(768 * 1024)             # ~1 MiB on the wire
    five_mib = make_message(3_840 * 1024)          # ~5 MiB on the wire
    sizes = {"realistic": len(realistic), "one_mib": len(one_mib),
             "five_mib": len(five_mib)}

    with tempfile.TemporaryDirectory(prefix="cronohash-bench-") as tmp:
        tmp = Path(tmp)
        paths = {}
        for label, raw in (("realistic", realistic),
                           ("one", one_mib), ("five", five_mib)):
            paths[label] = tmp / f"{label}.eml"
            paths[label].write_bytes(raw)
        key = tmp / "key.json"
        _cli("keygen", "--out", str(key))
        bundles = {}
        for label in ("realistic", "five"):
            bundles[label] = tmp / f"{label}.json"
            _cli("sign", str(paths[label]), "--key", str(key),
                 "--out", str(bundles[label]))

        # -- the app, from nothing -------------------------------------
        def startup():
            done = subprocess.run(
                [sys.executable, "-c", _STARTUP_SNIPPET, str(APP)],
                capture_output=True, text=True, timeout=300)
            if done.returncode != 0:
                raise RuntimeError(f"app startup failed: {done.stderr}")
        rows.append(measure(
            "app startup + first page (fresh interpreter)", startup,
            small, "import, bind loopback, GET /; no window, no render"))

        import cronohash_app
        server, token = cronohash_app.serve(0)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            def get_page():
                with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/?t={token}",
                        timeout=30) as r:
                    assert r.status == 200 and b"CronoHash" in r.read()

            def post(route, payload):
                body = json.dumps(payload).encode("utf-8")
                request = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/{route}", data=body,
                    headers={"X-CronoHash-Token": token,
                             "Content-Type": "application/json"})
                with urllib.request.urlopen(request, timeout=300) as r:
                    return json.loads(r.read())

            def as_file(raw, name):
                return {"name": name,
                        "data": base64.b64encode(raw).decode("ascii")}

            key_raw = key.read_bytes()
            sign_payload = {"email": as_file(realistic, "m.eml"),
                            "key": as_file(key_raw, "key.json")}
            verify_payload = {
                "email": as_file(realistic, "m.eml"),
                "bundle": as_file(bundles["realistic"].read_bytes(),
                                  "m.json")}
            verify_large_payload = {
                "email": as_file(five_mib, "m.eml"),
                "bundle": as_file(bundles["five"].read_bytes(), "m.json")}

            def app_sign():
                out = post("sign", sign_payload)
                assert out.get("ok") and out.get("bundle_text"), out

            def app_verify():
                out = post("verify", verify_payload)
                assert out.get("verdict") == "ok", out

            def app_verify_large():
                out = post("verify", verify_large_payload)
                assert out.get("verdict") == "ok", out

            rows.append(measure("app first page, server already up",
                                get_page, small))
            rows.append(measure(
                f"app sign realistic ({len(realistic)} B .eml)",
                app_sign, small, "HTTP, base64-in-JSON, FE4"))
            rows.append(measure(
                f"app verify realistic ({len(realistic)} B .eml)",
                app_verify, small, "HTTP, no anchor sidecar"))
            rows.append(measure(
                f"app verify large ({len(five_mib)} B .eml)",
                app_verify_large, large_runs,
                "HTTP; the page's base64 of a base64 attachment "
                "is part of the real cost"))
        finally:
            server.shutdown()
            server.server_close()

        # -- the command line, fresh subprocess each time --------------
        counter = [0]

        def cli_keygen():
            counter[0] += 1
            _cli("keygen", "--out", str(tmp / f"k{counter[0]}.json"))

        def cli_sign(label):
            def run():
                out = _cli("sign", str(paths[label]), "--key", str(key),
                           "--out", str(tmp / f"{label}-bench.json"),
                           "--force")
                assert "Signed" in out, out
            return run

        def cli_verify(label):
            def run():
                out = _cli("verify", str(paths[label]),
                           str(bundles[label]), "--no-anchor")
                assert "OK" in out, out
            return run

        rows.append(measure("CLI keygen (fresh subprocess)",
                            cli_keygen, small))
        rows.append(measure(
            f"CLI sign realistic ({len(realistic)} B)",
            cli_sign("realistic"), small))
        rows.append(measure(
            f"CLI verify realistic ({len(realistic)} B)",
            cli_verify("realistic"), small))
        rows.append(measure(
            f"CLI sign large ({len(five_mib)} B)",
            cli_sign("five"), large_runs,
            "CLI declares no size cap; this size is inside the "
            "app's 25 MiB cap"))
        rows.append(measure(
            f"CLI verify large ({len(five_mib)} B)",
            cli_verify("five"), large_runs))

        # -- the work itself, in process -------------------------------
        import cronohash as core

        def load_bundle():
            bundle = core.load_bundle(bundles["realistic"])
            assert bundle["format"] == core.BUNDLE_FORMAT
            core.bundle_crypto(bundle)
        rows.append(measure(
            "load bundle (strict JSON + field checks)", load_bundle,
            max(small, 21),
            f"{bundles['realistic'].stat().st_size} B bundle; a "
            "bundle does not grow with the message"))

        salt = b"\xab" * 32

        def digest_of(raw):
            def run():
                summary, digest = core.summary_and_digest(raw, "FE4", salt)
                assert len(digest) == 32 and summary
            return run
        rows.append(measure(
            f"FE4 canonicalize + digest, ~1 MiB ({len(one_mib)} B)",
            digest_of(one_mib), large_runs, "in process, no I/O"))
        rows.append(measure(
            f"FE4 canonicalize + digest, ~5 MiB ({len(five_mib)} B)",
            digest_of(five_mib), large_runs,
            "in process; read against the 1 MiB row for scaling"))

        # -- e-mail + chain proof + receipt, offline -------------------
        from acceptance_lab import (SAMPLE_MAIL_V2, issue_mail_full,
                                    verify_issued_full)
        issued = issue_mail_full(          # untimed setup: a lab chain
            SAMPLE_MAIL_V2, privkey=0xF011, author_seed=b"\x11" * 32,
            receipt_seed=b"\x33" * 32, salt=b"\xab" * 32)

        def full_verify():
            result = verify_issued_full(issued)
            assert result["ok"] and result["mode"] == "full", result
        rows.append(measure(
            "production Full verify (e-mail + proof + receipt)",
            full_verify, large_runs,
            "offline regtest lab chain; headers, work, schedule, "
            "checkpoint, receipt attestation and its anchor; a "
            "key is not a person and a receipt is not delivery"))

    load_after = os.getloadavg() if hasattr(os, "getloadavg") else None
    report = {
        "machine": {"platform": platform.platform(),
                    "python": platform.python_version(),
                    "cpus": os.cpu_count(),
                    "loadavg_before": load_before,
                    "loadavg_after": load_after},
        "message_bytes": sizes,
        "rows": rows,
        "limits": [
            "wall clock on a shared machine is a ceiling; compare "
            "only with the load stated",
            "no window opened, nothing rendered; bytecode caches warm",
            "network anchor not measured (someone else's latency)",
            "CLI declares no size cap: no number here means fast "
            "at any size",
            "Full verify is a lab regtest chain, not a live chain "
            "with a long header span",
        ],
    }
    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    m = report["machine"]
    print("CronoHash response-speed ruler -- medians of checked runs")
    print(f"machine: {m['platform']}, Python {m['python']}, "
          f"{m['cpus']} CPUs")
    print(f"load average: before {m['loadavg_before']}  "
          f"after {m['loadavg_after']}   "
          "(wall clock here is a ceiling, not a property)")
    print(f"messages: realistic {sizes['realistic']} B, "
          f"~1 MiB {sizes['one_mib']} B, ~5 MiB {sizes['five_mib']} B\n")
    width = max(len(r["path"]) for r in rows)
    print(f"{'path':<{width}}  {'n':>3}  {'wall med':>10}  "
          f"{'wall min':>10}  {'wall max':>10}  {'CPU med':>10}")
    for r in rows:
        print(f"{r['path']:<{width}}  {r['runs']:>3}  "
              f"{r['median_s'] * 1000:8.1f}ms  {r['min_s'] * 1000:8.1f}ms  "
              f"{r['max_s'] * 1000:8.1f}ms  "
              f"{r['cpu_median_s'] * 1000:8.1f}ms")
        if r["note"]:
            print(f"{'':<{width}}       {r['note']}")
    print("\nLimits:")
    for limit in report["limits"]:
        print(f"  - {limit}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
