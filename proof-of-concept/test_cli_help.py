"""CLI surface a hurried first-time user actually touches.

`merkle_demo.py --help` used to ignore the flag and run the whole
demo; an unknown argument did the same. `acceptance_lab.py --help`
exited 2 as if help were an error, and `mail_canonical.py` run as a
script exited 0 in silence. Help must help, typos must fail fast,
and a library run as a command must say where the commands are.
"""

import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _run(script, *args):
    return subprocess.run([sys.executable, str(HERE / script), *args],
                          capture_output=True, text=True, timeout=60)


def test_merkle_demo_help_does_not_run_the_demo():
    r = _run("merkle_demo.py", "--help")
    assert r.returncode == 0, r.stderr
    assert "usage:" in r.stdout
    assert "Merkle root" not in r.stdout  # the demo did not run


def test_merkle_demo_unknown_argument_fails_fast():
    r = _run("merkle_demo.py", "--verfy")
    assert r.returncode == 2
    assert "usage:" in r.stderr
    assert "Merkle root" not in r.stdout


def test_acceptance_lab_help_is_not_an_error():
    r = _run("acceptance_lab.py", "--help")
    assert r.returncode == 0, r.stderr
    assert "usage:" in r.stdout


def test_mail_canonical_as_script_points_to_the_commands():
    r = _run("mail_canonical.py")
    assert r.returncode == 0, r.stderr
    assert "library" in r.stdout
    assert "production_verifier.py" in r.stdout
