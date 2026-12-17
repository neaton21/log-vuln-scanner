"""Run the whole pipeline on the committed sample log and check the 'answer key'."""

import json
from pathlib import Path

from scanner.cli import main

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "auth.log"


def run(capsys, *args):
    code = main(["scan-logs", str(SAMPLE), "--year", "2026", *args])
    return code, capsys.readouterr()


def test_sample_log_finds_exactly_the_planted_attacks(capsys):
    code, out = run(capsys, "--output", "json")
    assert code == 0
    report = json.loads(out.out)
    found = {f["entity"]: f["severity"] for f in report["findings"]}
    assert found == {
        "198.51.100.23": "CRITICAL",  # spraying + successful login
        "203.0.113.45": "HIGH",       # dictionary attack on root
    }
    # 192.0.2.77 (low-and-slow) is intentionally missed by the 60s rule
    # and legit users' occasional typos must not be flagged.


def test_wider_window_catches_low_and_slow(capsys):
    _, out = run(capsys, "--output", "json", "--window", "7200")
    entities = {f["entity"] for f in json.loads(out.out)["findings"]}
    assert "192.0.2.77" in entities


def test_fail_on_sets_exit_code(capsys):
    code, _ = run(capsys, "--fail-on", "critical")
    assert code == 1


def test_min_severity_filters(capsys):
    _, out = run(capsys, "--output", "json", "--min-severity", "critical")
    assert [f["entity"] for f in json.loads(out.out)["findings"]] == ["198.51.100.23"]


def test_text_report_mentions_compromise(capsys):
    _, out = run(capsys)
    assert "[CRITICAL]" in out.out
    assert "SUCCESSFUL login as 'deploy'" in out.out


def test_missing_file_is_an_error(capsys, tmp_path):
    code = main(["scan-logs", str(tmp_path / "nope.log")])
    assert code == 2
    assert "no such file" in capsys.readouterr().err
