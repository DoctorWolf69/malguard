import json

import pytest

from mal_guard import main as cli
from mal_guard.scanner.core import heuristic_flags

# Built at runtime so this source file itself is not flagged by antivirus.
EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


@pytest.fixture
def sample(tmp_path):
    d = tmp_path / "scan"
    d.mkdir()
    (d / "eicar.com").write_text(EICAR, encoding="ascii")
    (d / "clean.txt").write_text("hello", encoding="ascii")
    return d


def run(tmp_path, *args):
    return cli.main(["--out", str(tmp_path / "out"), *args])


def test_detects_eicar_and_exits_1(sample, tmp_path, capsys):
    assert run(tmp_path, "--path", str(sample)) == 1
    out = capsys.readouterr().out
    assert "[INFECTED]" in out and "eicar.com" in out
    assert "[CLEAN]" in out


@pytest.mark.parametrize("algo", ["md5", "sha1", "sha256"])
def test_every_algorithm_detects_eicar(sample, tmp_path, algo):
    assert run(tmp_path, "--path", str(sample / "eicar.com"), "--algo", algo) == 1


def test_clean_file_exits_0(sample, tmp_path):
    assert run(tmp_path, "--path", str(sample / "clean.txt")) == 0


def test_quarantine_moves_file(sample, tmp_path):
    run(tmp_path, "--path", str(sample), "--quarantine")
    assert not (sample / "eicar.com").exists()
    assert len(list((tmp_path / "out" / "quarantine").iterdir())) == 1


def test_dry_run_keeps_file(sample, tmp_path):
    run(tmp_path, "--path", str(sample), "--quarantine", "--dry-run")
    assert (sample / "eicar.com").exists()


def test_report_omits_api_key(sample, tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "vt_lookup_file_report", lambda sha, key: {"found": False, "malicious": 0})
    run(tmp_path, "--path", str(sample), "--vt", "--vt-api-key", "SECRET123", "--report")
    report = (tmp_path / "out" / "reports" / "last_scan.json").read_text(encoding="utf-8")
    assert "SECRET123" not in report
    assert json.loads(report)["summary"]["total_infected"] == 1


def test_vt_flag_marks_infected(sample, tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "vt_lookup_file_report", lambda sha, key: {"found": True, "malicious": 5})
    assert run(tmp_path, "--path", str(sample / "clean.txt"), "--vt", "--vt-api-key", "k") == 1


def test_missing_path_is_a_clean_error(tmp_path):
    with pytest.raises(SystemExit) as e:
        run(tmp_path, "--path", str(tmp_path / "nope"))
    assert e.value.code == 2


def test_heuristics():
    assert "double-extension" in heuristic_flags("invoice.pdf.exe")
    assert "suspicious-ext:ps1" in heuristic_flags("run.ps1")
    assert heuristic_flags("notes.txt") == []
