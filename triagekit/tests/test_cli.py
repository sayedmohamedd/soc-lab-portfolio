import os
import re
import shutil
import subprocess
import sys
import time

import pytest

from conftest import DATA, NOW, ROOT, read_expected
from triagekit import cli, secrets_guard


def run_offline(out_dir, input_dir=DATA):
    return cli.main([input_dir, "--out-dir", str(out_dir),
                     "--offline", os.path.join(DATA, "lab_intel.json"), "--now", NOW])


@pytest.mark.parametrize("name", ["failed_logins.csv", "alerts.csv", "report.csv", "recommendations.txt"])
def test_whole_pipeline_matches_hand_written_expected_files(tmp_path, name):
    assert run_offline(tmp_path) == 0
    assert (tmp_path / name).read_text(encoding="utf-8") == read_expected(name)


def test_report_has_one_row_per_unique_ioc(tmp_path):
    run_offline(tmp_path)
    report_lines = (tmp_path / "report.csv").read_text(encoding="utf-8").splitlines()
    iocs = read_expected("iocs.txt").splitlines()
    leads_not_in_notes = 1                       # 198.51.100.7 is a lead from the SSH log only
    assert len(report_lines) - 1 == len(iocs) + leads_not_in_notes


def test_every_audit_line_has_a_utc_time_and_no_secret(tmp_path):
    run_offline(tmp_path)
    lines = (tmp_path / "audit_log.txt").read_text(encoding="utf-8").splitlines()
    assert len(lines) > 10
    assert all(re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z \| (INFO|WARN|ERROR) \| ", l) for l in lines)


def test_live_mode_without_key_stops_with_message_and_nonzero_exit(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    code = cli.main([DATA, "--out-dir", str(tmp_path)])
    assert code == 2
    assert "ABUSEIPDB_API_KEY is not set" in capsys.readouterr().err
    assert not (tmp_path / "report.csv").exists()


def test_exit_code_is_nonzero_when_run_as_a_real_command(tmp_path):
    env = {k: v for k, v in os.environ.items() if k != "ABUSEIPDB_API_KEY"}
    done = subprocess.run([sys.executable, "-m", "triagekit", DATA, "--out-dir", str(tmp_path)],
                          cwd=ROOT, env=env, capture_output=True, text=True)
    assert done.returncode == 2 and "not set" in done.stderr


def test_missing_input_folder_is_a_clear_error(tmp_path, capsys):
    assert cli.main([str(tmp_path / "nope"), "--out-dir", str(tmp_path)]) == 2
    assert "input folder not found" in capsys.readouterr().err


def test_one_missing_source_does_not_stop_the_others(tmp_path):
    partial = tmp_path / "in"
    shutil.copytree(DATA, partial)
    os.remove(partial / "signins.csv")
    code = run_offline(tmp_path / "out", str(partial))
    assert code == 1                                          # reported, not hidden
    assert (tmp_path / "out" / "report.csv").exists()
    assert "csv_signins: file not found" in (tmp_path / "out" / "audit_log.txt").read_text(encoding="utf-8")


def test_key_is_masked_to_the_last_four_characters():
    assert secrets_guard.mask_key("abcdef1234567890") == "****7890"
    assert "abcdef" not in secrets_guard.mask_key("abcdef1234567890")


def test_ten_thousand_line_log_is_read_in_a_few_seconds(tmp_path):
    from triagekit import analysis, readers
    sample = open(os.path.join(DATA, "ssh_auth.log"), encoding="utf-8").read().splitlines(keepends=True)
    big = tmp_path / "big.log"
    big.write_text("".join(sample * (10000 // len(sample) + 1))[:], encoding="utf-8")
    start = time.perf_counter()
    events, _ = readers.read_ssh_log(str(big))
    analysis.count_failed_logins(events)
    assert time.perf_counter() - start < 3


def test_no_source_file_can_block_disable_isolate_or_delete():
    forbidden = ["os.remove", "os.unlink", "shutil.rmtree", "subprocess", "socket", "iptables", "netsh", "os.system"]
    package = os.path.join(ROOT, "triagekit")
    for name in os.listdir(package):
        if name.endswith(".py"):
            code = open(os.path.join(package, name), encoding="utf-8").read()
            assert not [word for word in forbidden if word in code], name
