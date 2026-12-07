import os

import pytest

from conftest import DATA
from triagekit import readers


def test_ssh_reader_handles_both_failed_formats_and_reports_bad_ip():
    events, bad = readers.read_ssh_log(os.path.join(DATA, "ssh_auth.log"))
    failed = [e for e in events if e["kind"] == "failed"]
    success = [e for e in events if e["kind"] == "success"]
    assert len(failed) == 17          # 6 + 2 + 5 + 4, counted by hand
    assert len(success) == 2
    # 'invalid user admin' must give the user 'admin', not 'invalid'
    assert {e["user"] for e in failed if e["ip"] == "198.51.100.7"} == {"admin"}
    assert bad == ["line 19: invalid IP address '999.10.10.10'"]


def test_ssh_reader_empty_file_gives_nothing(tmp_path):
    empty = tmp_path / "empty.log"
    empty.write_text("", encoding="utf-8")
    assert readers.read_ssh_log(str(empty)) == ([], [])


def test_csv_reader_converts_text_numbers_and_flags_bad_rows():
    events, bad = readers.read_signins_csv(os.path.join(DATA, "signins.csv"))
    counts = [e["count"] for e in events if e["kind"] == "failed"]
    assert counts == [7, 6, 2, 3]                     # numbers, not the text '7'
    assert all(isinstance(c, int) for c in counts)
    assert bad == [
        "row 6: failed_count 'x' is not a number",
        "row 7: missing or unknown result ''",
    ]


def test_json_alert_missing_fields_become_na():
    alerts, bad = readers.read_alerts_json(os.path.join(DATA, "alerts.json"))
    by_id = {a["alert_id"]: a for a in alerts}
    assert by_id["A-1003"]["ip"] == "N/A" and by_id["A-1003"]["host"] == "WS-LAB-01"
    assert by_id["A-1005"]["severity"] == "N/A" and by_id["A-1005"]["ip"] == "N/A"
    assert bad == ["item 6: alert is not a JSON object"]


def test_jsonl_reader_keeps_good_lines_and_reports_the_bad_one():
    alerts, bad = readers.read_alerts_jsonl(os.path.join(DATA, "alerts.jsonl"))
    assert [a["alert_id"] for a in alerts] == ["B-2001", "B-2002", "B-2003"]
    assert bad == ["line 3: not valid JSON"]


def test_invalid_json_file_raises_clear_error(tmp_path):
    broken = tmp_path / "alerts.json"
    broken.write_text('[{"alert_id": ', encoding="utf-8")
    with pytest.raises(readers.InputError, match="not valid JSON"):
        readers.read_alerts_json(str(broken))


def test_missing_file_raises_clear_error(tmp_path):
    with pytest.raises(readers.InputError, match="file not found"):
        readers.read_ssh_log(str(tmp_path / "nope.log"))
