import csv

import pytest

from triagekit import config, recommend, report


@pytest.mark.parametrize("value", ["=SUM(1+2)", "+1", "-1", "@cmd", "\t=1"])
def test_formula_like_cells_are_neutralized(value):
    assert report.neutralize_cell(value) == "'" + value


@pytest.mark.parametrize("value", ["ok", "203[.]0[.]113[.]45", "N/A", "85"])
def test_normal_cells_are_left_alone(value):
    assert report.neutralize_cell(value) == value


def test_header_order_and_na_for_missing_values(tmp_path):
    path = tmp_path / "r.csv"
    report.write_report(str(path), [{"ioc": "x", "status": "ok"}])
    rows = list(csv.reader(open(path, encoding="utf-8", newline="")))
    assert rows[0] == ["ioc", "type", "origin", "status", "score", "reports", "source", "checked_at", "note"]
    assert rows[1] == ["x", "N/A", "N/A", "ok", "N/A", "N/A", "N/A", "N/A", "N/A"]


def test_formula_in_an_external_field_is_neutralized_in_the_file(tmp_path):
    path = tmp_path / "r.csv"
    report.write_report(str(path), [{"ioc": "x", "note": "=HYPERLINK(1)"}])
    assert "'=HYPERLINK(1)" in path.read_text(encoding="utf-8")


def test_failed_ioc_still_gets_a_row_with_a_status():
    rows = report.build_report_rows(
        [("ip", "203.0.113.99")], {("ip", "203.0.113.99"): {"notes"}},
        {"203.0.113.99": {"status": "rate_limited", "score": "N/A", "reports": "N/A",
                          "source": "x", "checked_at": "t", "note": "429 rate limited"}})
    assert len(rows) == 1 and rows[0]["status"] == "rate_limited"
    assert rows[0]["ioc"] == "203[.]0[.]113[.]99"


def test_allowlisted_ip_is_skipped_in_recommendations():
    lines = recommend.build_recommendations({"198.51.100.7": [("ssh_log", 5)]}, allowlist=("198.51.100.7",))
    assert lines[1] == "SKIPPED 198[.]51[.]100[.]7: on allowlist, no recommendation"


def test_allowlist_accepts_a_network_range():
    assert recommend.is_allowlisted("192.0.2.20", ("192.0.2.0/24",))
    assert not recommend.is_allowlisted("203.0.113.5", ("192.0.2.0/24",))


def test_recommendation_wording_needs_approval_and_is_not_a_verdict():
    line = recommend.build_recommendations({"203.0.113.45": [("ssh_log", 6)]}, allowlist=())[1]
    assert line == "RECOMMEND block 203[.]0[.]113[.]45: needs analyst approval (lead: ssh_log 6 failed)"
    assert "malicious" not in line.lower()
