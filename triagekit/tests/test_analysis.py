import os

from conftest import DATA, read_expected
from triagekit import analysis, readers


def failed(ip, user, count=1):
    return {"kind": "failed", "user": user, "ip": ip, "count": count}


def success(ip, user="u"):
    return {"kind": "success", "user": user, "ip": ip, "count": 0}


def test_threshold_exactly_at_and_one_below():
    events = [failed("192.0.2.1", "a")] * 5 + [failed("192.0.2.2", "a")] * 4
    rows = {r["ip"]: r for r in analysis.build_lead_table("t", analysis.count_failed_logins(events), threshold=5)}
    assert rows["192.0.2.1"]["lead"] == "LEAD"       # 5 reaches the threshold
    assert rows["192.0.2.2"]["lead"] == "no"         # 4 is one below


def test_one_ip_many_usernames_is_a_spraying_hint():
    events = [failed("203.0.113.5", f"user{i}") for i in range(6)]
    row = analysis.build_lead_table("t", analysis.count_failed_logins(events), threshold=5)[0]
    assert row["distinct_users"] == 6
    assert row["pattern"] == "few attempts per user, many users"


def test_one_user_many_attempts_is_a_brute_force_hint():
    events = [failed("203.0.113.6", "admin")] * 7
    row = analysis.build_lead_table("t", analysis.count_failed_logins(events), threshold=5)[0]
    assert (row["failed"], row["distinct_users"], row["pattern"]) == (7, 1, "many attempts, one user")


def test_success_counts_only_when_it_comes_after_a_failure():
    before = [success("192.0.2.9"), failed("192.0.2.9", "a")]
    after = [failed("192.0.2.9", "a"), success("192.0.2.9")]
    assert analysis.count_failed_logins(before)["192.0.2.9"]["success_followed"] is False
    assert analysis.count_failed_logins(after)["192.0.2.9"]["success_followed"] is True


def test_ips_with_only_successes_are_not_listed():
    assert analysis.count_failed_logins([success("192.0.2.9")]) == {}


def test_ip_sort_is_numeric_not_text():
    events = [failed("192.0.2.10", "a"), failed("192.0.2.9", "a")]
    rows = analysis.build_lead_table("t", analysis.count_failed_logins(events))
    assert [r["ip"] for r in rows] == ["192.0.2.9", "192.0.2.10"]   # text sort would put .10 first


def test_wording_never_calls_an_ip_malicious():
    events = [failed("203.0.113.6", "admin")] * 7
    text = str(analysis.build_lead_table("t", analysis.count_failed_logins(events)))
    assert "malicious" not in text.lower() and "blocked" not in text.lower()
