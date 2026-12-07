import pytest

from conftest import NOW, Sequence, ok_response
from triagekit import config, enrich
from triagekit.enrich import FakeResponse, NetworkError


def run_one(fetch, sleeps=None, max_retries=None):
    sleeps = [] if sleeps is None else sleeps
    return enrich.enrich_ip("203.0.113.45", fetch, "fake", lambda: NOW, sleep=sleeps.append, max_retries=max_retries)


def test_success_keeps_only_needed_fields_plus_source_and_time():
    result = run_one(Sequence(ok_response(score=85, reports=41)))
    assert result == {"status": "ok", "score": 85, "reports": 41, "source": "fake",
                      "checked_at": NOW, "note": "N/A"}


def test_401_gives_clear_message_and_is_not_retried():
    fetch = Sequence(FakeResponse(401))
    result = run_one(fetch)
    assert result["status"] == "unauthorized"
    assert "check the key" in result["note"]
    assert len(fetch.calls) == 1


def test_429_with_retry_after_waits_that_long_then_succeeds():
    sleeps = []
    fetch = Sequence(FakeResponse(429, headers={"Retry-After": "7"}), ok_response())
    result = run_one(fetch, sleeps)
    assert result["status"] == "ok"
    assert sleeps == [7]


def test_429_without_retry_after_uses_the_default_wait():
    sleeps = []
    fetch = Sequence(FakeResponse(429), ok_response())
    run_one(fetch, sleeps)
    assert sleeps == [config.DEFAULT_RETRY_WAIT_SECONDS]


def test_retry_after_is_capped():
    assert enrich.retry_wait(FakeResponse(429, headers={"Retry-After": "99999"})) == config.MAX_RETRY_WAIT_SECONDS


def test_retries_are_bounded_and_the_failure_is_recorded():
    fetch = Sequence(FakeResponse(429, headers={"Retry-After": "1"}))
    sleeps = []
    result = run_one(fetch, sleeps, max_retries=2)
    assert len(fetch.calls) == 3                     # first try + 2 retries, then it stops
    assert sleeps == [1, 1]
    assert result["status"] == "rate_limited"


def test_network_error_becomes_a_status_not_a_crash():
    def broken(ip):
        raise NetworkError("Timeout")
    result = run_one(broken)
    assert result["status"] == "network_error" and "Timeout" in result["note"]


def test_bad_score_becomes_bad_data_row():
    result = run_one(Sequence(FakeResponse(200, {"data": {"abuseConfidenceScore": "high", "totalReports": 3}})))
    assert result["status"] == "bad_data" and result["note"] == "score is not a number: high"


def test_repeated_ip_is_looked_up_once_through_the_cache():
    fetch = Sequence(ok_response())
    results = enrich.enrich_all(["203.0.113.45", "203.0.113.45"], fetch, "fake", lambda: NOW,
                                sleep=lambda s: None, delay=0)
    assert fetch.calls == ["203.0.113.45"]
    assert list(results) == ["203.0.113.45"]


def test_private_address_is_never_sent_to_the_provider():
    fetch = Sequence(ok_response())
    results = enrich.enrich_all(["10.0.0.5", "203.0.113.45"], fetch, "fake", lambda: NOW,
                                sleep=lambda s: None, delay=0)
    assert fetch.calls == ["203.0.113.45"]
    assert results["10.0.0.5"]["status"] == "skipped_private"


def test_requests_are_paced_between_lookups():
    sleeps = []
    enrich.enrich_all(["203.0.113.1", "203.0.113.2", "203.0.113.3"], Sequence(ok_response()), "fake",
                      lambda: NOW, sleep=sleeps.append, delay=1.5)
    assert sleeps == [1.5, 1.5]                       # between 3 lookups, not before the first


def test_after_a_401_the_remaining_ips_are_not_sent():
    fetch = Sequence(FakeResponse(401))
    results = enrich.enrich_all(["203.0.113.1", "203.0.113.2"], fetch, "fake", lambda: NOW,
                                sleep=lambda s: None, delay=0)
    assert fetch.calls == ["203.0.113.1"]
    assert results["203.0.113.2"]["status"] == "not_checked"


def test_live_request_sends_only_the_ip_and_a_timeout():
    class Session:
        def get(self, url, headers, params, timeout):
            self.sent = (url, headers, params, timeout)
            return ok_response()
    session = Session()
    enrich.live_fetcher("TESTKEY1234", session=session, timeout=3)("203.0.113.45")
    _, _, params, timeout = session.sent
    assert set(params) == {"ipAddress", "maxAgeInDays"} and timeout == 3
