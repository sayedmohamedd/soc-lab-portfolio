"""Threat-intelligence enrichment: cache, pacing, timeout and bounded retry.

Only the IP address is ever sent to the provider: no usernames, hostnames or
internal data. A score is one source's opinion, not a verdict.
"""

import ipaddress
import json
import time

from . import config


class FakeResponse:
    """Tiny stand-in for requests.Response, used by offline mode and tests."""

    def __init__(self, status_code, payload=None, headers=None):
        self.status_code = status_code
        self._payload = payload
        self.headers = headers or {}

    def json(self):
        if self._payload is None:
            raise ValueError("no JSON body")
        return self._payload


class NetworkError(Exception):
    """Timeout or connection problem while calling the provider."""


def is_enrichable(ip):
    """Documentation ranges are lab data and are enriched; private, loopback and
    other non-routable addresses are never sent to a third party."""
    address = ipaddress.IPv4Address(ip)
    documentation = any(
        address in ipaddress.ip_network(net)
        for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
    )
    if documentation:
        return True
    return not (
        address.is_private or address.is_loopback or address.is_link_local
        or address.is_multicast or address.is_reserved or address.is_unspecified
    )


def offline_fetcher(intel_path):
    """Build a fetch function that answers from a local lab intel file."""
    with open(intel_path, "r", encoding="utf-8") as handle:
        table = json.load(handle)

    def fetch(ip):
        if ip in table:
            return FakeResponse(200, {"data": table[ip]})
        return FakeResponse(404)

    return fetch


def live_fetcher(api_key, session=None, timeout=None):
    """Build a fetch function for the real AbuseIPDB API (only the IP is sent)."""
    import requests  # imported here so offline use and tests never need the network

    session = session or requests
    timeout = timeout or config.REQUEST_TIMEOUT_SECONDS

    def fetch(ip):
        try:
            return session.get(
                config.API_URL,
                headers={"Key": api_key, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": 90},
                timeout=timeout,
            )
        except (requests.Timeout, requests.ConnectionError) as error:
            raise NetworkError(type(error).__name__)

    return fetch


def retry_wait(response):
    """Seconds to wait after a 429: the Retry-After value, else the default."""
    raw = response.headers.get("Retry-After")
    try:
        seconds = int(str(raw).strip())
    except (TypeError, ValueError):
        return config.DEFAULT_RETRY_WAIT_SECONDS
    if seconds < 0:
        return config.DEFAULT_RETRY_WAIT_SECONDS
    return min(seconds, config.MAX_RETRY_WAIT_SECONDS)


def _result(status, source, checked_at, score=config.MISSING, reports=config.MISSING, note=config.MISSING):
    return {
        "status": status, "score": score, "reports": reports,
        "source": source, "checked_at": checked_at, "note": note,
    }


def parse_data(data, source, checked_at):
    """Keep only the fields we need. A bad score becomes a visible bad_data row."""
    score = data.get("abuseConfidenceScore")
    reports = data.get("totalReports", config.MISSING)
    if isinstance(score, bool) or not isinstance(score, int):
        return _result(config.STATUS_BAD_DATA, source, checked_at,
                       note=f"score is not a number: {score}")
    note = data.get("comment") or config.MISSING
    return _result(config.STATUS_OK, source, checked_at, score=score, reports=reports, note=str(note))


def enrich_ip(ip, fetch, source, now, sleep=time.sleep, max_retries=None):
    """Look up one IP. Never loops forever and never raises for a provider problem."""
    if max_retries is None:
        max_retries = config.MAX_RETRIES
    attempts = 0
    while True:
        attempts += 1
        try:
            response = fetch(ip)
        except NetworkError as error:
            return _result(config.STATUS_NETWORK_ERROR, source, now(),
                           note=f"network error: {error}; check the connection and try again")
        code = response.status_code
        if code == 200:
            try:
                data = response.json().get("data", {})
            except (ValueError, AttributeError):
                return _result(config.STATUS_BAD_DATA, source, now(), note="response is not valid JSON")
            return parse_data(data, source, now())
        if code == 401:
            return _result(config.STATUS_UNAUTHORIZED, source, now(),
                           note="401 unauthorized: the API key was rejected, check the key")
        if code == 404:
            return _result(config.STATUS_NOT_FOUND, source, now(), note="no data for this IP")
        if code == 429:
            if attempts > max_retries:
                return _result(config.STATUS_RATE_LIMITED, source, now(),
                               note=f"429 rate limited: gave up after {attempts} tries")
            sleep(retry_wait(response))
            continue
        return _result(config.STATUS_HTTP_ERROR, source, now(), note=f"HTTP {code}")


def enrich_all(ips, fetch, source, now, sleep=time.sleep, delay=None, audit=None):
    """Enrich IPs: a repeated IP is looked up once (cache), lookups are paced,
    private addresses are skipped, and after a 401 the remaining IPs are not sent."""
    if delay is None:
        delay = config.REQUEST_DELAY_SECONDS
    log = audit or (lambda level, message: None)
    cache, results, lookups, stop_reason = {}, {}, 0, None
    for ip in ips:
        if ip in cache:
            log("INFO", f"cache hit for {ip}: no new lookup")
            results[ip] = cache[ip]
            continue
        if not is_enrichable(ip):
            cache[ip] = _result(config.STATUS_PRIVATE, source, config.MISSING,
                                note="private or non-routable address: not sent to the provider")
        elif stop_reason:
            cache[ip] = _result(config.STATUS_NOT_CHECKED, source, config.MISSING, note=stop_reason)
        else:
            if lookups:
                sleep(delay)  # pacing between two network lookups
            lookups += 1
            cache[ip] = enrich_ip(ip, fetch, source, now, sleep=sleep)
            if cache[ip]["status"] == config.STATUS_UNAUTHORIZED:
                stop_reason = "not checked: an earlier request returned 401"
        log("INFO", f"enrichment {ip}: status={cache[ip]['status']} source={source}")
        results[ip] = cache[ip]
    return results
