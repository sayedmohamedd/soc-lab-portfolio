"""Shared helpers. Nothing here touches the network or needs an API key."""

import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from triagekit.enrich import FakeResponse  # noqa: E402

DATA = os.path.join(ROOT, "data")
EXPECTED = os.path.join(ROOT, "expected")
NOW = "2026-03-12T12:00:00Z"


def read_expected(name):
    with open(os.path.join(EXPECTED, name), "r", encoding="utf-8") as handle:
        return handle.read()


def ok_response(score=10, reports=2):
    return FakeResponse(200, {"data": {"abuseConfidenceScore": score, "totalReports": reports}})


class Sequence:
    """A fake fetch function that returns the given responses one by one and
    records every IP it was asked about."""

    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, ip):
        self.calls.append(ip)
        if len(self.responses) > 1:
            return self.responses.pop(0)
        return self.responses[0]


@pytest.fixture
def now():
    return lambda: NOW
