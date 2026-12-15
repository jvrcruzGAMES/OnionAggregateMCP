"""Tests for Ghost search engine registry, ranking, and URL guards."""

from __future__ import annotations

import pytest

from onion_aggregate_mcp.search.client import (
    TorSearchClient,
    adapt_query,
    aggregate_and_rank,
    load_engines,
    render_url,
)
from onion_aggregate_mcp.search.parser import RawResult, is_onion


def test_load_all_13_engines() -> None:
    engines = load_engines()
    assert len(engines) == 13
    ids = {e["id"] for e in engines}
    assert {"ahmia", "torch", "tordex", "tor66", "onionland", "excavator"} <= ids


def test_adapt_query_and_render_url() -> None:
    q = adapt_query("  alpha   beta   gamma  ", {"maxTerms": 2, "maxQueryLength": 20})
    assert q == "alpha beta"
    url = render_url("{base}/search?q={q}&p={page}&s={start}", "http://example.onion", "hello world", page=2)
    assert url == "http://example.onion/search?q=hello%20world&p=2&s=10"


def test_aggregate_and_rank_dedup_and_agreement() -> None:
    raw = [
        (RawResult("ahmia", "Onion Privacy Guide", "http://abc1234567890123.onion/guide", "privacy guide"), 3.0),
        (RawResult("torch", "Onion Privacy Guide", "http://abc1234567890123.onion/guide/", "privacy"), 2.0),
        (RawResult("tordex", "Unrelated Page", "http://def1234567890123.onion/other", "something else"), 1.0),
    ]
    rows = aggregate_and_rank("privacy guide", raw)
    assert len(rows) == 2
    assert rows[0].url.startswith("http://abc1234567890123.onion")
    assert set(rows[0].engines) == {"ahmia", "torch"}
    assert rows[0].onion is True


def test_onion_url_guards() -> None:
    assert is_onion("http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion/search")
    assert not is_onion("https://example.com")

    with pytest.raises(ValueError):
        TorSearchClient._assert_onion_url("https://example.com")

    with pytest.raises(ValueError):
        TorSearchClient._assert_http_url("https://example.com", onion_only=True)

    # Should allow clearnet when onion_only=False
    TorSearchClient._assert_http_url("https://check.torproject.org", onion_only=False)
