"""Unit tests for the Trail LoginAgent."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from agents.login import LoginAgent
from memory.schemas import ChannelEvent, ConfirmedPattern, RiskSignal
from memory.store import SharedMemoryStore


def _base_time() -> datetime:
    return datetime(2026, 12, 22, 12, 0, 0, tzinfo=UTC)


def test_normal_login_emits_no_signal() -> None:
    store = SharedMemoryStore()
    agent = LoginAgent(store)
    ts = _base_time()

    first = ChannelEvent(
        account_id="acct_01",
        channel="login",
        event_type="login_success",
        timestamp=ts,
        entities={"ip": "203.0.113.10", "asn": "AS15169", "device_fingerprint": "fp_home"},
    )
    second = ChannelEvent(
        account_id="acct_01",
        channel="login",
        event_type="login_success",
        timestamp=ts + timedelta(minutes=5),
        entities={"ip": "203.0.113.10", "asn": "AS15169", "device_fingerprint": "fp_home"},
    )

    assert agent.process(first) == []
    assert agent.process(second) == []
    assert store.raw_signal_count == 0


def test_credential_failure_burst_emits_signal_at_threshold() -> None:
    store = SharedMemoryStore()
    agent = LoginAgent(store, failure_burst_threshold=4, failure_window_sec=120)
    ts = _base_time()

    for idx in range(3):
        evt = ChannelEvent(
            account_id="acct_02",
            channel="login",
            event_type="login_failed",
            timestamp=ts + timedelta(seconds=idx * 20),
            entities={"ip": "198.51.100.2", "asn": "AS64500"},
        )
        assert agent.process(evt) == []

    burst_evt = ChannelEvent(
        account_id="acct_02",
        channel="login",
        event_type="login_failed",
        timestamp=ts + timedelta(seconds=60),
        entities={"ip": "198.51.100.2", "asn": "AS64500"},
    )
    emitted = agent.process(burst_evt)

    assert len(emitted) == 1
    assert emitted[0].signal_type == "credential_burst"
    assert emitted[0].channel == "login"
    assert emitted[0].evidence["failed_attempts"] == 4
    assert store.raw_signal_count == 1


def test_ip_asn_change_elevates_severity_with_device_history() -> None:
    store = SharedMemoryStore()
    agent = LoginAgent(store)
    ts = _base_time()

    # Baseline login establishes normal IP/ASN
    baseline = ChannelEvent(
        account_id="acct_03",
        channel="login",
        event_type="login_success",
        timestamp=ts,
        entities={"ip": "203.0.113.5", "asn": "AS1000"},
    )
    assert agent.process(baseline) == []

    # Prior device risk signal in shared memory
    store.write_raw_signal(
        RiskSignal(
            account_id="acct_03",
            channel="device",
            signal_type="new_device_fingerprint",
            severity=0.5,
            timestamp=ts + timedelta(seconds=30),
            entities={"device_fingerprint": "fp_new"},
        )
    )

    switch_evt = ChannelEvent(
        account_id="acct_03",
        channel="login",
        event_type="login_success",
        timestamp=ts + timedelta(minutes=2),
        entities={"ip": "185.220.101.4", "asn": "AS205100", "device_fingerprint": "fp_new"},
    )
    emitted = agent.process(switch_evt)

    assert len(emitted) == 1
    sig = emitted[0]
    assert sig.signal_type == "ip_asn_change"
    assert sig.evidence["ip_changed"] is True
    assert sig.evidence["asn_changed"] is True
    assert sig.evidence["device_signal_count"] == 1
    assert sig.severity == 0.70


def test_known_attacker_pattern_match_emits_high_severity_signal() -> None:
    store = SharedMemoryStore()
    store.write_confirmed_pattern(
        ConfirmedPattern(
            pattern_type="confirmed_takeover",
            indicators={"ip": "185.220.101.99", "device_fingerprint": "fp_bad"},
            confirmed_by="analyst_pranjay",
            notes="Confirmed ATO source IP",
        )
    )
    agent = LoginAgent(store)

    evt = ChannelEvent(
        account_id="acct_04",
        channel="login",
        event_type="login_attempt",
        timestamp=_base_time(),
        entities={"ip": "185.220.101.99", "asn": "AS205100"},
    )
    emitted = agent.process(evt)

    assert len(emitted) == 1
    assert emitted[0].signal_type == "known_attacker_match"
    assert emitted[0].severity == 0.90
    assert len(emitted[0].evidence["matched_pattern_ids"]) == 1
    assert store.raw_signal_count == 1


def test_rejects_non_login_channel() -> None:
    store = SharedMemoryStore()
    agent = LoginAgent(store)

    evt = ChannelEvent(
        account_id="acct_05",
        channel="transaction",
        event_type="small_test_payment",
        timestamp=_base_time(),
    )

    with pytest.raises(ValueError, match="channel='login'"):
        agent.process(evt)
