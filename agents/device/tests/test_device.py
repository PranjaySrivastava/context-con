"""Unit tests for the Trail DeviceAgent."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from agents.device import DeviceAgent
from memory.schemas import ChannelEvent, ConfirmedPattern, RiskSignal
from memory.store import SharedMemoryStore


def _base_time() -> datetime:
    return datetime(2026, 12, 23, 10, 0, 0, tzinfo=UTC)


def test_first_seen_and_repeat_known_device_emit_no_signal() -> None:
    store = SharedMemoryStore()
    agent = DeviceAgent(store)
    ts = _base_time()

    first = ChannelEvent(
        account_id="acct_01",
        channel="device",
        event_type="device_seen",
        timestamp=ts,
        entities={"device_fingerprint": "fp_home_1"},
    )
    second = ChannelEvent(
        account_id="acct_01",
        channel="device",
        event_type="device_seen",
        timestamp=ts + timedelta(minutes=10),
        entities={"device_fingerprint": "fp_home_1"},
    )

    assert agent.process(first) == []
    assert agent.process(second) == []
    assert store.raw_signal_count == 0


def test_new_device_fingerprint_emits_signal_after_baseline() -> None:
    store = SharedMemoryStore()
    agent = DeviceAgent(store)
    ts = _base_time()

    baseline = ChannelEvent(
        account_id="acct_02",
        channel="device",
        event_type="device_seen",
        timestamp=ts,
        entities={"device_fingerprint": "fp_old"},
    )
    assert agent.process(baseline) == []

    new_dev = ChannelEvent(
        account_id="acct_02",
        channel="device",
        event_type="device_added",
        timestamp=ts + timedelta(minutes=3),
        entities={"device_fingerprint": "fp_new"},
    )
    emitted = agent.process(new_dev)

    assert len(emitted) == 1
    assert emitted[0].signal_type == "new_device_fingerprint"
    assert emitted[0].channel == "device"
    assert emitted[0].entities["device_fingerprint"] == "fp_new"
    assert emitted[0].evidence["previous_device_count"] == 1
    assert store.raw_signal_count == 1


def test_device_reuse_across_accounts_emits_link_and_scales_severity() -> None:
    store = SharedMemoryStore()
    agent = DeviceAgent(store)
    ts = _base_time()

    evt_a = ChannelEvent(
        account_id="acct_a",
        channel="device",
        event_type="device_seen",
        timestamp=ts,
        entities={"device_fingerprint": "fp_shared"},
    )
    assert agent.process(evt_a) == []

    evt_b = ChannelEvent(
        account_id="acct_b",
        channel="device",
        event_type="device_seen",
        timestamp=ts + timedelta(minutes=1),
        entities={"device_fingerprint": "fp_shared"},
    )
    emitted_b = agent.process(evt_b)
    assert len(emitted_b) == 1
    assert emitted_b[0].signal_type == "device_reuse_across_accounts"
    assert emitted_b[0].evidence["linked_accounts"] == ["acct_a"]
    assert emitted_b[0].severity == 0.65

    evt_c = ChannelEvent(
        account_id="acct_c",
        channel="device",
        event_type="device_seen",
        timestamp=ts + timedelta(minutes=2),
        entities={"device_fingerprint": "fp_shared"},
    )
    emitted_c = agent.process(evt_c)
    assert len(emitted_c) == 1
    assert emitted_c[0].evidence["linked_accounts"] == ["acct_a", "acct_b"]
    assert emitted_c[0].severity == 0.75


def test_detects_reuse_from_shared_memory_and_confirmed_patterns() -> None:
    store = SharedMemoryStore()
    ts = _base_time()

    store.write_raw_signal(
        RiskSignal(
            account_id="acct_prior",
            channel="device",
            signal_type="new_device_fingerprint",
            severity=0.5,
            timestamp=ts - timedelta(minutes=5),
            entities={"device_fingerprint": "fp_ring"},
        )
    )
    store.write_confirmed_pattern(
        ConfirmedPattern(
            pattern_type="fraud_ring",
            indicators={"device_fingerprint": "fp_ring"},
            confirmed_by="analyst_pranjay",
            notes="Confirmed shared mule device",
        )
    )

    agent = DeviceAgent(store)
    evt = ChannelEvent(
        account_id="acct_target",
        channel="device",
        event_type="device_seen",
        timestamp=ts,
        entities={"device_fingerprint": "fp_ring"},
    )
    emitted = agent.process(evt)
    types = {sig.signal_type for sig in emitted}

    assert types == {"device_reuse_across_accounts", "known_compromised_device"}


def test_missing_fingerprint_emits_nothing_and_rejects_wrong_channel() -> None:
    store = SharedMemoryStore()
    agent = DeviceAgent(store)

    empty_fp = ChannelEvent(
        account_id="acct_x",
        channel="device",
        event_type="device_seen",
        timestamp=_base_time(),
        entities={},
    )
    assert agent.process(empty_fp) == []

    wrong_channel = ChannelEvent(
        account_id="acct_x",
        channel="login",
        event_type="login_failed",
        timestamp=_base_time(),
    )
    with pytest.raises(ValueError, match="channel='device'"):
        agent.process(wrong_channel)
