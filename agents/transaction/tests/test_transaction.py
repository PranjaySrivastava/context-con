"""Unit tests for the Trail TransactionAgent."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from agents.transaction import TransactionAgent
from memory.schemas import ChannelEvent, ConfirmedPattern, RiskSignal
from memory.store import SharedMemoryStore


def _base_time() -> datetime:
    return datetime(2026, 12, 23, 11, 0, 0, tzinfo=UTC)


def test_normal_payment_to_known_payee_emits_no_signal() -> None:
    store = SharedMemoryStore()
    agent = TransactionAgent(store)
    ts = _base_time()

    first = ChannelEvent(
        account_id="acct_01",
        channel="transaction",
        event_type="payment",
        timestamp=ts,
        entities={"payee_id": "payee_rent"},
        metadata={"amount": 120.0},
    )
    second = ChannelEvent(
        account_id="acct_01",
        channel="transaction",
        event_type="payment",
        timestamp=ts + timedelta(minutes=10),
        entities={"payee_id": "payee_rent"},
        metadata={"amount": 85.0},
    )

    assert agent.process(first) == []
    assert agent.process(second) == []
    assert store.raw_signal_count == 0


def test_small_test_payment_elevates_severity_with_prior_trail() -> None:
    store = SharedMemoryStore()
    agent = TransactionAgent(store)
    ts = _base_time()

    standalone = ChannelEvent(
        account_id="acct_clean",
        channel="transaction",
        event_type="payment",
        timestamp=ts,
        entities={"payee_id": "payee_1"},
        metadata={"amount": 1.0},
    )
    clean_emitted = agent.process(standalone)
    assert len(clean_emitted) == 1
    assert clean_emitted[0].signal_type == "small_test_payment"
    assert clean_emitted[0].severity == 0.45

    store.write_raw_signal(
        RiskSignal(
            account_id="acct_risky",
            channel="login",
            signal_type="ip_asn_change",
            severity=0.6,
            timestamp=ts - timedelta(minutes=2),
        )
    )
    store.write_raw_signal(
        RiskSignal(
            account_id="acct_risky",
            channel="support_reset",
            signal_type="password_reset",
            severity=0.6,
            timestamp=ts - timedelta(minutes=1),
        )
    )
    risky = ChannelEvent(
        account_id="acct_risky",
        channel="transaction",
        event_type="payment",
        timestamp=ts,
        entities={"payee_id": "payee_new"},
        metadata={"amount": 1.5},
    )
    risky_emitted = agent.process(risky)
    assert len(risky_emitted) == 1
    assert risky_emitted[0].severity == 0.65
    assert risky_emitted[0].evidence["prior_risk_channels"] == ["login", "support_reset"]


def test_payee_change_and_new_payee_after_baseline() -> None:
    store = SharedMemoryStore()
    agent = TransactionAgent(store)
    ts = _base_time()

    baseline = ChannelEvent(
        account_id="acct_02",
        channel="transaction",
        event_type="payment",
        timestamp=ts,
        entities={"payee_id": "payee_home"},
        metadata={"amount": 50.0},
    )
    assert agent.process(baseline) == []

    new_payee = ChannelEvent(
        account_id="acct_02",
        channel="transaction",
        event_type="payment",
        timestamp=ts + timedelta(minutes=2),
        entities={"payee_id": "payee_unknown"},
        metadata={"amount": 75.0},
    )
    emitted = agent.process(new_payee)
    assert len(emitted) == 1
    assert emitted[0].signal_type == "payee_change"
    assert emitted[0].entities["payee_id"] == "payee_unknown"


def test_velocity_spike_and_known_mule_payee() -> None:
    store = SharedMemoryStore()
    store.write_confirmed_pattern(
        ConfirmedPattern(
            pattern_type="fraud_ring",
            indicators={"payee_id": "payee_mule_99"},
            confirmed_by="analyst_pranjay",
            notes="Confirmed mule account",
        )
    )
    agent = TransactionAgent(store, velocity_threshold=3, velocity_window_sec=120)
    ts = _base_time()

    for idx in range(2):
        evt = ChannelEvent(
            account_id="acct_03",
            channel="transaction",
            event_type="payment",
            timestamp=ts + timedelta(seconds=idx * 20),
            entities={"payee_id": "payee_safe"},
            metadata={"amount": 40.0},
        )
        assert agent.process(evt) == []

    third = ChannelEvent(
        account_id="acct_03",
        channel="transaction",
        event_type="payment",
        timestamp=ts + timedelta(seconds=40),
        entities={"payee_id": "payee_mule_99"},
        metadata={"amount": 200.0},
    )
    emitted = agent.process(third)
    types = {sig.signal_type for sig in emitted}
    assert types == {"payee_change", "velocity_spike", "known_mule_payee"}


def test_rejects_non_transaction_channel() -> None:
    store = SharedMemoryStore()
    agent = TransactionAgent(store)

    wrong = ChannelEvent(
        account_id="acct_04",
        channel="login",
        event_type="login_failed",
        timestamp=_base_time(),
    )
    with pytest.raises(ValueError, match="channel='transaction'"):
        agent.process(wrong)
